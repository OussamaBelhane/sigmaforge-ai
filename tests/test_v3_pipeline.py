"""Tests du pipeline v3 : split strict, prompt dev, compilateur, reparation."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from contract.models import Scenario, ValidationResult
from llm.sigma_compiler import (
    RuleSpec,
    SpecCompileError,
    compile_rule,
    rule_spec_json_schema,
)
from llm.spec_generator import (
    SpecGenerationError,
    StructuredSpecGenerator,
    parse_spec_response,
)
from prompts.sigma_v3 import PROMPT_VERSION, build_spec_prompt
from refinement.counterexample_loop import (
    run_counterexample_pipeline,
)
from scripts.build_splits import build_manifest
from scripts.data_splits import (
    SCENARIO_IDS,
    manifest_digest,
    split_manifest_summary,
    split_scenario_by_manifest,
)
from testing.matcher import match, parse_sigma
from validation.chain import validate


def _manifest():
    root = Path(__file__).resolve().parent.parent
    return json.loads((root / "data/splits/v3.json").read_text(encoding="utf-8"))


def _scenario(sid: str) -> Scenario:
    root = Path(__file__).resolve().parent.parent
    return Scenario.model_validate_json(
        (root / "data/scenarios" / f"{sid}.json").read_text(encoding="utf-8")
    )


def _dev_test(sid: str) -> tuple[Scenario, Scenario]:
    manifest = _manifest()
    return split_scenario_by_manifest(_scenario(sid), manifest["scenarios"][sid])


def test_v3_split_manifest_strict_and_reproducible():
    manifest = _manifest()
    assert manifest["version"] == "v3"
    assert manifest["digest"] == manifest_digest(manifest)
    summary = split_manifest_summary(manifest)
    assert summary["total"]["total"] == 7208
    assert summary["total"]["dev"] + summary["total"]["test"] == 7208
    assert summary["total"]["dev_positive"] == 43
    assert summary["total"]["test_positive"] == 26
    assert summary["total"]["dev_positive"] + summary["total"]["test_positive"] == 69
    fresh = build_manifest()
    assert fresh["digest"] == manifest["digest"]
    for sid in SCENARIO_IDS:
        entry = manifest["scenarios"][sid]
        dev_ids = set(entry["dev_indices"])
        test_ids = set(entry["test_indices"])
        assert not (dev_ids & test_ids)
        assert len(dev_ids) + len(test_ids) == entry["counts"]["total"]
        assert not (set(entry["dev_positive_hosts"]) & set(entry["test_positive_hosts"]))
        assert entry["counts"]["dev_positive"] >= 1
        assert entry["counts"]["test_positive"] >= 1


def test_prompt_never_contains_test_event_sources():
    for sid in SCENARIO_IDS:
        dev, test = _dev_test(sid)
        prompt = build_spec_prompt(dev, [])
        assert PROMPT_VERSION in prompt
        test_sources = {ev.source for ev in test.events if ev.source}
        dev_sources = {ev.source for ev in dev.events if ev.source}
        assert test_sources and dev_sources
        assert not any(src in prompt for src in test_sources)
        # SC04 : les champs d'identite ne sont pas montres au modele.
        if sid == "SC04":
            assert '"TargetUserName"' not in prompt
            assert "admin-kriss" not in prompt and "backdoor" not in prompt
            assert "EventID" in prompt


def test_compiler_validates_and_builds_sigma():
    dev, _ = _dev_test("SC04")
    spec = RuleSpec.model_validate({
        "selection": [
            {"field": "EventID", "modifier": "exact", "values": ["4720"]},
            {"field": "Channel", "modifier": "exact", "values": ["Security"]},
        ],
        "filter": [],
    })
    rule_yaml = compile_rule(dev, spec)
    data = yaml.safe_load(rule_yaml)
    assert data["detection"]["selection"] == {"EventID": 4720, "Channel": "Security"}
    assert data["detection"]["condition"] == "selection"
    assert data["logsource"] == {"product": "windows", "service": "security"}
    val = validate(rule_yaml)
    assert val.yaml_ok and val.schema_ok and val.pysigma_ok and val.subset_ok
    rule = parse_sigma(rule_yaml)
    assert all(match(rule, ev.event) for ev in dev.events if ev.label == "malicious")
    assert not any(match(rule, ev.event) for ev in dev.events if ev.label == "benign")


def test_compiler_filter_condition_and_rejections():
    dev, _ = _dev_test("SC02")
    spec = RuleSpec.model_validate({
        "selection": [
            {"field": "Image", "modifier": "endswith", "values": ["\\schtasks.exe"]},
            {"field": "CommandLine", "modifier": "contains", "values": ["/create"]},
        ],
        "filter": [],
    })
    rule_yaml = compile_rule(dev, spec)
    assert "schtasks.exe" in rule_yaml
    assert validate(rule_yaml).subset_ok

    # Champ identite interdit dans selection.
    bad_identity = RuleSpec.model_validate({
        "selection": [{"field": "User", "modifier": "contains", "values": ["Administrator"]}],
        "filter": [],
    })
    with pytest.raises(SpecCompileError):
        compile_rule(dev, bad_identity)

    # Valeur inventee rejetee.
    bad_value = RuleSpec.model_validate({
        "selection": [{"field": "Image", "modifier": "endswith", "values": ["\\evil.exe"]}],
        "filter": [],
    })
    with pytest.raises(SpecCompileError):
        compile_rule(dev, bad_value)

    # Champ inconnu rejete.
    bad_field = RuleSpec.model_validate({
        "selection": [{"field": "HackerField", "modifier": "exact", "values": ["x"]}],
        "filter": [],
    })
    with pytest.raises(SpecCompileError):
        compile_rule(dev, bad_field)

    # Filtre compile en selection and not filter.
    dev4, _ = _dev_test("SC05")
    spec_filter = RuleSpec.model_validate({
        "selection": [{"field": "TargetImage", "modifier": "endswith", "values": ["\\lsass.exe"]}],
        "filter": [{"field": "GrantedAccess", "modifier": "exact", "values": ["0x1400"]}],
    })
    data = yaml.safe_load(compile_rule(dev4, spec_filter))
    assert data["detection"]["condition"] == "selection and not filter"
    assert validate(compile_rule(dev4, spec_filter)).subset_ok


def test_spec_schema_and_parser_handle_fences_and_errors():
    schema = rule_spec_json_schema()
    assert schema["required"] == ["selection", "filter"]
    spec = parse_spec_response('```json\n{"selection":[{"field":"EventID","modifier":"exact","values":[4720]}],"filter":[]}\n```')
    assert spec.selection[0].values == ["4720"]
    with pytest.raises(SpecGenerationError):
        parse_spec_response("not json")
    with pytest.raises(SpecGenerationError):
        parse_spec_response('{"selection": [], "filter": []}')


def test_structured_generator_passes_schema(monkeypatch):
    captured = {}

    class FakeClient:
        def generate(self, prompt, schema=None, temperature=0):
            captured.update(prompt=prompt, schema=schema, temperature=temperature)
            return '{"selection":[{"field":"EventID","modifier":"exact","values":["4720"]}],"filter":[]}'

    dev, _ = _dev_test("SC04")
    gen = StructuredSpecGenerator(client=FakeClient())
    spec = gen.generate_spec(dev, [], use_rag=False)
    assert spec.selection[0].field == "EventID"
    assert captured["schema"]["required"] == ["selection", "filter"]
    assert captured["temperature"] == 0
    assert gen.calls == 1


class _FakeSeqGen:
    def __init__(self, specs: list[dict]):
        self.specs = specs
        self.calls = 0
        self.last_raw = None

    def complete(self, prompt: str) -> RuleSpec:
        raw = json.dumps(self.specs[min(self.calls, len(self.specs) - 1)])
        self.calls += 1
        self.last_raw = raw
        return parse_spec_response(raw)


def test_counterexample_repair_improves_dev_and_keeps_best():
    dev, _ = _dev_test("SC05")
    broad = {
        "selection": [{"field": "TargetImage", "modifier": "endswith", "values": ["\\lsass.exe"]}],
        "filter": [],
    }
    precise = {
        "selection": [
            {"field": "TargetImage", "modifier": "endswith", "values": ["\\lsass.exe"]},
            {"field": "GrantedAccess", "modifier": "exact",
             "values": ["0x1438", "0x1038", "0x1fffff"]},
        ],
        "filter": [],
    }
    gen = _FakeSeqGen([broad, precise])
    result = run_counterexample_pipeline(dev, [], generator=gen, use_rag=False, max_revisions=2)
    assert result.generator_calls == 2
    assert result.accepted_revisions == 1
    assert result.final_dev is not None and result.final_dev.f1 == 1.0
    assert result.final_dev.fp == 0 and result.final_dev.fn == 0
    assert any(step["accepted"] for step in result.history if step["kind"] == "revision")
    assert "FALSE POSITIVES" in result.history[1]["prompt"]


def test_counterexample_repair_rejects_degradation():
    dev, _ = _dev_test("SC05")
    precise = {
        "selection": [
            {"field": "TargetImage", "modifier": "endswith", "values": ["\\lsass.exe"]},
            {"field": "GrantedAccess", "modifier": "exact",
             "values": ["0x1438", "0x1038", "0x1fffff"]},
        ],
        "filter": [],
    }
    broad = {
        "selection": [{"field": "TargetImage", "modifier": "endswith", "values": ["\\lsass.exe"]}],
        "filter": [],
    }
    # La premiere proposition est deja parfaite : aucune revision n'est lancee.
    gen = _FakeSeqGen([precise, broad])
    result = run_counterexample_pipeline(dev, [], generator=gen, use_rag=False, max_revisions=2)
    assert result.generator_calls == 1
    assert result.accepted_revisions == 0
    assert result.final_dev.f1 == 1.0


def test_tests_tab_uses_structured_revision_when_spec_available(monkeypatch):
    from types import SimpleNamespace
    import interface.tabs.tests as tests_tab
    from contract.models import FalsePositive, TestOutcome, ValidationResult

    class FakeSt:
        def __init__(self):
            self.success_calls = []
            self.error_calls = []

        def subheader(self, *a, **k): pass
        def info(self, *a, **k): pass
        def error(self, *a, **k): self.error_calls.append(a)
        def caption(self, *a, **k): pass
        def success(self, *a, **k): self.success_calls.append(a)
        def warning(self, *a, **k): pass
        def markdown(self, *a, **k): pass
        def dataframe(self, *a, **k): pass
        def columns(self, n): return [_Col() for _ in range(n)]
        def code(self, *a, **k): pass
        def button(self, label, *a, key=None, **k): return key == "lot_c_revise"

    class _Col:
        def metric(self, *a, **k): pass

    outcome = TestOutcome(
        tp=0, fp=1, tn=1, fn=0,
        false_positives=[FalsePositive(event_index=1, matched_clause="c", reason="r")],
    )
    spec = RuleSpec.model_validate({
        "selection": [{"field": "EventID", "modifier": "exact", "values": ["4720"]}],
        "filter": [],
    })
    state = SimpleNamespace(
        scenario=Scenario(
            scenario_id="SC99", technique="T1136.001", description="test",
            logsource={"product": "windows", "service": "security"},
            events=[{"index": 1, "label": "benign", "source": "t",
                     "event": {"EventID": 4721}}],
        ),
        rule_yaml="title: old\n", rule_spec=spec.model_dump(mode="json"),
        validation=ValidationResult(yaml_ok=True, schema_ok=True, pysigma_ok=True, subset_ok=True),
        tests=outcome, rule_scenario="SC99", retrieved=[], repair_history=[],
    )
    new_yaml = "title: new\n"
    called = {}

    def fake_revise(scenario, current_spec, retrieved=None, use_rag=True):
        called["ok"] = isinstance(current_spec, RuleSpec) and scenario.scenario_id == "SC99"
        return {
            "candidate_spec": spec, "rule_yaml": new_yaml,
            "validation": ValidationResult(yaml_ok=True, schema_ok=True, pysigma_ok=True, subset_ok=True),
            "dev": TestOutcome(tp=1, fp=0, tn=1, fn=0, precision=1.0, recall=1.0, f1=1.0),
            "accepted": True, "note": "acceptee", "raw_response": "{}",
        }

    monkeypatch.setattr(tests_tab, "revise_spec_with_counterexample", fake_revise)
    fake_st = FakeSt()
    monkeypatch.setattr(tests_tab, "st", fake_st)
    tests_tab.render(state)
    assert called.get("ok") is True
    assert state.rule_yaml == new_yaml
    assert state.rule_yaml_prev == "title: old\n"
    assert state.tests.tp == 1 and state.tests.fp == 0
    assert len(state.repair_history) == 1
    assert not fake_st.error_calls and fake_st.success_calls
