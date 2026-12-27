"""Tests for the AI extensions: Best-of-N, uncertainty, counterfactuals."""
from __future__ import annotations

import json
from pathlib import Path

from contract.models import Scenario
from llm.sigma_compiler import RuleSpec, compile_rule
from llm.spec_generator import SpecGenerationError, parse_spec_response
from refinement.best_of_n import (
    compute_self_consistency,
    rule_complexity,
    run_best_of_n_pipeline,
)
from scripts.data_splits import split_scenario_by_manifest
from testing.counterfactual import (
    decision_trace,
    explain_case,
    format_counterfactual,
    minimal_counterfactuals,
    rule_fields,
)


def _manifest():
    root = Path(__file__).resolve().parent.parent
    return json.loads((root / "data/splits/v3.json").read_text(encoding="utf-8"))


def _dev(sid: str) -> Scenario:
    root = Path(__file__).resolve().parent.parent
    full = Scenario.model_validate_json(
        (root / "data/scenarios" / f"{sid}.json").read_text(encoding="utf-8")
    )
    dev, _test = split_scenario_by_manifest(full, _manifest()["scenarios"][sid])
    return dev


class _FakeGen:
    def __init__(self, spec=None, error: Exception | None = None):
        self.spec = spec
        self.error = error
        self.last_raw = None
        self.calls = 0

    def complete(self, prompt: str) -> RuleSpec:
        self.calls += 1
        if self.error is not None:
            raise self.error
        self.last_raw = json.dumps(self.spec)
        return parse_spec_response(self.last_raw)


BROAD_SC04 = {
    "selection": [{"field": "Channel", "modifier": "exact", "values": ["Security"]}],
    "filter": [],
}
PERFECT_SC04 = {
    "selection": [
        {"field": "EventID", "modifier": "exact", "values": ["4720"]},
        {"field": "Channel", "modifier": "exact", "values": ["Security"]},
    ],
    "filter": [],
}
SIMPLE_SC04 = {
    "selection": [{"field": "EventID", "modifier": "exact", "values": ["4720"]}],
    "filter": [],
}
PRECISE_SC05 = {
    "selection": [
        {"field": "TargetImage", "modifier": "endswith", "values": ["lsass.exe"]},
        {"field": "GrantedAccess", "modifier": "exact",
         "values": ["0x1438", "0x1038", "0x1fffff"]},
    ],
    "filter": [],
}
BROAD_SC05 = {
    "selection": [{"field": "TargetImage", "modifier": "endswith", "values": ["lsass.exe"]}],
    "filter": [],
}


def test_best_of_n_selects_best_valid_candidate_and_measures_uncertainty():
    dev = _dev("SC04")
    specs = [BROAD_SC04, PERFECT_SC04, None]

    def factory(i: int, temperature: float):
        if i == 2:
            return _FakeGen(error=SpecGenerationError("invalid candidate"))
        return _FakeGen(specs[i])

    result = run_best_of_n_pipeline(
        dev, [], k=3, temperatures=(0.0, 0.5, 0.8), use_rag=False,
        max_revisions=0, max_validation_retries=0, generator_factory=factory,
    )
    assert result.error is None
    assert result.selected_index == 1
    assert result.final_dev is not None and result.final_dev.f1 == 1.0
    assert result.generator_calls == 3
    assert len(result.candidates) == 3
    assert result.candidates[2]["error"] is not None
    assert result.candidates[1]["selected"] is True
    assert result.uncertainty["valid_candidates"] == 2
    assert result.uncertainty["distinct_rules"] == 2
    assert result.uncertainty["mean_pairwise_agreement"] is not None
    assert result.uncertainty["mean_pairwise_agreement"] < 0.1
    assert result.uncertainty["dev_f1_spread"] > 0.9


def test_best_of_n_uses_parsimony_on_dev_ties():
    dev = _dev("SC04")
    # Candidate 0 and 1 are both perfect on dev; candidate 1 is simpler.
    specs = [PERFECT_SC04, SIMPLE_SC04]
    result = run_best_of_n_pipeline(
        dev, [], k=2, temperatures=(0.0, 0.5), use_rag=False,
        max_revisions=0,
        generator_factory=lambda i, t: _FakeGen(spec=specs[i]),
    )
    assert result.selected_index == 1
    assert result.final_spec is not None
    assert len(result.final_spec.selection) == 1
    assert rule_complexity(result.final_spec) < rule_complexity(
        RuleSpec.model_validate(PERFECT_SC04)
    )


def test_best_of_n_repair_accepts_improvement_on_dev():
    dev = _dev("SC05")
    result = run_best_of_n_pipeline(
        dev, [], k=1, temperatures=(0.0,), use_rag=False, max_revisions=2,
        generator_factory=lambda i, t: _FakeGen(spec=BROAD_SC05),
        repair_generator=_FakeGen(spec=PRECISE_SC05),
    )
    assert result.error is None
    assert result.accepted_revisions == 1
    assert result.final_dev is not None and result.final_dev.f1 == 1.0
    assert any(h.get("accepted") for h in result.repair_history)
    assert "FALSE POSITIVES" in result.repair_history[0]["prompt"]


def test_best_of_n_no_valid_candidate_reports_error():
    dev = _dev("SC04")
    result = run_best_of_n_pipeline(
        dev, [], k=2, temperatures=(0.0,), use_rag=False, max_revisions=0,
        generator_factory=lambda i, t: _FakeGen(error=SpecGenerationError("bad")),
    )
    assert result.final_rule_yaml is None
    assert result.error == "aucun candidat valide"
    assert result.uncertainty["valid_candidates"] == 0


def test_counterfactual_flips_malicious_event_with_real_benign_value():
    dev = _dev("SC05")
    spec = RuleSpec.model_validate(PRECISE_SC05)
    rule_yaml = compile_rule(dev, spec)
    assert rule_fields(rule_yaml) == ["TargetImage", "GrantedAccess"]
    malicious = next(ev for ev in dev.events if ev.label == "malicious")
    trace = decision_trace(rule_yaml, malicious.event)
    assert trace["matched"] is True and trace["clauses"]
    cfs = minimal_counterfactuals(rule_yaml, malicious.event, dev)
    assert cfs
    for cf in cfs:
        assert cf["field"] in ("TargetImage", "GrantedAccess")
        assert cf["before"] is True and cf["after"] is False
        source = next(ev for ev in dev.events if ev.index == cf["source_event_index"])
        assert source.label == cf["source_label"] == "benign"
        assert cf["replacement"] == source.event[cf["field"]]
    case = explain_case(rule_yaml, malicious.event, dev)
    assert case["counterfactuals"]
    sentence = format_counterfactual(case["counterfactuals"][0])
    assert "En clair" in sentence and "événement" in sentence


def test_counterfactual_can_turn_lsass_benign_access_into_detection():
    dev = _dev("SC05")
    spec = RuleSpec.model_validate(PRECISE_SC05)
    rule_yaml = compile_rule(dev, spec)
    benign = next(
        ev for ev in dev.events
        if ev.label == "benign"
        and str(ev.event.get("TargetImage", "")).lower().endswith("\\lsass.exe")
        and str(ev.event.get("GrantedAccess")) not in {"0x1438", "0x1038", "0x1fffff"}
    )
    assert decision_trace(rule_yaml, benign.event)["matched"] is False
    cfs = minimal_counterfactuals(rule_yaml, benign.event, dev)
    assert any(cf["field"] == "GrantedAccess" and cf["after"] is True for cf in cfs)


def test_counterfactual_invalid_rule_is_safe():
    dev = _dev("SC04")
    assert decision_trace("title: [broken", {})["error"]
    assert minimal_counterfactuals("title: [broken", {}, dev) == []
    assert explain_case("title: [broken", {}, dev)["counterfactuals"] == []


def test_raw_yaml_v3_prompt_and_generator_fake():
    from llm.raw_yaml_generator import RawYamlGenerator
    from prompts.sigma_v3_yaml import RAW_YAML_PROMPT_VERSION, build_raw_yaml_prompt
    from validation.chain import validate

    dev = _dev("SC04")
    prompt = build_raw_yaml_prompt(dev, [])
    assert RAW_YAML_PROMPT_VERSION in prompt
    assert "ALLOWED FIELDS" in prompt and "MALICIOUS DEVELOPMENT EXAMPLES" in prompt
    raw_rule = """title: Raw test
id: 5f2d4d23-1234-4567-8901-0123456789ab
status: experimental
description: test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4720
  condition: selection
tags:
  - attack.t1136.001
level: medium
"""

    class FakeClient:
        def __init__(self):
            self.schema = "unset"

        def generate(self, prompt, schema=None, temperature=0):
            self.schema = schema
            return raw_rule

    client = FakeClient()
    gen = RawYamlGenerator(client=client)
    out = gen.generate(dev, [], [])
    assert client.schema is None
    assert validate(out).subset_ok
    assert "EventID: 4720" in out
