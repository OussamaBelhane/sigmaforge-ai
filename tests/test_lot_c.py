"""Tests du Lot C : matcher, autopsie, metriques, runs, export, holdout, onglet Tests.

Sans reseau, sans Ollama, sans GPU et sans index. Les fixtures de regles et
d'evenements sont locales a ce fichier.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from contract.models import (
    AnnotatedEvent,
    EvidenceItem,
    FalsePositive,
    LogSource,
    RetrievedRule,
    RuleEnvelope,
    Scenario,
    TestOutcome,
    ValidationIssue,
    ValidationResult,
)
from export.writer import export
from metrics.compute import score
from metrics.runs import RunCollector
from rag import deps
from rag.config import holdout_ids
from rag.holdout import exclude_holdout
from testing.autopsy import ClauseMatch, explain, explain_details
from testing.conformance import build_rule
from testing.matcher import SigmaParseError, match, parse_sigma
from validation.subset_check import check_subset

VALID_RULE = """
title: Test rule
id: 77777777-7777-4777-8777-777777777777
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\powershell.exe'
  condition: selection
level: medium
""".strip()


def _rule(rule_yaml: str = VALID_RULE) -> object:
    return parse_sigma(rule_yaml)


def _scenario() -> Scenario:
    return Scenario(
        scenario_id="SC99",
        technique="T1059.001",
        description="Scenario de test Lot C",
        logsource=LogSource(category="process_creation", product="windows"),
        events=[
            AnnotatedEvent(index=0, label="malicious", source="test",
                           event={"Image": "C:\\powershell.exe"}),
            AnnotatedEvent(index=1, label="benign", source="test",
                           event={"Image": "C:\\Windows\\System32\\cmd.exe"}),
        ],
    )


# ---------------------------------------------------------------- matcher
def test_parse_sigma_invalid_raises_typed_error():
    with pytest.raises(SigmaParseError):
        parse_sigma("title: [invalide")
    with pytest.raises(SigmaParseError):
        parse_sigma("   ")


def test_parse_sigma_aggregation_defers_to_subset_check():
    rule_yaml = build_rule({"selection": {"TargetUserName|contains": "adm"},
                            "condition": "selection | count() by TargetUserName > 5"})
    rule = parse_sigma(rule_yaml)                     # ne doit pas lever
    issues = check_subset(rule)
    assert [i.code for i in issues] == ["SIGMA-AGG"]
    assert issues[0].stage == "subset"


def test_match_accepts_dict_and_annotated_event():
    rule = _rule()
    event = {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}
    assert match(rule, event) is True
    assert match(rule, AnnotatedEvent(index=0, label="malicious", source="test", event=event)) is True
    assert match(rule, {"Image": "cmd.exe"}) is False


def test_match_wildcards_numbers_null_and_cased():
    rule = parse_sigma(build_rule({
        "selection": {"Image|endswith|cased": "\\PowerShell.EXE",
                      "EventID": 4720, "ParentImage": None},
        "condition": "selection",
    }))
    good = {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE",
            "EventID": "4720", "ParentImage": None}
    assert match(rule, good) is True
    assert match(rule, {**good, "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}) is False
    assert match(rule, {**good, "EventID": 4721}) is False
    assert match(rule, {**good, "ParentImage": "C:\\x.exe"}) is False


def test_match_boolean_selection_list_and_all_of():
    rule = parse_sigma(build_rule({
        "selection": [{"Image|endswith": "\\powershell.exe"},
                      {"CommandLine|contains": " -enc "}],
        "condition": "selection",
    }))
    assert match(rule, {"CommandLine": "tool -enc AAAA"}) is True
    assert match(rule, {"Image": "C:\\x\\cmd.exe", "CommandLine": "cmd /c dir"}) is False
    rule2 = parse_sigma(build_rule({
        "selection_a": {"Image|endswith": "\\powershell.exe"},
        "selection_b": {"CommandLine|contains": " -enc "},
        "condition": "all of them",
    }))
    assert match(rule2, {"Image": "C:\\x\\powershell.exe", "CommandLine": "ps -enc A"}) is True
    assert match(rule2, {"Image": "C:\\x\\powershell.exe", "CommandLine": "ps"}) is False


# ---------------------------------------------------------------- autopsie
def test_explain_names_exact_positive_clause_not_filter():
    rule = parse_sigma(build_rule({
        "selection": {"Image|endswith": "\\powershell.exe"},
        "filter": {"CommandLine|contains": " -enc "},
        "condition": "selection and not filter",
    }))
    event = {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
             "CommandLine": "powershell.exe -Command Get-Date"}
    clause = explain(event, rule)
    assert clause is not None
    assert "selection" in clause and "Image|endswith" in clause and "powershell.exe" in clause
    assert "filter" not in clause
    assert explain({"Image": "cmd.exe"}, rule) is None


def test_explain_or_returns_contributing_clauses():
    rule = parse_sigma(build_rule({
        "selection_a": {"Image|endswith": "\\powershell.exe"},
        "selection_b": {"CommandLine|contains": " -enc "},
        "condition": "selection_a or selection_b",
    }))
    both = {"Image": "C:\\x\\powershell.exe", "CommandLine": "ps -enc A"}
    details = explain_details(both, rule)
    assert isinstance(details, list) and details and all(isinstance(d, ClauseMatch) for d in details)
    clauses = " | ".join(d.clause for d in details)
    assert "selection_a" in clauses and "selection_b" in clauses
    only_a = {"Image": "C:\\x\\powershell.exe", "CommandLine": "ps -c dir"}
    clauses_a = explain(only_a, rule)
    assert clauses_a is not None and "selection_a" in clauses_a and "selection_b" not in clauses_a


# ---------------------------------------------------------------- metriques
def test_score_counts_ratios_and_false_positive_autopsy():
    rule = _rule()
    events = [
        AnnotatedEvent(index=0, label="malicious", source="t", event={"Image": "C:\\x\\powershell.exe"}),
        AnnotatedEvent(index=1, label="malicious", source="t", event={"Image": "C:\\x\\cmd.exe"}),
        AnnotatedEvent(index=2, label="benign", source="t", event={"Image": "C:\\x\\powershell.exe"}),
        AnnotatedEvent(index=3, label="benign", source="t", event={"Image": "C:\\x\\cmd.exe"}),
    ]
    out = score(rule, events)
    assert (out.tp, out.fp, out.tn, out.fn) == (1, 1, 1, 1)
    assert out.precision == 0.5 and out.recall == 0.5 and out.f1 == pytest.approx(0.5)
    assert len(out.false_positives) == 1
    fp = out.false_positives[0]
    assert fp.event_index == 2
    assert "Image|endswith" in fp.matched_clause and "powershell.exe" in fp.matched_clause


def test_score_na_conventions():
    rule = _rule()
    benign = [AnnotatedEvent(index=i, label="benign", source="t", event={"Image": "cmd.exe"})
              for i in range(2)]
    out = score(rule, benign)
    assert (out.tp, out.fp, out.tn, out.fn) == (0, 0, 2, 0)
    assert out.precision is None and out.recall is None and out.f1 is None

    miss = [AnnotatedEvent(index=0, label="malicious", source="t", event={"Image": "cmd.exe"})]
    out2 = score(rule, miss)
    assert (out2.tp, out2.fp, out2.tn, out2.fn) == (0, 0, 0, 1)
    assert out2.precision is None and out2.recall == 0.0 and out2.f1 is None


# ---------------------------------------------------------------- holdout
def test_exclude_holdout_returns_sorted_unique_ids_without_writing(tmp_path):
    sext = holdout_ids()
    ids = sorted(set(sext.values()))
    a, b = ids[0], ids[1]
    (tmp_path / "a.yml").write_text(f"title: A\nid: {a}\n", encoding="utf-8")
    (tmp_path / "b.yml").write_text(f"title: B\nid: {b}\n---\ntitle: A bis\nid: {a}\n",
                                    encoding="utf-8")
    (tmp_path / "other.yml").write_text("title: C\nid: 11111111-1111-4111-8111-111111111111\n",
                                       encoding="utf-8")
    (tmp_path / "broken.yml").write_text("title: [broken", encoding="utf-8")
    before = sorted(p.name for p in tmp_path.iterdir())
    got = exclude_holdout([str(tmp_path / "a.yml"), str(tmp_path / "b.yml"),
                           str(tmp_path / "other.yml"), str(tmp_path / "broken.yml"),
                           str(tmp_path / "absent.yml")])
    assert got == sorted([a, b])
    assert sorted(p.name for p in tmp_path.iterdir()) == before


# ---------------------------------------------------------------- runs
def test_run_collector_writes_all_artifacts(tmp_path):
    clock = datetime(2026, 12, 20, 15, 30, tzinfo=timezone.utc)
    rc = RunCollector(_scenario(), "rag_llm", runs_root=tmp_path, clock=clock,
                      manifest={"llm_model": "llama3.2:3b", "prompt_version": "sigma-prompt-v1"})
    run_dir = rc.start()
    assert run_dir.name == "20261220T1530_SC99_rag_llm"
    rule = _rule()
    rc.record_retrieved([RetrievedRule(
        rule_id="11111111-1111-4111-8111-111111111111", title="Encoded PowerShell",
        path="rules/x.yml", logsource=LogSource(category="process_creation", product="windows"),
        attack_tags=["t1059.001"], similarity=0.9,
    )])
    rc.record_holdout({"excluded": sorted(holdout_ids().values())})
    rc.record_prompt("prompt exact")
    rc.record_llm_raw("raw llm output")
    rc.record_candidate(1, VALID_RULE)
    rc.record_validation(ValidationResult(yaml_ok=True, schema_ok=True, pysigma_ok=True, subset_ok=True))
    out = score(rule, [_scenario().events[0], _scenario().events[1]])
    rc.record_tests(1, out)
    rc.record_candidate(2, VALID_RULE)
    rc.record_tests(2, out)
    rc.record_evidence([EvidenceItem(kind="retrieved_rule", rule_id="r1", title="t", similarity=0.9)])
    rc.record_metrics({"final_version": 1, "f1": out.f1})
    final = rc.finalize()
    assert final == run_dir
    expected_files = {
        "manifest.json", "input.json", "retrieved.json", "holdout.json", "prompt.txt",
        "llm_raw.txt", "candidate_v1.yml", "validation.json", "tests_v1.json",
        "candidate_v2.yml", "tests_v2.json", "evidence.json", "metrics.json", "git_commit.txt",
    }
    assert expected_files <= {p.name for p in run_dir.iterdir()}
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["llm_model"] == "llama3.2:3b"
    assert manifest["prompt_version"] == "sigma-prompt-v1"
    assert manifest["temperature"] == 0 and manifest["seed"] == 42
    assert manifest["holdout_rule_count"] == 5
    assert manifest["run_id"] == run_dir.name
    assert json.loads((run_dir / "input.json").read_text(encoding="utf-8"))["scenario_id"] == "SC99"
    assert (run_dir / "candidate_v1.yml").read_text(encoding="utf-8") == VALID_RULE
    assert (run_dir / "git_commit.txt").read_text(encoding="utf-8").strip()
    assert json.loads((run_dir / "metrics.json").read_text(encoding="utf-8")) == {"final_version": 1, "f1": out.f1}


def test_run_collector_avoids_directory_collision(tmp_path):
    clock = datetime(2026, 12, 20, 15, 30, tzinfo=timezone.utc)
    d1 = RunCollector(_scenario(), "rag_llm", runs_root=tmp_path, clock=clock).start()
    d2 = RunCollector(_scenario(), "rag_llm", runs_root=tmp_path, clock=clock).start()
    assert d1 != d2 and d2.name.endswith("_2")


# ---------------------------------------------------------------- export
def test_export_writes_and_rereads_three_files(tmp_path):
    rule_yaml = VALID_RULE
    envelope = RuleEnvelope(
        scenario_id="SC99", version=1, origin="rag_llm", rule_yaml=rule_yaml,
        evidence=[EvidenceItem(kind="retrieved_rule", rule_id="11111111-1111-4111-8111-111111111111",
                               title="Encoded PowerShell", similarity=0.9)],
        validation=ValidationResult(yaml_ok=True, schema_ok=True, pysigma_ok=True, subset_ok=True),
        tests=TestOutcome(tp=1, fp=0, tn=1, fn=0, precision=1.0, recall=1.0, f1=1.0,
                          false_positives=[]),
        model="llama3.2:3b", prompt_version="sigma-prompt-v1",
        created_at=datetime(2026, 12, 20, 15, 30, tzinfo=timezone.utc),
    )
    paths = export(envelope, tmp_path / "out")
    assert {"dir", "yaml", "json", "report"} <= set(paths)
    assert paths["yaml"].exists() and paths["json"].exists() and paths["report"].exists()
    assert yaml.safe_load(paths["yaml"].read_text(encoding="utf-8"))["title"] == "Test rule"
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert payload["scenario_id"] == "SC99" and payload["evidence"][0]["rule_id"].startswith("1111")
    report = paths["report"].read_text(encoding="utf-8")
    assert "Rapport d'export" in report and "Encoded PowerShell" in report


def test_export_rejects_invalid_yaml(tmp_path):
    envelope = RuleEnvelope(
        scenario_id="SC99", version=1, origin="rag_llm", rule_yaml="[invalide",
        evidence=[], validation=ValidationResult(), tests=None,
        created_at=datetime.now(timezone.utc),
    )
    with pytest.raises(ValueError):
        export(envelope, tmp_path / "bad")


# ---------------------------------------------------------------- onglet Tests
def test_tests_tab_helpers_and_no_score_on_refused_rule(monkeypatch):
    import interface.tabs.tests as tests_tab

    assert tests_tab._fmt_metric(None) == "n/a"
    assert tests_tab._fmt_metric(0.5) == "0.50"
    assert tests_tab._fmt_metric(3) == "3"
    rows = tests_tab._false_positive_rows([
        FalsePositive(event_index=1, matched_clause="c", reason="r")
    ])
    assert rows == [{"event_index": 1, "matched_clause": "c", "reason": "r"}]

    calls = {"error": 0, "button": 0}

    class FakeSt:
        def subheader(self, *a, **k): pass
        def info(self, *a, **k): pass
        def error(self, *a, **k): calls["error"] += 1
        def caption(self, *a, **k): pass
        def button(self, *a, **k):
            calls["button"] += 1
            return False

    monkeypatch.setattr(tests_tab, "st", FakeSt())
    monkeypatch.setattr(tests_tab.deps, "score", lambda *a, **k: (_ for _ in ()).throw(AssertionError("score interdit")))
    S = SimpleNamespace(scenario=_scenario(), rule_yaml="title: x\n", tests=None,
                        validation=ValidationResult(yaml_ok=True, schema_ok=True,
                                                    pysigma_ok=True, subset_ok=False))
    tests_tab.render(S)
    assert calls["error"] == 1 and calls["button"] == 0


def test_deps_uses_real_lot_c_modules_not_stubs():
    assert deps.parse_sigma is parse_sigma
    assert deps.score is score
    assert deps.check_subset is check_subset
    assert deps.exclude_holdout is exclude_holdout
    assert not any(label in deps.using_stubs() for label in (
        "rag/holdout.py", "testing/matcher.py", "validation/subset_check.py", "metrics/compute.py"))


# ---------------------------------------------------------------- F5 reviser (onglet Tests)
class _ReviseCol:
    def metric(self, *a, **k): pass


class _ReviseSt:
    def __init__(self):
        self.errors: list[tuple] = []

    def subheader(self, *a, **k): pass
    def info(self, *a, **k): pass
    def error(self, *a, **k): self.errors.append(a)
    def caption(self, *a, **k): pass
    def success(self, *a, **k): pass
    def markdown(self, *a, **k): pass
    def dataframe(self, *a, **k): pass
    def columns(self, n): return [_ReviseCol() for _ in range(n)]
    def code(self, *a, **k): pass

    def button(self, label, *a, key=None, **k):
        return key == "lot_c_revise"


def _revise_state() -> SimpleNamespace:
    outcome = TestOutcome(
        tp=0, fp=1, tn=1, fn=0,
        false_positives=[FalsePositive(event_index=1, matched_clause="c", reason="r")],
    )
    return SimpleNamespace(
        scenario=_scenario(),
        rule_yaml="title: Rule\nid: 11111111-1111-4111-8111-111111111111\n",
        retrieved=[],
        validation=ValidationResult(yaml_ok=True, schema_ok=True, pysigma_ok=True, subset_ok=True),
        tests=outcome,
        rule_yaml_prev=None,
    )


def test_tests_tab_revise_updates_state_and_keeps_previous_version(monkeypatch):
    import interface.tabs.tests as tests_tab

    calls = {"revise": 0}

    def fake_revise(rule_yaml, false_positive, *, scenario=None, retrieved=None, **kw):
        calls["revise"] += 1
        assert "title:" in rule_yaml
        assert false_positive.event_index == 1
        return "title: SigmaForge revised\nid: 22222222-2222-4222-8222-222222222222\n"

    monkeypatch.setattr(tests_tab, "revise", fake_revise)
    st_fake = _ReviseSt()
    monkeypatch.setattr(tests_tab, "st", st_fake)

    S = _revise_state()
    tests_tab.render(S)

    assert calls["revise"] == 1
    assert S.rule_yaml.startswith("title: SigmaForge revised")
    assert S.rule_yaml_prev.startswith("title: Rule")
    assert S.tests is None
    assert S.validation is not None
    assert st_fake.errors == []


def test_tests_tab_revise_failure_shows_real_error_and_keeps_rule(monkeypatch):
    import interface.tabs.tests as tests_tab

    def failing_revise(rule_yaml, false_positive, **kw):
        raise RuntimeError("Ollama timeout after 300s")

    monkeypatch.setattr(tests_tab, "revise", failing_revise)
    st_fake = _ReviseSt()
    monkeypatch.setattr(tests_tab, "st", st_fake)

    S = _revise_state()
    original_yaml = S.rule_yaml
    tests_tab.render(S)

    assert st_fake.errors and any("RuntimeError" in str(a) for a in st_fake.errors)
    assert S.rule_yaml == original_yaml
    assert S.tests is not None


def test_tests_tab_blocks_rule_from_another_scenario(monkeypatch):
    import interface.tabs.tests as tests_tab

    class _GuardSt(_ReviseSt):
        def __init__(self):
            super().__init__()
            self.blocked = None

        def error(self, *a, **k):
            super().error(*a, **k)
            self.blocked = str(a[0]) if a else ""

    st_fake = _GuardSt()
    monkeypatch.setattr(tests_tab, "st", st_fake)
    monkeypatch.setattr(tests_tab.deps, "score",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("score interdit")))

    S = SimpleNamespace(
        scenario=_scenario(),
        rule_yaml="title: Rule\n",
        retrieved=[],
        validation=ValidationResult(yaml_ok=True, schema_ok=True, pysigma_ok=True, subset_ok=True),
        tests=None,
        rule_yaml_prev=None,
        rule_scenario="SC04",
    )
    assert S.scenario.scenario_id == "SC99" and S.rule_scenario == "SC04"
    tests_tab.render(S)

    assert st_fake.blocked and "SC04" in st_fake.blocked and "SC99" in st_fake.blocked
    assert S.tests is None
