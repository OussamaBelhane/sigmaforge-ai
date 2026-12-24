"""Unit tests for Lot B (no real Ollama, no network)."""
from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest

from contract.models import FalsePositive, LogSource, RetrievedRule, Scenario, ValidationIssue
from llm.generator import LlmGenerator, extract_yaml
from llm.ollama_client import OllamaResponseError
from llm.template_gen import TemplateGenerator
from prompts.sigma_v1 import PROMPT_VERSION, build_prompt
from refinement.loop import repair, revise


class FakeHTTPResponse:
    def __init__(self, payload: dict):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def make_scenario() -> Scenario:
    return Scenario.model_validate(
        {
            "scenario_id": "SC01",
            "technique": "T1059.001",
            "description": "PowerShell execution",
            "logsource": {"category": "process_creation", "product": "windows"},
            "events": [
                {
                    "index": 0,
                    "label": "malicious",
                    "source": "test",
                    "event": {"EventID": 1, "Image": "C:\\Windows\\System32\\powershell.exe", "CommandLine": "powershell -enc AAA"},
                }
            ],
        }
    )


def make_retrieved() -> list[RetrievedRule]:
    return [
        RetrievedRule(
            rule_id="11111111-1111-4111-8111-111111111111",
            title="Encoded PowerShell",
            path="rules/windows/process_creation/ps.yml",
            logsource=LogSource(category="process_creation", product="windows"),
            attack_tags=["attack.execution", "attack.t1059.001"],
            similarity=0.9,
        )
    ]


def valid_rule_yaml(title: str = "Rule") -> str:
    return f"""title: {title}
id: 11111111-1111-4111-8111-111111111111
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
  condition: selection
level: medium
"""


# --- extract_yaml

def test_extract_yaml_plain():
    assert extract_yaml(valid_rule_yaml()).startswith("title:")


def test_extract_yaml_fenced():
    raw = "Here is the rule:\n```yaml\n" + valid_rule_yaml() + "```\nThanks"
    out = extract_yaml(raw)
    assert out.startswith("title:")
    assert "```" not in out


def test_extract_yaml_with_prose():
    raw = "Sure, below is a rule:\n\n" + valid_rule_yaml() + "\n\nHope this helps."
    out = extract_yaml(raw)
    assert "Hope this helps" not in out
    assert "title:" in out


def test_extract_yaml_empty_raises():
    with pytest.raises(ValueError):
        extract_yaml("")


def test_extract_yaml_strips_numeric_field_modifier():
    raw = """title: Rule
id: 11111111-1111-4111-8111-111111111111
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID|contains: 4720
    TargetUserName|contains: backdoor
  condition: selection
level: medium
"""
    out = extract_yaml(raw)
    assert "EventID: 4720" in out
    assert "EventID|contains" not in out
    assert "TargetUserName|contains: backdoor" in out


# --- build_prompt

def test_build_prompt_contains_context():
    prompt = build_prompt(
        make_scenario(),
        make_retrieved(),
        [ValidationIssue(stage="schema", code="SCHEMA-REQUIRED", message="missing title")],
    )
    assert PROMPT_VERSION in prompt
    assert "SC01" in prompt
    assert "T1059.001" in prompt
    assert "Encoded PowerShell" in prompt
    assert "SCHEMA-REQUIRED" in prompt
    assert "no count()" in prompt.lower()


# --- TemplateGenerator

def test_template_generator_deterministic_no_network(monkeypatch, tmp_path):
    # Avoid reading real sigmahq by making path lookup resolve to missing file.
    monkeypatch.setattr("llm.template_gen.path", lambda key: tmp_path)
    gen = TemplateGenerator()
    s = make_scenario()
    y1 = gen.generate(s, [], [])
    y2 = gen.generate(s, [], [])
    assert y1 == y2
    assert "T1059.001" in y1
    assert "detection:" in y1


# --- LlmGenerator with mocked client

def test_llm_generator_uses_client_and_extracts():
    class FakeClient:
        def generate(self, prompt, schema=None, temperature=0):
            assert "SC01" in prompt
            assert temperature == 0
            return "```yaml\n" + valid_rule_yaml("From LLM") + "```"

    gen = LlmGenerator(client=FakeClient())
    out = gen.generate(make_scenario(), make_retrieved(), [])
    assert "From LLM" in out
    assert gen.last_raw is not None


def test_llm_generator_surfaces_error():
    class BadClient:
        def generate(self, prompt, schema=None, temperature=0):
            raise RuntimeError("boom")

    gen = LlmGenerator(client=BadClient())
    with pytest.raises(RuntimeError):
        gen.generate(make_scenario(), [], [])


# --- repair / revise with injected fake LLM

def test_repair_with_injected_generate():
    calls = {"n": 0}

    def fake_generate(prompt, schema=None, temperature=0):
        calls["n"] += 1
        assert "VALIDATION ISSUES" in prompt
        return valid_rule_yaml("Fixed")

    broken = "title: broken"
    issues = [ValidationIssue(stage="yaml", code="YAML-SYNTAX", message="bad yaml", line=1)]
    fixed = repair(broken, issues, generate_fn=fake_generate, max_attempts=3)
    assert "Fixed" in fixed
    assert calls["n"] == 1


def test_repair_fails_after_max_attempts():
    def fake_generate(prompt, schema=None, temperature=0):
        return "not yaml at all"

    with pytest.raises(RuntimeError):
        repair("broken", [], generate_fn=fake_generate, max_attempts=2)


def test_revise_with_injected_generate():
    fp = FalsePositive(event_index=1, matched_clause="selection", reason="benign admin tool")
    def fake_generate(prompt, schema=None, temperature=0):
        assert "FALSE POSITIVE" in prompt
        assert "benign admin tool" in prompt
        return valid_rule_yaml("Revised")
    out = revise(valid_rule_yaml("Orig"), fp, generate_fn=fake_generate)
    assert "Revised" in out


# --- ollama_client.generate with mocked urllib

def test_ollama_client_generate_mocked(monkeypatch):
    from llm import ollama_client

    class FakeOpener:
        def open(self, req, timeout=120):
            body = json.loads(req.data.decode("utf-8"))
            assert body["model"]
            assert body["stream"] is False
            assert body["options"]["temperature"] == 0
            return FakeHTTPResponse({"response": "title: x\nlogsource: {product: windows, category: process_creation}\ndetection:\n  selection:\n    EventID: 1\n  condition: selection"})

    monkeypatch.setattr(ollama_client, "_opener", lambda: FakeOpener())
    out = ollama_client.generate("prompt", schema=None, temperature=0)
    assert "title: x" in out


def test_ollama_client_empty_response(monkeypatch):
    from llm import ollama_client

    class FakeOpener:
        def open(self, req, timeout=120):
            return FakeHTTPResponse({"response": "   "})

    monkeypatch.setattr(ollama_client, "_opener", lambda: FakeOpener())
    with pytest.raises(OllamaResponseError):
        ollama_client.generate("prompt")
