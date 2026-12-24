"""Repair/revise loop using local Ollama only (Lot B)."""
from __future__ import annotations

from typing import Any, Callable

from contract.models import FalsePositive, RetrievedRule, Scenario, ValidationIssue
from llm.generator import LlmGenerator, extract_yaml
from llm import ollama_client
from prompts.sigma_v1 import PROMPT_VERSION, build_prompt
from validation.chain import validate


def _default_generate(prompt: str, schema: dict | str | None = None, temperature: float = 0) -> str:
    return ollama_client.generate(prompt, schema=schema, temperature=temperature)


def _build_repair_prompt(rule_yaml: str, issues: list[ValidationIssue], scenario: Scenario | None = None,
                         retrieved: list[RetrievedRule] | None = None) -> str:
    base = ""
    if scenario is not None:
        base = build_prompt(scenario, retrieved or [], issues)
    issue_lines = "\n".join(
        f"- [{i.stage}] {i.code}: {i.message}" + (f" (line {i.line})" if i.line is not None else "")
        for i in issues
    ) or "- (no issues provided)"
    return f"""{base}

REPAIR TASK ({PROMPT_VERSION}):
The previous YAML rule failed validation. Fix it and return ONLY the corrected Sigma YAML.
Do not add prose or Markdown fences.

VALIDATION ISSUES:
{issue_lines}

PREVIOUS YAML:
{rule_yaml}

Return the corrected complete Sigma YAML rule now."""


def _build_revise_prompt(rule_yaml: str, false_positive: FalsePositive, scenario: Scenario | None = None,
                         retrieved: list[RetrievedRule] | None = None) -> str:
    base = ""
    if scenario is not None:
        base = build_prompt(scenario, retrieved or [], [])
    return f"""{base}

REVISION TASK ({PROMPT_VERSION}):
The rule matched a benign event (false positive). Revise it to exclude this false positive while preserving detection of the malicious scenario.
Return ONLY the corrected Sigma YAML. No prose, no Markdown fences.

FALSE POSITIVE:
- event_index: {false_positive.event_index}
- matched_clause: {false_positive.matched_clause}
- reason: {false_positive.reason}

CURRENT YAML:
{rule_yaml}

Return the revised complete Sigma YAML rule now."""


def repair(rule_yaml: str, issues: list[ValidationIssue], *, scenario: Scenario | None = None,
           retrieved: list[RetrievedRule] | None = None,
           generate_fn: Callable[..., str] | None = None, max_attempts: int = 3) -> str:
    """Repair a rule with local LLM feedback, max 3 attempts."""
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")
    generate = generate_fn or _default_generate
    current = rule_yaml
    current_issues = list(issues)
    last_error: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        prompt = _build_repair_prompt(current, current_issues, scenario=scenario, retrieved=retrieved)
        try:
            raw = generate(prompt, schema=None, temperature=0)
            candidate = extract_yaml(raw)
        except Exception as exc:  # noqa: BLE001 - surfaced clearly
            last_error = exc
            if attempt == max_attempts:
                raise RuntimeError(f"Repair failed after {max_attempts} attempt(s): {exc}") from exc
            current_issues = [ValidationIssue(stage="yaml", code="REPAIR-LLM-ERROR", message=str(exc))]
            continue

        result = validate(candidate)
        if result.subset_ok:
            return candidate
        current = candidate
        current_issues = result.issues
        last_error = ValueError("Validation still failing: " + "; ".join(f"{i.code}:{i.message}" for i in current_issues))

    raise RuntimeError(f"Repair failed after {max_attempts} attempt(s): {last_error}")


def revise(rule_yaml: str, false_positive: FalsePositive, *, scenario: Scenario | None = None,
           retrieved: list[RetrievedRule] | None = None,
           generate_fn: Callable[..., str] | None = None, max_attempts: int = 2) -> str:
    """Revise a rule to remove a false positive using local LLM."""
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")
    generate = generate_fn or _default_generate
    current = rule_yaml
    last_error: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        prompt = _build_revise_prompt(current, false_positive, scenario=scenario, retrieved=retrieved)
        try:
            raw = generate(prompt, schema=None, temperature=0)
            candidate = extract_yaml(raw)
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            if attempt == max_attempts:
                raise RuntimeError(f"Revision failed after {max_attempts} attempt(s): {exc}") from exc
            continue

        result = validate(candidate)
        if result.yaml_ok and result.schema_ok and result.pysigma_ok and result.subset_ok:
            return candidate
        current = candidate
        last_error = ValueError("Revision produced invalid rule: " + "; ".join(f"{i.code}:{i.message}" for i in result.issues))
        if attempt == max_attempts:
            break
    raise RuntimeError(f"Revision failed after {max_attempts} attempt(s): {last_error}")
