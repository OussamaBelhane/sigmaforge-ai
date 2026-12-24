"""Prompt builder for SigmaForge local LLM generation (Lot B)."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from contract.models import RetrievedRule, Scenario, ValidationIssue

PROMPT_VERSION = "sigma-prompt-v1"

MAX_EVENTS = 8
MAX_FIELD_VALUES = 6


def _scalar(value: Any) -> str:
    text = str(value).replace("\n", " ").replace("\r", " ").strip()
    if len(text) > 120:
        text = text[:117] + "..."
    return text


def _summarize_event(event: dict[str, Any]) -> str:
    preferred = [
        "EventID",
        "Channel",
        "Image",
        "CommandLine",
        "ParentImage",
        "TargetObject",
        "Details",
        "TargetUserName",
        "SubjectUserName",
        "SourceImage",
        "TargetImage",
        "GrantedAccess",
        "CallTrace",
    ]
    parts: list[str] = []
    seen: set[str] = set()
    for key in preferred:
        if key in event and event[key] not in (None, ""):
            parts.append(f"{key}={_scalar(event[key])}")
            seen.add(key)
            if len(parts) >= MAX_FIELD_VALUES:
                break
    if len(parts) < MAX_FIELD_VALUES:
        for key, value in event.items():
            if key in seen or value in (None, ""):
                continue
            if isinstance(value, (dict, list)):
                continue
            parts.append(f"{key}={_scalar(value)}")
            if len(parts) >= MAX_FIELD_VALUES:
                break
    return ", ".join(parts) if parts else "(no simple fields)"


def select_examples(scenario: Scenario) -> list[Any]:
    """Evenements montres au modele : malveillants en priorite, puis benins (8 au maximum)."""
    positives = [ev for ev in scenario.events if ev.label == "malicious"]
    negatives = [ev for ev in scenario.events if ev.label != "malicious"]
    chosen = positives[:MAX_EVENTS]
    chosen += negatives[:max(0, MAX_EVENTS - len(chosen))]
    return sorted(chosen, key=lambda ev: ev.index)


def _format_events(scenario: Scenario) -> str:
    chosen = select_examples(scenario)
    lines: list[str] = []
    for item in chosen:
        lines.append(f"- [{item.label}] {_summarize_event(item.event)}")
    remaining = len(scenario.events) - len(chosen)
    if remaining > 0:
        lines.append(f"- ... {remaining} more event(s) omitted")
    return "\n".join(lines) if lines else "- (no events provided)"


def _format_retrieved(retrieved: Iterable[RetrievedRule]) -> str:
    lines: list[str] = []
    for i, rule in enumerate(retrieved, start=1):
        ls = rule.logsource
        ls_text = ", ".join(
            f"{k}={v}"
            for k, v in {
                "category": ls.category,
                "product": ls.product,
                "service": ls.service,
            }.items()
            if v
        ) or "logsource=unknown"
        tags = ", ".join(rule.attack_tags[:6]) if rule.attack_tags else "none"
        lines.append(
            f"- R{i}: rule_id={rule.rule_id} | title={_scalar(rule.title)} | {ls_text} | tags={tags}"
        )
    return "\n".join(lines) if lines else "- (no retrieved rules)"


def _format_issues(issues: Iterable[ValidationIssue]) -> str:
    lines: list[str] = []
    for issue in issues:
        loc = f" line={issue.line}" if issue.line is not None else ""
        lines.append(f"- [{issue.stage}] {issue.code}{loc}: {_scalar(issue.message)}")
    return "\n".join(lines) if lines else "- (none)"


def build_prompt(scenario: Scenario, retrieved: list[RetrievedRule], issues: list[ValidationIssue]) -> str:
    """Build a strict prompt asking for one valid Sigma YAML rule only."""
    ls = scenario.logsource.model_dump(exclude_none=True)
    tags = [f"attack.{scenario.technique.lower()}"]
    ls_yaml = "\n".join(f"  {k}: {v}" for k, v in ls.items()) or "  product: windows"
    return f"""You are a detection engineer. Generate exactly ONE valid Sigma YAML rule for the scenario below.

PROMPT_VERSION: {PROMPT_VERSION}

OUTPUT RULES (mandatory):
- Output ONLY YAML. No prose. No Markdown fences. No explanations.
- Produce a single Sigma rule document (one YAML mapping) with these top-level keys:
  title, id, status, description, logsource, detection, tags, level.
- detection MUST contain named selection(s) and a condition string.
- Use only the supported Sigma subset:
  - simple boolean condition with selections and and/or/not
  - no count(), no near, no timeframe correlation, no aggregation pipes
  - no |base64offset, no |windash, no |expand
- Use the exact scenario logsource values.
- Use the scenario ATT&CK technique tag.
- Lines labeled malicious are the positive examples: your selection MUST match those lines and must NOT match benign lines.
- Every field name in selection MUST appear in the malicious lines above (for example EventID or TargetUserName if present there). Never invent or borrow a field from another log source.
- Values must come from the malicious lines above or the scenario description. Never reuse a field or value from another scenario or from general knowledge.
- Prefer the most specific distinctive tokens from the malicious lines (suspicious arguments, flags, user names, registry keys) instead of generic executable paths that benign events may also contain.
- Use Sigma field modifier syntax in field keys: `Field|contains: value`, `Field|startswith: value`, `Field|endswith: value`, or plain `Field: value`. Never merge the modifier into the value.
- Numeric fields such as EventID MUST use a plain exact match taken from the malicious lines, never a modifier like `|contains` on a number.
- NEVER write function-style values such as `Field: contains('...')`.
- Do not copy truncated event values or literal `...`; keep values short and exact.
- Do not invent evidence or proof fields; the pipeline adds evidence separately.
- The `id` field MUST be a valid UUID such as `5f2d4d23-1234-4567-8901-0123456789ab` (you may reuse this exact value).

SYNTAX REMINDER (no concrete fields or values here; take them ONLY from the malicious lines below):
- Field key with modifier: FieldName|contains followed by a value taken from the malicious lines.
- Field key without modifier: FieldName followed by an exact value taken from the malicious lines.
- Condition references the selection name.

REQUIRED SKELETON (replace every <...> placeholder with scenario-specific values; never output angle brackets):
title: SigmaForge draft - {_scalar(scenario.technique)}
id: 5f2d4d23-1234-4567-8901-0123456789ab
status: experimental
description: {_scalar(scenario.description)}
logsource:
{ls_yaml}
detection:
  selection:
    <EventField>: '<value from a malicious line>'
  condition: selection
tags:
  - attack.{scenario.technique.lower()}
level: medium

SCENARIO:
- scenario_id: {_scalar(scenario.scenario_id)}
- technique: {_scalar(scenario.technique)}
- description: {_scalar(scenario.description)}
- logsource: {ls}
- required tags: {tags}
- event_count: {len(scenario.events)}

SCENARIO EVENTS (summary only):
{_format_events(scenario)}

RETRIEVED SIGMA EXAMPLES (style/reference only; do not copy blindly):
{_format_retrieved(retrieved)}

PREVIOUS VALIDATION ISSUES TO FIX (if any):
{_format_issues(issues)}

Return only the complete Sigma YAML rule now."""
