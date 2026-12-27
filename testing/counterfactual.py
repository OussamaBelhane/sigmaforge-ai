"""Counterfactual explanations for generated Sigma rules.

For a rule and an event, this module answers two questions:
1. Which clauses fired?
2. What is the minimal single-field change, using a real value observed in an
   event of the opposite label, that flips the rule decision?

All counterfactual values come from events in the provided scenario, so each
explanation is traceable to a real dataset value.
"""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import yaml

from contract.models import Scenario
from testing.autopsy import explain, explain_details
from testing.matcher import match, parse_sigma

_MAX_FIELD_CANDIDATES = 80


def rule_fields(rule_yaml: str) -> list[str]:
    """Return the ordered field names appearing in the detection selections."""
    try:
        doc = yaml.safe_load(rule_yaml)
    except Exception:  # noqa: BLE001
        return []
    if not isinstance(doc, dict):
        return []
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        return []
    out: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key) in ("condition", "timeframe"):
                    continue
                field = str(key).split("|", 1)[0]
                if field and field not in out:
                    out.append(field)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for name, selection in detection.items():
        if name not in ("condition", "timeframe"):
            walk(selection)
    return out


def decision_trace(rule_yaml: str, event: dict[str, Any]) -> dict[str, Any]:
    """Explain whether and where the rule fires on one event."""
    try:
        rule = parse_sigma(rule_yaml)
    except Exception as exc:  # noqa: BLE001
        return {"matched": False, "error": f"{type(exc).__name__}: {exc}",
                "explanation": None, "clauses": []}
    matched = match(rule, event)
    clauses = [c.as_dict() for c in explain_details(event, rule)] if matched else []
    return {
        "matched": matched,
        "error": None,
        "explanation": explain(event, rule) if matched else None,
        "clauses": clauses,
    }


def _candidate_values(
    scenario: Scenario, field: str, original: Any, target_label: str
) -> list[tuple[Any, int]]:
    """Real values of a field from opposite-label events, shortest first."""
    seen: set[str] = set()
    values: list[tuple[Any, int]] = []
    for ev in scenario.events:
        if ev.label != target_label:
            continue
        if field not in ev.event:
            continue
        value = ev.event.get(field)
        if not isinstance(value, (str, int, float, bool)) or value is None:
            continue
        key = str(value)
        if not key.strip() or key == str(original) or key in seen:
            continue
        seen.add(key)
        values.append((value, ev.index))
    values.sort(key=lambda item: (len(str(item[0])), item[1]))
    if len(values) > _MAX_FIELD_CANDIDATES:
        step = len(values) / _MAX_FIELD_CANDIDATES
        values = [values[int(i * step)] for i in range(_MAX_FIELD_CANDIDATES)]
    return values


def minimal_counterfactuals(
    rule_yaml: str,
    event: dict[str, Any],
    scenario: Scenario,
    *,
    max_results: int = 5,
) -> list[dict[str, Any]]:
    """Find single-field edits that flip the rule decision.

    When the rule matches, replacements come from benign events and the result
    is a safe counterfactual. When the rule does not match, replacements come
    from malicious events and the result is an attack-side counterfactual.
    """
    try:
        rule = parse_sigma(rule_yaml)
    except Exception:  # noqa: BLE001
        return []
    current = match(rule, event)
    target_label = "benign" if current else "malicious"
    fields = rule_fields(rule_yaml) or list(event.keys())
    results: list[dict[str, Any]] = []
    for field in fields:
        if field not in event and field not in rule_fields(rule_yaml):
            continue
        original = event.get(field)
        for replacement, source_index in _candidate_values(
            scenario, field, original, target_label
        ):
            modified = dict(event)
            modified[field] = replacement
            try:
                after = match(rule, modified)
            except Exception:  # noqa: BLE001
                continue
            if after != current:
                results.append({
                    "field": field,
                    "original": original,
                    "replacement": replacement,
                    "before": current,
                    "after": after,
                    "source_event_index": source_index,
                    "source_label": target_label,
                })
                break
        if len(results) >= max_results:
            break
    return results


def explain_case(
    rule_yaml: str,
    event: dict[str, Any],
    scenario: Scenario,
    *,
    max_results: int = 5,
) -> dict[str, Any]:
    """Combine decision trace and minimal counterfactuals for one event."""
    trace = decision_trace(rule_yaml, event)
    counterfactuals = minimal_counterfactuals(
        rule_yaml, event, scenario, max_results=max_results
    )
    return {**trace, "counterfactuals": counterfactuals}


def _short(value: Any, limit: int = 80) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[:limit - 3] + "...'"


def format_counterfactual(item: dict[str, Any]) -> str:
    """Plain-language sentence for UI and reports."""
    verdict = "ne détecte plus l'événement" if item.get("before") else "détecte l'événement"
    label_fr = "bénin" if str(item.get("source_label")) == "benign" else "malveillant"
    return (
        f"En clair : si {item['field']} vaut {_short(item['replacement'])} au lieu de "
        f"{_short(item['original'])}, la règle {verdict}. Cette valeur est réelle : "
        f"elle vient de l'événement n°{item['source_event_index']}, classé {label_fr}."
    )


__all__ = [
    "decision_trace", "explain_case", "format_counterfactual",
    "minimal_counterfactuals", "rule_fields",
]
