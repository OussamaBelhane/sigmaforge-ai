"""Prompt v3 : sortie JSON structuree, exemples de developpement uniquement.

Le prompt ne recoit jamais les evenements de test. Il expose au modele :
- les metadonnees du scenario ;
- un resume statistique des champs calcule sur le split de developpement ;
- quelques positifs et negatifs difficiles du developpement ;
- les metadonnees (et si possible la structure des champs) des regles SigmaHQ
  retrievees, sans les valeurs de detection ;
- un eventuel retour d'erreur de compilation ou de revision.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

import yaml

from contract.models import RetrievedRule, Scenario
from llm.sigma_compiler import (
    IDENTITY_FIELDS,
    PREFERRED_FIELDS,
    VOLATILE_FIELDS,
    allowed_fields,
)

PROMPT_VERSION = "sigma-prompt-v3-structured"
MAX_POS_EXAMPLES = 5
MAX_NEG_EXAMPLES = 4
MAX_VALUE_CHARS = 150
MAX_PATTERN_CHARS = 55

_STOPWORDS = {
    "windows", "system32", "microsoft", "system", "users", "user", "program",
    "files", "local", "true", "false", "none", "security", "operational",
    "sysmon", "information", "computer", "currentversion", "microsoft",
}
_TOKEN_RE = re.compile(r"[a-z0-9_]{3,}", re.IGNORECASE)


def _scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool)) and value is not None


def _short(value: Any, limit: int = MAX_VALUE_CHARS) -> Any:
    if isinstance(value, str):
        text = value.replace("\r", " ").replace("\n", " ")
        return text[:limit]
    return value


def _display_fields(scenario: Scenario) -> list[str]:
    available: set[str] = set()
    for ev in scenario.events:
        for key, value in ev.event.items():
            if key.lower() in VOLATILE_FIELDS or key.lower() in IDENTITY_FIELDS:
                continue
            if _scalar(value) and str(value).strip():
                available.add(key)
    ordered = [f for f in PREFERRED_FIELDS if f in available]
    return ordered[:7]


def _event_view(event: dict[str, Any], fields: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in fields:
        if key in event and _scalar(event[key]) and str(event[key]).strip():
            out[key] = _short(event[key])
    return out


def _format_event(event: Any, fields: list[str]) -> str:
    payload = event if isinstance(event, dict) else _event_view(event.event, fields)
    return json.dumps(payload, ensure_ascii=False)


def _evenly_spaced(items: list[Any], limit: int) -> list[Any]:
    if len(items) <= limit:
        return list(items)
    if limit <= 1:
        return [items[0]]
    indices = [round(i * (len(items) - 1) / (limit - 1)) for i in range(limit)]
    out: list[Any] = []
    for i in indices:
        if items[i] not in out:
            out.append(items[i])
    return out


def _tokens(event: dict[str, Any], fields: list[str]) -> set[str]:
    out: set[str] = set()
    for key in fields:
        value = event.get(key)
        if not _scalar(value):
            continue
        for tok in _TOKEN_RE.findall(str(value).lower()):
            if len(tok) >= 3 and tok not in _STOPWORDS:
                out.add(tok)
    return out


def _signature(event: dict[str, Any], fields: list[str]) -> tuple[str, ...]:
    return tuple(f"{k}={str(event.get(k))[:80]}" for k in fields if k in event)


def select_dev_examples(scenario: Scenario) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Selection deterministe d'exemples de developpement (jamais le test).

    Retourne deux listes de dictionnaires deja tronques pour le prompt.
    """
    fields = _display_fields(scenario)
    positives = [ev for ev in scenario.events if ev.label == "malicious"]
    negatives = [ev for ev in scenario.events if ev.label != "malicious"]

    selected_pos = _evenly_spaced(positives, MAX_POS_EXAMPLES)
    pos_views = [_event_view(ev.event, fields) for ev in selected_pos]
    pos_tokens: set[str] = set()
    for ev in positives:
        pos_tokens |= _tokens(ev.event, fields)

    def hard_score(ev: Any) -> tuple[int, int]:
        tokens = _tokens(ev.event, fields)
        overlap = len(tokens & pos_tokens)
        shared_fields = sum(
            1 for key in fields
            if key in ev.event and any(
                p.event.get(key) == ev.event.get(key) for p in positives
            )
        )
        return (-(overlap + 2 * shared_fields), ev.index)

    ordered_neg = sorted(negatives, key=hard_score)
    selected_neg: list[Any] = []
    seen_sig: set[tuple[str, ...]] = set()

    # 5 negatifs les plus proches des positifs (faux positifs potentiels).
    for ev in ordered_neg:
        sig = _signature(ev.event, fields)
        if sig in seen_sig:
            continue
        seen_sig.add(sig)
        selected_neg.append(ev)
        if len(selected_neg) >= min(2, MAX_NEG_EXAMPLES):
            break

    # 3 negatifs diversifies pour montrer la variete des evenements normaux.
    remaining = [ev for ev in negatives if ev not in selected_neg]
    remaining_ordered = sorted(remaining, key=lambda ev: ev.index)
    for ev in _evenly_spaced(remaining_ordered, MAX_NEG_EXAMPLES - len(selected_neg)):
        sig = _signature(ev.event, fields)
        if sig in seen_sig:
            continue
        seen_sig.add(sig)
        selected_neg.append(ev)
        if len(selected_neg) >= MAX_NEG_EXAMPLES:
            break
    neg_views = [_event_view(ev.event, fields) for ev in selected_neg]
    return pos_views, neg_views


def _top_values(values: list[str], limit: int = 3) -> str:
    counts = Counter(v[:MAX_PATTERN_CHARS] for v in values)
    return ", ".join(f"'{v}' x{n}" for v, n in counts.most_common(limit))


def _format_patterns(scenario: Scenario) -> str:
    fields = _display_fields(scenario)
    positives = [ev for ev in scenario.events if ev.label == "malicious"]
    negatives = [ev for ev in scenario.events if ev.label != "malicious"]
    ranked: list[tuple[int, int, int, str]] = []
    for idx, field_name in enumerate(fields):
        pos_vals = [str(ev.event[field_name]) for ev in positives
                    if field_name in ev.event and _scalar(ev.event[field_name])
                    and str(ev.event[field_name]).strip()]
        if len(pos_vals) < max(1, round(0.5 * len(positives))):
            continue
        neg_vals = [str(ev.event[field_name]) for ev in negatives
                    if field_name in ev.event and _scalar(ev.event[field_name])
                    and str(ev.event[field_name]).strip()]
        pos_counter = Counter(v[:MAX_PATTERN_CHARS] for v in pos_vals)
        neg_counter = Counter(v[:MAX_PATTERN_CHARS] for v in neg_vals)
        pos_top = pos_counter.most_common(1)[0][0] if pos_counter else ""
        neg_top = neg_counter.most_common(1)[0][0] if neg_counter else ""
        # Priorite aux champs dont la valeur majoritaire differe entre positifs et negatifs.
        different = 0 if pos_top != neg_top else 1
        ranked.append((different, len(pos_counter), idx, field_name))
    ranked.sort()
    lines: list[str] = []
    for _, _, _, field_name in ranked[:4]:
        pos_vals = [str(ev.event[field_name]) for ev in positives
                    if field_name in ev.event and _scalar(ev.event[field_name])
                    and str(ev.event[field_name]).strip()]
        neg_vals = [str(ev.event[field_name]) for ev in negatives
                    if field_name in ev.event and _scalar(ev.event[field_name])
                    and str(ev.event[field_name]).strip()]
        pos_distinct = len(set(pos_vals))
        distinct_hint = f", {pos_distinct} distinctes" if pos_distinct > 2 else ""
        lines.append(
            f"- {field_name}: pos {len(pos_vals)}/{len(positives)} "
            f"[{_top_values(pos_vals, 2)}{distinct_hint}] ; "
            f"neg {len(neg_vals)}/{len(negatives)} [{_top_values(neg_vals, 1)}]"
        )
    return "\n".join(lines) if lines else "- (aucun motif simple disponible)"


def _detection_structure(rule: RetrievedRule) -> str:
    """Resume les champs et modificateurs d'une regle retrievee, sans ses valeurs."""
    try:
        from rag.config import path

        rule_path: Path = path("sigmahq") / rule.path
        if not rule_path.exists():
            return ""
        doc = next((d for d in yaml.safe_load_all(rule_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)), None)
        if not isinstance(doc, dict):
            return ""
        detection = doc.get("detection")
        if not isinstance(detection, dict):
            return ""
        keys: list[str] = []

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    if k in ("condition", "timeframe"):
                        continue
                    if "|" in str(k):
                        keys.append(str(k))
                    walk(v)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        for name, sel in detection.items():
            if name not in ("condition", "timeframe"):
                walk(sel)
        unique = list(dict.fromkeys(keys))[:8]
        return ", ".join(unique)
    except Exception:  # noqa: BLE001 - un index de regle absent ne bloque pas le prompt
        return ""


def _format_retrieved(retrieved: Iterable[RetrievedRule]) -> str:
    lines: list[str] = []
    for i, rule in enumerate(retrieved, start=1):
        ls = rule.logsource
        ls_text = ", ".join(
            f"{k}={v}" for k, v in {
                "category": ls.category, "product": ls.product, "service": ls.service,
            }.items() if v
        ) or "logsource=unknown"
        tags = ", ".join(rule.attack_tags[:5]) if rule.attack_tags else "none"
        structure = _detection_structure(rule)
        extra = f" ; champs_modificateurs={structure}" if structure else ""
        lines.append(
            f"- R{i}: rule_id={rule.rule_id} | titre={rule.title!r} | {ls_text} | "
            f"tags={tags}{extra}"
        )
    return "\n".join(lines) if lines else "- (aucune regle retrievee)"


def build_spec_prompt(
    scenario: Scenario,
    retrieved: list[RetrievedRule] | None = None,
    feedback: str | None = None,
    *,
    use_rag: bool = True,
) -> str:
    """Construit le prompt de generation ou de revision (dev uniquement)."""
    if not use_rag:
        retrieved = []
    retrieved = list(retrieved or [])
    fields = _display_fields(scenario)
    allowed = sorted(
        name for name in allowed_fields(scenario).values()
        if name.lower() not in IDENTITY_FIELDS
    )
    ls = scenario.logsource.model_dump(exclude_none=True)
    pos_views, neg_views = select_dev_examples(scenario)
    pos_lines = "\n".join(f"- {_format_event(ev, fields)}" for ev in pos_views) or "- (aucun)"
    neg_lines = "\n".join(f"- {_format_event(ev, fields)}" for ev in neg_views) or "- (aucun)"
    allowed_text = ", ".join(allowed)
    retrieval_section = (
        "\nRETRIEVED SIGMAHQ RULES (metadata and field structure only; never copy values "
        "from them, and these rules are not the target):\n"
        + _format_retrieved(retrieved)
        if use_rag and retrieved else "\nRETRIEVED SIGMAHQ RULES: (disabled for this run)"
    )
    feedback_section = ""
    if feedback:
        feedback_section = f"\nFEEDBACK / CORRECTION REQUIRED:\n{feedback}\n"
    return f"""You are a detection engineer. Build a detection specification as JSON.
A deterministic Python compiler turns your JSON into a Sigma YAML rule and validates it.
PROMPT_VERSION: {PROMPT_VERSION}

OUTPUT CONTRACT:
- Return ONLY one JSON object matching the schema. No prose or Markdown.
- Keys: "selection" (1 to 2 clauses, ANDed) and "filter" (0 to 1 clause, optional).
- Clause: {{"field": string, "modifier": "exact"|"contains"|"startswith"|"endswith", "values": [1 to 3 short strings]}}. Keep values under 100 characters.
- Values in one clause are ORed. Rule = selection AND NOT filter.
- Use ONLY fields from ALLOWED FIELDS and values seen in development examples. The compiler rejects unknown fields and invented values.
- NEVER use identity fields (TargetUserName, SubjectUserName, User, SourceUser, TargetDomainName, etc.) in selection; they vary by host and overfit. They are allowed only in filter.
- Prefer generalizable logic: contains/startswith/endswith on command lines, executable paths, registry paths. Keep each value under 120 characters. Do not copy one-off usernames, hostnames, SIDs, paths, GUIDs, timestamps or hashes.
- Keep it simple: 1 to 2 selection clauses and 0 to 1 filter clause (usually none). Every malicious development example must match; benign examples should not. Return compact JSON.
- Use "filter": [] unless the benign development examples clearly require an exclusion. Never invent default accounts, paths or values that do not appear in the development events.

SCENARIO (development split only):
- scenario_id: {scenario.scenario_id}
- technique: {scenario.technique}
- description: {scenario.description}
- logsource: {json.dumps(ls, ensure_ascii=False)}
- development counts: {len(scenario.events)} events, {len(pos_views)} selected malicious examples shown of {sum(ev.label == 'malicious' for ev in scenario.events)} total, {len(neg_views)} selected benign examples shown of {sum(ev.label != 'malicious' for ev in scenario.events)} total

ALLOWED FIELDS (exact names):
{allowed_text}

FIELD PATTERNS (development split only, never test):
{_format_patterns(scenario)}

MALICIOUS DEVELOPMENT EXAMPLES:
{pos_lines}

BENIGN DEVELOPMENT EXAMPLES (hard negatives first):
{neg_lines}
{retrieval_section}
{feedback_section}
Return the JSON detection specification now."""


__all__ = [
    "PROMPT_VERSION", "build_spec_prompt", "select_dev_examples",
]
