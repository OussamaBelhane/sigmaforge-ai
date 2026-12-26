"""Prompt v3 YAML brut : même information que le prompt structuré, sortie YAML.

Utilisé uniquement pour l'ablation de représentation : mêmes exemples de
développement, même retrieval, même modèle, mais le modèle doit écrire lui-même
le YAML Sigma au lieu de produire une spécification JSON compilée.
"""
from __future__ import annotations

import json

from contract.models import RetrievedRule, Scenario
from llm.sigma_compiler import allowed_fields
from prompts.sigma_v3 import (
    _display_fields,
    _format_event,
    _format_patterns,
    _format_retrieved,
    select_dev_examples,
)

RAW_YAML_PROMPT_VERSION = "sigma-prompt-v3-yaml-raw"


def build_raw_yaml_prompt(
    scenario: Scenario,
    retrieved: list[RetrievedRule] | None = None,
    feedback: str | None = None,
) -> str:
    fields = _display_fields(scenario)
    pos_views, neg_views = select_dev_examples(scenario)
    pos_lines = "\n".join(f"- {_format_event(ev, fields)}" for ev in pos_views) or "- (aucun)"
    neg_lines = "\n".join(f"- {_format_event(ev, fields)}" for ev in neg_views) or "- (aucun)"
    retrieved = list(retrieved or [])
    ls = scenario.logsource.model_dump(exclude_none=True)
    allowed = sorted(allowed_fields(scenario).values())
    feedback_section = f"\nFEEDBACK / CORRECTION REQUIRED:\n{feedback}\n" if feedback else ""
    return f"""You are a detection engineer. Write ONE complete valid Sigma YAML rule.
PROMPT_VERSION: {RAW_YAML_PROMPT_VERSION}

OUTPUT CONTRACT:
- Output ONLY the Sigma YAML rule. No prose, no Markdown fences.
- Required top-level keys: title, id, status, description, logsource, detection, tags, level.
- Use the exact logsource of the scenario and the ATT&CK tag attack.{scenario.technique.lower()}.
- The id must be a valid UUID (for example 5f2d4d23-1234-4567-8901-0123456789ab).
- Use only fields from ALLOWED FIELDS and values that appear in the development events.
- Do NOT use identity fields (TargetUserName, SubjectUserName, User, TargetDomainName, etc.) in the selection.
- Use the supported Sigma subset: exact values, starts with / ends with / contains modifiers, boolean and/or/not, selection and optional filter. No aggregation, no correlation, no base64/windash modifiers.
- Use Sigma field-modifier syntax in the key, for example Field|contains: value. Numeric fields must stay plain exact values.
- Prefer generalizable tokens (for example a short command-line flag or executable suffix) over long unique paths copied from one event.
- Every malicious development example must match; benign examples should not. Keep the rule compact.

SCENARIO (development split only):
- scenario_id: {scenario.scenario_id}
- technique: {scenario.technique}
- description: {scenario.description}
- logsource: {json.dumps(ls, ensure_ascii=False)}

ALLOWED FIELDS (exact names):
{", ".join(allowed)}

FIELD PATTERNS (development split only):
{_format_patterns(scenario)}

MALICIOUS DEVELOPMENT EXAMPLES:
{pos_lines}

BENIGN DEVELOPMENT EXAMPLES (hard negatives first):
{neg_lines}

RETRIEVED SIGMAHQ RULES (metadata only, never copy values):
{_format_retrieved(retrieved) if retrieved else "- (disabled)"}
{feedback_section}
Return only the complete Sigma YAML rule now."""


__all__ = ["RAW_YAML_PROMPT_VERSION", "build_raw_yaml_prompt"]
