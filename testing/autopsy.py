"""Autopsie d'une regle Sigma : nomme la clause exacte qui declenche (lot C).

    explain(event, rule) -> str | None
    explain_details(event, rule) -> list[ClauseMatch]

La clause retournee est celle qui contribue reellement au resultat True du
matcher : selection, champ, modificateurs et valeur. Les branches negatives
(`not filter`) ne sont pas presentees comme clause fautive.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaCasedString, SigmaNull, SigmaNumber, SigmaString

from contract.models import AnnotatedEvent
from testing.matcher import _normalize_event, _value_match, match


@dataclass(frozen=True)
class ClauseMatch:
    """Description structuree d'une feuille de detection satisfaite par l'evenement."""

    selection: str | None
    field: str | None
    modifiers: tuple[str, ...]
    value: str
    clause: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "selection": self.selection,
            "field": self.field,
            "modifiers": list(self.modifiers),
            "value": self.value,
            "clause": self.clause,
        }


def _format_value(value: Any) -> str:
    if isinstance(value, SigmaNull):
        return "null"
    if isinstance(value, SigmaNumber):
        return str(value.number)
    if isinstance(value, SigmaString):
        return f'"{str(value)}"'
    return f'"{value}"'


def _modifier_names(modifiers: Any) -> tuple[str, ...]:
    names: list[str] = []
    for mod in modifiers or []:
        name = getattr(mod, "__name__", str(mod))
        if name.startswith("Sigma"):
            name = name[len("Sigma"):]
        if name.endswith("Modifier"):
            name = name[:-len("Modifier")]
        low = name.lower()
        if low in ("casesensitive", "case_sensitive"):
            low = "cased"
        if low not in names:
            names.append(low)
    return tuple(names)


def _find_item(rule: SigmaRule | None, selection: str | None, field: str | None,
               value: Any) -> Any:
    if rule is None or not selection or field is None:
        return None
    det = getattr(rule.detection, "detections", {}).get(selection)
    if det is None:
        return None
    for item in getattr(det, "detection_items", []):
        if str(getattr(item, "field", "")) != str(field):
            continue
        values = getattr(item, "value", [])
        if not isinstance(values, list):
            values = [values]
        for candidate in values:
            if candidate is value or repr(candidate) == repr(value):
                return item
    return None


def _selection_name(node: Any) -> str | None:
    parent = getattr(node, "parent", None)
    for _ in range(10):
        if parent is None:
            return None
        ident = getattr(parent, "identifier", None)
        if ident:
            return str(ident)
        parent = getattr(parent, "parent", None)
    return None


def _make_clause(rule: SigmaRule, node: Any, field: str | None,
                 value: Any, selection: str | None = None) -> ClauseMatch:
    sel = selection or _selection_name(node)
    if not sel:
        # Filet : retrouve une selection dont un item correspond au champ
        for name, det in getattr(rule.detection, "detections", {}).items():
            for item in getattr(det, "detection_items", []):
                if field is not None and str(getattr(item, "field", "")) != str(field):
                    continue
                vals = getattr(item, "value", [])
                vals = vals if isinstance(vals, list) else [vals]
                if any(v is value or repr(v) == repr(value) for v in vals):
                    sel = str(name)
                    break
            if sel:
                break
    item = _find_item(rule, sel, field, value)
    mods = _modifier_names(getattr(item, "modifiers", None))
    if isinstance(value, SigmaCasedString) and "cased" not in mods:
        mods = mods + ("cased",)
    fld = str(field) if field is not None else "*"
    val = _format_value(value)
    left = f"{sel}.{fld}" if sel else fld
    if mods:
        left += "|" + "|".join(mods)
    return ClauseMatch(sel, field, mods, val, f"{left} = {val}")


def _witness(node: Any, event: Mapping[str, Any], rule: SigmaRule) -> tuple[bool, list[ClauseMatch]]:
    if isinstance(node, ConditionAND):
        results = []
        witnesses: list[ClauseMatch] = []
        for arg in node.args:
            ok, ws = _witness(arg, event, rule)
            if not ok:
                return False, []
            results.append(ok)
            witnesses.extend(ws)
        return all(results), witnesses
    if isinstance(node, ConditionOR):
        ok_any = False
        witnesses = []
        for arg in node.args:
            ok, ws = _witness(arg, event, rule)
            if ok:
                ok_any = True
                witnesses.extend(ws)
        return ok_any, witnesses if ok_any else []
    if isinstance(node, ConditionNOT):
        ok, _ = _witness(node.args[0], event, rule)
        return (not ok), []
    if isinstance(node, ConditionFieldEqualsValueExpression):
        ok = _value_match(node.value, event.get(node.field))
        if not ok:
            return False, []
        return True, [_make_clause(rule, node, node.field, node.value)]
    if isinstance(node, ConditionValueExpression):
        matched_field = None
        for field, actual in event.items():
            if _value_match(node.value, actual):
                matched_field = str(field)
                break
        if matched_field is None:
            return False, []
        clause = _make_clause(rule, node, matched_field, node.value)
        return True, [clause]
    raise NotImplementedError(
        f"condition pySigma non supportee par l'autopsie : {type(node).__name__}"
    )


def explain_details(event: dict[str, Any] | AnnotatedEvent,
                    rule: SigmaRule) -> list[ClauseMatch]:
    """Retourne les clauses satisfaites qui expliquent le declenchement de la regle."""
    normalized = _normalize_event(event)
    if not match(rule, normalized):
        return []
    clauses: list[ClauseMatch] = []
    seen: set[str] = set()
    for cond in getattr(rule.detection, "parsed_condition", []):
        raw = str(getattr(cond, "condition", ""))
        low = raw.lower()
        if "|" in raw or "count(" in low or "near " in low:
            continue
        try:
            tree = cond.parse()
        except Exception:
            continue
        ok, ws = _witness(tree, normalized, rule)
        if ok:
            for clause in ws:
                if clause.clause not in seen:
                    seen.add(clause.clause)
                    clauses.append(clause)
    return clauses


def explain(event: dict[str, Any] | AnnotatedEvent, rule: SigmaRule) -> str | None:
    """Retourne un texte lisible de la clause fautive, ou None si la regle ne matche pas."""
    normalized = _normalize_event(event)
    if not match(rule, normalized):
        return None
    details = explain_details(normalized, rule)
    if details:
        return "; ".join(detail.clause for detail in details)
    raw_conditions = [str(c) for c in getattr(rule.detection, "condition", [])]
    return "condition: " + ", ".join(raw_conditions)


__all__ = ["ClauseMatch", "explain", "explain_details"]
