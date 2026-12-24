"""Verification du sous-ensemble Sigma supporte par le moteur (lot C).

Signatures figees :
    check_subset(rule: SigmaRule) -> list[ValidationIssue]

Retourne une liste vide si la regle est dans le sous-ensemble, sinon des issues
stage="subset" avec les codes stables :
    SIGMA-B64     : base64 / base64offset
    SIGMA-WINDASH : windash / windowsdash
    SIGMA-EXPAND  : expand / fieldref / fieldreference
    SIGMA-AGG     : agregation count()
    SIGMA-CORR    : correlation near / timeframe

Fonction pure, sans acces disque et sans exception qui fuit.
"""
from __future__ import annotations

import re
from typing import Any

from contract.models import ValidationIssue

_MODIFIER_CODES = {
    "base64offset": "SIGMA-B64",
    "base64": "SIGMA-B64",
    "windash": "SIGMA-WINDASH",
    "windowsdash": "SIGMA-WINDASH",
    "expand": "SIGMA-EXPAND",
    "fieldref": "SIGMA-EXPAND",
    "fieldreference": "SIGMA-EXPAND",
}

_AGG_RE = re.compile(r"\|\s*count\b|\bcount\s*\(", re.IGNORECASE)
_NEAR_RE = re.compile(r"\|\s*near\b", re.IGNORECASE)


def _issue(code: str, message: str) -> ValidationIssue:
    return ValidationIssue(stage="subset", code=code, message=message)


def _iter_items(detection: Any):
    """Parcourt recursivement les SigmaDetectionItem d'une selection."""
    for item in getattr(detection, "detection_items", []) or []:
        if hasattr(item, "detection_items"):
            yield from _iter_items(item)
        else:
            yield item


def _condition_strings(rule: Any) -> list[str]:
    raw = getattr(getattr(rule, "detection", None), "condition", []) or []
    if isinstance(raw, str):
        raw = [raw]
    out: list[str] = []
    for item in raw:
        # pySigma 2.5 : rule.detection.condition est une liste de chaines.
        out.append(str(getattr(item, "condition", item)))
    return out


def check_subset(rule: Any) -> list[ValidationIssue]:
    """Retourne les constructions hors sous-ensemble utilisees par la regle."""
    issues: list[ValidationIssue] = []
    detection = getattr(rule, "detection", None)
    if detection is None:
        return issues

    seen: set[tuple[str, str]] = set()

    def add(code: str, message: str, key: str) -> None:
        if (code, key) in seen:
            return
        seen.add((code, key))
        issues.append(_issue(code, message))

    for raw in _condition_strings(rule):
        if _AGG_RE.search(raw):
            add("SIGMA-AGG", f"agregation count() non supportee : {raw}", raw)
        if _NEAR_RE.search(raw):
            add("SIGMA-CORR", f"correlation near non supportee : {raw}", raw)

    detections = getattr(detection, "detections", {}) or {}
    for name in detections:
        if str(name).lower() == "timeframe":
            # pySigma 2.5 stocke timeframe comme pseudo-detection nommee timeframe.
            add("SIGMA-CORR", "correlation temporelle (timeframe) non supportee", "timeframe")

    for name, det in detections.items():
        for item in _iter_items(det):
            if str(getattr(item, "field", "")).lower() == "timeframe":
                add("SIGMA-CORR", "correlation temporelle (timeframe) non supportee", str(name))
            for mod in getattr(item, "modifiers", []) or []:
                cname = getattr(mod, "__name__", str(mod))
                if cname.startswith("Sigma"):
                    cname = cname[len("Sigma"):]
                if cname.endswith("Modifier"):
                    cname = cname[:-len("Modifier")]
                key = cname.lower()
                code = _MODIFIER_CODES.get(key)
                if code:
                    add(code, f"modificateur {key} non supporte (selection {name})", str(name))
    return issues


__all__ = ["check_subset"]
