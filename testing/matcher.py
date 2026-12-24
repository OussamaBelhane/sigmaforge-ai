"""Analyse pySigma et evaluation d'une regle Sigma sur un evenement JSON (lot C).

point d'entree officiel du moteur de test :
    parse_sigma(rule_yaml) -> SigmaRule
    match(rule, event) -> bool

Le matcher travaille sur l'arbre de conditions produit par pySigma. Il ne
reimplemente pas le parseur YAML Sigma. Toute construction hors du sous-ensemble
documente (agregations, correlations, modificateurs d'encodage) est refusee en
amont par validation/subset_check.py.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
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


class SigmaParseError(ValueError):
    """Erreur typee levee quand une regle Sigma ne peut pas etre analysee."""


def _normalize_event(event: object) -> dict[str, Any]:
    """Accepte un dict JSON ou un AnnotatedEvent du contrat et retourne un dict."""
    if isinstance(event, AnnotatedEvent):
        return dict(event.event)
    if isinstance(event, Mapping):
        return dict(event)
    inner = getattr(event, "event", None)
    if isinstance(inner, Mapping):
        return dict(inner)
    raise TypeError("event doit etre un dict JSON ou un AnnotatedEvent")


def parse_sigma(rule_yaml: str) -> SigmaRule:
    """Analyse une regle Sigma YAML avec pySigma 2.5 et retourne un SigmaRule.

    Leve SigmaParseError si le YAML Sigma est invalide. Les conditions a syntaxe
    pipe (agregation/correlation) ne sont pas parsees ici : pySigma 2.5 les a
    depreciees, et check_subset doit pouvoir emettre SIGMA-AGG / SIGMA-CORR.
    """
    if not isinstance(rule_yaml, str) or not rule_yaml.strip():
        raise SigmaParseError("regle Sigma vide ou de type invalide")
    try:
        rule = SigmaRule.from_yaml(rule_yaml)
    except Exception as exc:  # pySigma leve plusieurs classes d'erreurs
        raise SigmaParseError(f"regle Sigma invalide : {exc}") from exc
    if getattr(rule, "errors", None):
        charge = "; ".join(str(err) for err in rule.errors)
        raise SigmaParseError(f"regle Sigma invalide : {charge}")
    for cond in getattr(rule.detection, "parsed_condition", []):
        raw = str(getattr(cond, "condition", ""))
        low = raw.lower()
        if "|" in raw or "count(" in low or "near " in low:
            continue
        try:
            cond.parse()
        except Exception as exc:
            raise SigmaParseError(f"condition Sigma invalide : {exc}") from exc
    return rule


def _value_match(value: Any, actual: Any) -> bool:
    """Compare une valeur pySigma (str, regex, nombre, null) a une valeur JSON."""
    if isinstance(value, SigmaNull):
        return actual is None
    if actual is None:
        return False
    if isinstance(value, SigmaNumber):
        try:
            return float(actual) == float(value.number)
        except (TypeError, ValueError):
            return str(actual) == str(value.number)
    if isinstance(value, SigmaString):
        rx = str(value.to_regex().regexp)
        flags = 0 if isinstance(value, SigmaCasedString) else re.IGNORECASE
        return re.fullmatch(rx, str(actual), flags | re.DOTALL) is not None
    return str(actual).lower() == str(value).lower()


def _eval(node: Any, event: Mapping[str, Any]) -> bool:
    """Evalue recursivement un noeud de condition pySigma sur un evenement."""
    if isinstance(node, ConditionAND):
        return all(_eval(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _value_match(node.value, event.get(node.field))
    if isinstance(node, ConditionValueExpression):
        return any(_value_match(node.value, value) for value in event.values())
    raise NotImplementedError(
        f"condition pySigma non supportee par le matcher : {type(node).__name__}"
    )


def match(rule: SigmaRule, event: dict[str, Any] | AnnotatedEvent) -> bool:
    """Retourne True si l'evenement satisfait au moins une condition de la regle."""
    if not isinstance(rule, SigmaRule):
        raise TypeError("rule doit etre un SigmaRule retourne par parse_sigma()")
    normalized = _normalize_event(event)
    for cond in getattr(rule.detection, "parsed_condition", []):
        try:
            tree = cond.parse()
        except Exception as exc:
            raise SigmaParseError(
                f"condition non evaluable (hors sous-ensemble) : {exc}"
            ) from exc
        if _eval(tree, normalized):
            return True
    return False


__all__ = ["SigmaParseError", "parse_sigma", "match"]
