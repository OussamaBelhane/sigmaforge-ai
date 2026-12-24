"""Helpers de la suite de conformite du sous-ensemble Sigma (lot C).

Le tableau de reference est le §05 de l'architecture :
  constructions supportees : map de detection (ET), liste de valeurs (OU),
  selection liste de maps (OU), and/or/not/parentheses, 1 of sel*, all of them,
  modificateurs contains/startswith/endswith/all/cased ;
  constructions refusees : base64offset/base64 (SIGMA-B64), windash/windowsdash
  (SIGMA-WINDASH), expand/fieldref/fieldreference (SIGMA-EXPAND),
  agregation count() (SIGMA-AGG), correlation near/timeframe (SIGMA-CORR).

Ce module ne contient aucun etat ni acces disque ; il fournit des constantes et
un constructeur de regle YAML pour les tests de tests/test_sigma_subset.py et
tests/test_lot_c.py.
"""
from __future__ import annotations

import yaml

SUPPORTED_CONSTRUCTS = (
    "detection_map_and",
    "value_list_or",
    "selection_list_or",
    "boolean_and_or_not",
    "one_of_selection_wildcard",
    "all_of_them",
    "string_operators",
    "all_and_cased_modifiers",
)

REFUSED_CODES = {
    "SIGMA-B64": ("base64", "base64offset"),
    "SIGMA-WINDASH": ("windash", "windowsdash"),
    "SIGMA-EXPAND": ("expand", "fieldref", "fieldreference"),
    "SIGMA-AGG": ("count()", "| count"),
    "SIGMA-CORR": ("near", "timeframe"),
}

VALID_RULE_HEADER = {
    "title": "Conformance test rule",
    "id": "77777777-7777-4777-8777-777777777777",
    "status": "experimental",
    "logsource": {"category": "process_creation", "product": "windows"},
    "level": "medium",
}


def build_rule(detection: dict, *, logsource: dict | None = None,
               overrides: dict | None = None) -> str:
    """Construit une regle Sigma YAML valide pour un bloc detection donne."""
    data = dict(VALID_RULE_HEADER)
    if logsource is not None:
        data["logsource"] = logsource
    if overrides:
        data.update(overrides)
    data["detection"] = detection
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


__all__ = ["SUPPORTED_CONSTRUCTS", "REFUSED_CODES", "VALID_RULE_HEADER", "build_rule"]
