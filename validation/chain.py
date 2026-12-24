"""Etage 4 : orchestrateur de la validation a quatre drapeaux (lot A, F3, REQ-06).

validate_yaml (A) -> validate_schema (A) -> parse_sigma (C) -> check_subset (C).
N'eleve jamais d'exception : toute erreur devient une ValidationIssue a code stable.
Un etage n'est execute que si le precedent est valide (sinon son drapeau reste False).
"""
from __future__ import annotations

import yaml

from contract.models import ValidationIssue, ValidationResult
from rag import deps
from validation.schema_validator import validate_schema
from validation.yaml_validator import validate_yaml


def validate(rule_yaml: str) -> ValidationResult:
    """Interface figee J1 : valide une regle Sigma (texte YAML)."""
    res = ValidationResult()
    try:
        issues = validate_yaml(rule_yaml)
        res.issues.extend(issues)
        if issues:
            return res
        res.yaml_ok = True

        issues = validate_schema(yaml.safe_load(rule_yaml))
        res.issues.extend(issues)
        if issues:
            return res
        res.schema_ok = True

        try:
            rule = deps.parse_sigma(rule_yaml)                   # lot C
        except Exception as exc:                                 # noqa: BLE001
            res.issues.append(ValidationIssue(stage="pysigma", code="PYSIGMA-PARSE",
                                              message=f"{type(exc).__name__}: {exc}"))
            return res
        res.pysigma_ok = True

        issues = deps.check_subset(rule)                         # lot C, jamais reimplemente
        res.issues.extend(issues)
        res.subset_ok = not issues
    except Exception as exc:                                     # noqa: BLE001 - filet final
        res.issues.append(ValidationIssue(stage="yaml" if not res.yaml_ok else
                                          "schema" if not res.schema_ok else
                                          "pysigma" if not res.pysigma_ok else "subset",
                                          code="VALIDATION-INTERNAL",
                                          message=f"{type(exc).__name__}: {exc}"))
    return res
