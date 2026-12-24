"""Etage 2 de la validation : schema Pydantic d'une regle Sigma (lot A).

Codes : SCHEMA-REQUIRED (champ obligatoire absent), SCHEMA-TYPE (mauvais type ou valeur
hors liste), SCHEMA-DETECTION (detection absente, sans condition ou sans selection),
SCHEMA-LOGSOURCE (logsource vide ou incoherente).
"""
from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from contract.models import ValidationIssue

STATUS = ("stable", "test", "experimental", "deprecated", "unsupported")
LEVEL = ("informational", "low", "medium", "high", "critical")
# categories propres a Windows (Sysmon) : un autre product est incoherent
WINDOWS_ONLY_CATEGORIES = {"registry_set", "registry_add", "registry_delete", "registry_event",
                           "registry_rename", "process_access", "image_load", "pipe_created",
                           "wmi_event", "driver_load", "create_remote_thread", "raw_access_thread",
                           "create_stream_hash", "ps_script", "ps_module", "ps_classic_start",
                           "sysmon_status", "sysmon_error", "process_tampering", "dns_query"}
WINDOWS_SERVICES = {"security", "system", "application", "sysmon", "powershell",
                    "powershell-classic", "windefend", "taskscheduler", "wmi", "applocker"}
LINUX_ONLY_SERVICES = {"auditd", "syslog", "auth", "sshd", "sudo", "cron"}


class _LogSource(BaseModel):
    model_config = ConfigDict(extra="allow")
    category: str | None = None
    product: str | None = None
    service: str | None = None
    definition: str | None = None


class SigmaRuleSchema(BaseModel):
    """Champs obligatoires et types d'une regle Sigma (sous-ensemble utile au projet)."""
    model_config = ConfigDict(extra="allow")
    title: str
    logsource: _LogSource
    detection: dict
    id: str | None = None
    status: Literal[STATUS] | None = None
    level: Literal[LEVEL] | None = None
    description: str | None = None
    tags: list[str] | None = None
    falsepositives: list[str] | None = None

    @field_validator("title")
    @classmethod
    def _title(cls, v: str) -> str:
        if not v.strip() or len(v) > 256:
            raise ValueError("titre vide ou > 256 caracteres")
        return v

    @field_validator("id")
    @classmethod
    def _id(cls, v: str | None) -> str | None:
        if v is not None:
            uuid.UUID(str(v))
        return v


def _issue(code: str, msg: str) -> ValidationIssue:
    return ValidationIssue(stage="schema", code=code, message=msg)


def _check_detection(det) -> list[ValidationIssue]:
    if not isinstance(det, dict) or not det:
        return [_issue("SCHEMA-DETECTION", "detection doit etre un mapping non vide")]
    out = []
    cond = det.get("condition")
    if cond is None:
        out.append(_issue("SCHEMA-DETECTION", "detection.condition absente"))
    elif not (isinstance(cond, str) or (isinstance(cond, list) and all(isinstance(c, str) for c in cond))):
        out.append(_issue("SCHEMA-DETECTION", "detection.condition doit etre une chaine"))
    selections = {k: v for k, v in det.items() if k not in ("condition", "timeframe", "fields")}
    if not selections:
        out.append(_issue("SCHEMA-DETECTION", "aucune selection dans detection"))
    for name, sel in selections.items():
        if not isinstance(sel, (dict, list, str, int)) or sel in ({}, [], ""):
            out.append(_issue("SCHEMA-DETECTION", f"selection '{name}' vide ou de type invalide"))
    if isinstance(cond, str) and selections:
        # Les constructions apres "|" (agregation, correlation) relevent de
        # check_subset (lot C), pas du schema de base.
        base = cond.split("|", 1)[0]
        words = {w for w in base.replace("(", " ").replace(")", " ").split() if w}
        names = set(selections)
        unknown = [w for w in words if w and w not in names and w.lower() not in
                   {"and", "or", "not", "of", "1", "all", "them", "any"}
                   and not w.endswith("*") and not w.isdigit()
                   and not any(c in w for c in "<>=") and "(" not in w]
        if unknown:
            out.append(_issue("SCHEMA-DETECTION",
                              f"condition reference des selections inconnues : {sorted(unknown)}"))
    return out


def _check_logsource(ls: _LogSource) -> list[ValidationIssue]:
    vals = {k: getattr(ls, k) for k in ("category", "product", "service")}
    if not any(vals.values()):
        return [_issue("SCHEMA-LOGSOURCE", "logsource sans category, product ni service")]
    out = []
    for k, v in vals.items():
        if v is not None and (v != v.strip().lower() or " " in v):
            out.append(_issue("SCHEMA-LOGSOURCE", f"logsource.{k}='{v}' : minuscules sans espace attendues"))
    cat, prod, svc = vals["category"], vals["product"], vals["service"]
    if cat in WINDOWS_ONLY_CATEGORIES and prod and prod != "windows":
        out.append(_issue("SCHEMA-LOGSOURCE", f"category {cat} n'existe que pour product windows (recu {prod})"))
    if svc in WINDOWS_SERVICES and prod and prod != "windows":
        out.append(_issue("SCHEMA-LOGSOURCE", f"service {svc} incoherent avec product {prod}"))
    if svc in LINUX_ONLY_SERVICES and prod == "windows":
        out.append(_issue("SCHEMA-LOGSOURCE", f"service {svc} incoherent avec product windows"))
    return out


def validate_schema(data: dict) -> list[ValidationIssue]:
    """Retourne la liste des problemes de schema (vide = schema valide)."""
    if not isinstance(data, dict):
        return [_issue("SCHEMA-TYPE", "la regle doit etre un mapping")]
    if "detection" not in data:
        issues = [_issue("SCHEMA-DETECTION", "champ detection absent")]
    else:
        issues = _check_detection(data["detection"])
    try:
        rule = SigmaRuleSchema.model_validate(data)
    except ValidationError as exc:
        for err in exc.errors():
            loc = ".".join(str(x) for x in err["loc"])
            if loc == "detection" and err["type"] == "missing":
                continue                                   # deja signale
            code = "SCHEMA-REQUIRED" if err["type"] == "missing" else (
                "SCHEMA-LOGSOURCE" if loc.startswith("logsource") else "SCHEMA-TYPE")
            issues.append(_issue(code, f"{loc} : {err['msg']}"))
        return issues
    return issues + _check_logsource(rule.logsource)
