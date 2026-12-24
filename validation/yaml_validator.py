"""Etage 1 de la validation : YAML sur (lot A).

Refuse : taille excessive (YAML-SIZE), ancres et alias (YAML-ALIAS, protection contre
les bombes d'expansion), syntaxe invalide (YAML-SYNTAX), plusieurs documents
(YAML-MULTIDOC), racine non mappee (YAML-ROOT). Chargement sur uniquement : jamais yaml.load.
"""
from __future__ import annotations

import yaml

from contract.models import ValidationIssue
from rag.config import load_config


def _limits() -> tuple[int, int]:
    cfg = load_config().get("validation", {})
    return int(cfg.get("max_yaml_bytes", 65536)), int(cfg.get("max_yaml_lines", 2000))


def _issue(code: str, msg: str, line: int | None = None) -> ValidationIssue:
    return ValidationIssue(stage="yaml", code=code, message=msg, line=line)


def validate_yaml(text: str) -> list[ValidationIssue]:
    """Retourne la liste des problemes (vide = YAML sur et valide)."""
    if not isinstance(text, str) or not text.strip():
        return [_issue("YAML-EMPTY", "regle vide")]
    max_bytes, max_lines = _limits()
    size = len(text.encode("utf-8"))
    if size > max_bytes:
        return [_issue("YAML-SIZE", f"taille {size} octets > limite {max_bytes}")]
    n_lines = text.count("\n") + 1
    if n_lines > max_lines:
        return [_issue("YAML-SIZE", f"{n_lines} lignes > limite {max_lines}")]

    issues: list[ValidationIssue] = []
    docs = 0
    try:
        for ev in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(ev, yaml.DocumentStartEvent):
                docs += 1
            if isinstance(ev, yaml.AliasEvent):
                issues.append(_issue("YAML-ALIAS", f"alias *{ev.anchor} interdit",
                                     ev.start_mark.line + 1))
            elif getattr(ev, "anchor", None):
                issues.append(_issue("YAML-ALIAS", f"ancre &{ev.anchor} interdite",
                                     ev.start_mark.line + 1))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return [_issue("YAML-SYNTAX", str(getattr(exc, "problem", None) or exc).strip(),
                       mark.line + 1 if mark else None)]
    if issues:
        return issues
    if docs > 1:
        return [_issue("YAML-MULTIDOC", f"{docs} documents YAML, une seule regle attendue")]
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:   # filet de securite
        return [_issue("YAML-SYNTAX", str(exc))]
    if not isinstance(data, dict):
        return [_issue("YAML-ROOT", "la racine doit etre un mapping cle: valeur")]
    return []
