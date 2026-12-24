"""Garde-fou anti-fuite L1 : identification des regles cibles (lot C, §4.8).

Contrat fige avec le lot A :
    exclude_holdout(rule_paths: list[str]) -> list[str]

La fonction retourne la liste TRIEE et DEDOUBLONNEE des rule_id exclus parmi les
chemins fournis. Elle n'ecrit AUCUN fichier : scripts/build_index.py (lot A) est
le seul ecrivain de holdout_manifest.json, apres avoir verifie que la liste
correspond exactement aux cinq identifiants de config.yaml.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from rag.config import holdout_ids


def exclude_holdout(rule_paths: list[str]) -> list[str]:
    """Retourne les rule_id cibles exclus, tries et uniques, parmi rule_paths."""
    targets = {str(v) for v in holdout_ids().values()}
    found: set[str] = set()
    for raw_path in rule_paths or []:
        try:
            path = Path(raw_path)
            with path.open(encoding="utf-8") as fh:
                for doc in yaml.safe_load_all(fh):
                    if not isinstance(doc, dict):
                        continue
                    rid = doc.get("id")
                    if rid is None:
                        continue
                    rid_s = str(rid)
                    if rid_s in targets:
                        found.add(rid_s)
        except (OSError, UnicodeError, yaml.YAMLError):
            continue
    return sorted(found)


__all__ = ["exclude_holdout"]
