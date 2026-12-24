"""Point unique de branchement des fonctions des lots B et C.

Le lot A APPELLE ces fonctions, il ne les reimplemente pas. Tant que B et C n'ont pas
livre leurs fichiers, des bouchons (stubs_lot_c/, stubs_lot_b/) sont utilises et
`using_stubs()` le signale : le manifeste et l'interface l'affichent.
Le repli ne se declenche que si le module cible est REELLEMENT absent : une erreur
d'import interne a un vrai module B/C remonte au lieu d'etre masquee.
Supprimer les dossiers stubs_* une fois les vrais fichiers integres.
"""
from __future__ import annotations

import importlib
import importlib.util

_STUBS: list[str] = []


def _has_module(name: str) -> bool:
    """Vrai si le module cible existe (sans l'importer)."""
    try:
        return importlib.util.find_spec(name) is not None
    except ModuleNotFoundError:                                # package parent absent
        return False


def _bind(module: str, attr: str, stub_module: str, stub_attr: str, label: str):
    if _has_module(module):
        return getattr(importlib.import_module(module), attr)
    stub = importlib.import_module(stub_module)
    if label not in _STUBS:
        _STUBS.append(label)
    return getattr(stub, stub_attr)


exclude_holdout = _bind("rag.holdout", "exclude_holdout",
                        "stubs_lot_c.holdout", "exclude_holdout", "rag/holdout.py")
parse_sigma = _bind("testing.matcher", "parse_sigma",
                    "stubs_lot_c.matcher", "parse_sigma", "testing/matcher.py")
check_subset = _bind("validation.subset_check", "check_subset",
                     "stubs_lot_c.subset_check", "check_subset", "validation/subset_check.py")
score = _bind("metrics.compute", "score",
              "stubs_lot_c.compute", "score", "metrics/compute.py")


def get_generator():
    """Generator du lot B (gabarit sans modele), sinon bouchon."""
    if _has_module("llm.template_gen"):
        module = importlib.import_module("llm.template_gen")
    else:
        module = importlib.import_module("stubs_lot_b.template_gen")
        if "llm/template_gen.py" not in _STUBS:
            _STUBS.append("llm/template_gen.py")
    return module.TemplateGenerator()


def using_stubs() -> list[str]:
    return list(_STUBS)


__all__ = ["exclude_holdout", "parse_sigma", "check_subset", "score",
           "get_generator", "using_stubs"]
