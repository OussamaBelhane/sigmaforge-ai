"""Lecture de config.yaml (chemins relatifs a la racine du depot)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


@lru_cache(maxsize=1)
def load_config() -> dict:
    with open(ROOT / "config.yaml", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def path(key: str) -> Path:
    return ROOT / load_config()["paths"][key]


def holdout_ids() -> dict[str, str]:
    return dict(load_config()["holdout"])
