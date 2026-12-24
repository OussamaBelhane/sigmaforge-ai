"""Collecteur de dossiers de run horodates (lot C, SF-ARCH-02 §4.6).

RunCollector est l'UNIQUE ecrivain des dossiers de run. Chaque execution cree
un dossier immuable sous runs/ :

    runs/<YYYYMMDDTHHMM_<scenario>_<origin>>/
        manifest.json
        input.json
        retrieved.json
        holdout.json
        prompt.txt
        llm_raw.txt
        candidate_v1.yml
        validation.json
        tests_v1.json
        candidate_v2.yml        (si applicable)
        tests_v2.json           (si applicable)
        evidence.json
        metrics.json
        git_commit.txt

Le collecteur ne juge pas les artefacts : il serialise ce que l'orchestrateur
lui fournit, sans inventer de valeur.
"""
from __future__ import annotations

import json
import platform
import re
import subprocess
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from contract.models import Scenario
from rag.config import ROOT, holdout_ids, load_config

_SAFE_COMPONENT = re.compile(r"[^A-Za-z0-9_.-]+")


def _jsonable(value: Any) -> Any:
    """Convertit modeles Pydantic, dates, chemins et collections en JSON natif."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _safe_component(value: str) -> str:
    cleaned = _SAFE_COMPONENT.sub("_", str(value).strip())
    return cleaned or "run"


def _git_commit() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
            check=True, capture_output=True, text=True, timeout=5,
        )
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _default_embedding_model() -> str:
    manifest = ROOT / "manifest.json"
    if manifest.exists():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("embedding_model"):
                return str(data["embedding_model"])
        except (OSError, json.JSONDecodeError):
            pass
    cfg = load_config().get("embedding", {})
    model = cfg.get("model") or "unknown"
    revision = cfg.get("revision") or "main"
    return f"{str(model).split('/')[-1]}@{revision}"


def _default_manifest() -> dict[str, Any]:
    try:
        cfg = load_config()
    except Exception:
        cfg = {}
    try:
        n_holdout = len(holdout_ids())
    except Exception:
        n_holdout = 5
    otrf = cfg.get("otrf") or {}
    otrf_files = otrf.get("files") or {}
    datasets = list(otrf_files.keys()) if isinstance(otrf_files, Mapping) else []
    return {
        "git_commit": _git_commit(),
        "sigmahq_commit": (cfg.get("sigmahq") or {}).get("commit"),
        "otrf_commit": otrf.get("commit"),
        "otrf_datasets": datasets,
        "embedding_model": _default_embedding_model(),
        "llm_model": None,
        "llm_digest": None,
        "prompt_version": None,
        "temperature": 0,
        "seed": 42,
        "python": platform.python_version(),
        "holdout_rule_count": n_holdout,
        "chunk_policy": "one_rule_per_document",
    }


class RunCollector:
    """Ecrit tous les artefacts d'un run dans un dossier horodate unique."""

    def __init__(
        self,
        scenario: Scenario,
        origin: str = "rag_llm",
        *,
        runs_root: str | Path | None = None,
        clock: datetime | None = None,
        manifest: dict[str, Any] | None = None,
    ) -> None:
        if not isinstance(scenario, Scenario):
            raise TypeError("scenario doit etre un Scenario du contrat")
        self.scenario = scenario
        self.origin = _safe_component(origin)
        self.runs_root = Path(runs_root) if runs_root is not None else ROOT / "runs"
        self._clock = clock or datetime.now(timezone.utc)
        if self._clock.tzinfo is None:
            self._clock = self._clock.replace(tzinfo=timezone.utc)
        self._manifest = _default_manifest()
        if manifest:
            self._manifest.update(_jsonable(manifest))
        self._started = False
        self._run_dir: Path | None = None

    # -- cycle de vie -------------------------------------------------------
    @property
    def run_dir(self) -> Path:
        if self._run_dir is None:
            raise RuntimeError("RunCollector non demarre : appeler start()")
        return self._run_dir

    def start(self) -> Path:
        if self._started and self._run_dir is not None:
            return self._run_dir
        self.runs_root.mkdir(parents=True, exist_ok=True)
        stamp = self._clock.strftime("%Y%m%dT%H%M")
        base = f"{stamp}_{_safe_component(self.scenario.scenario_id)}_{self.origin}"
        run_dir = self.runs_root / base
        suffix = 2
        while run_dir.exists():
            run_dir = self.runs_root / f"{base}_{suffix}"
            suffix += 1
        run_dir.mkdir(parents=True)
        self._run_dir = run_dir
        self._started = True
        self._manifest["run_id"] = run_dir.name
        self._manifest["created_at"] = self._clock.astimezone(timezone.utc).isoformat(timespec="seconds")
        self.write_json("input.json", self.scenario)
        self.write_text("git_commit.txt", self._manifest.get("git_commit") or "unknown")
        self.write_json("manifest.json", self._manifest)
        return run_dir

    def finalize(self, metrics: Mapping[str, Any] | None = None) -> Path:
        if not self._started:
            self.start()
        if metrics is not None:
            self.record_metrics(metrics)
        self._manifest["finalized_at"] = datetime.now(
            self._clock.tzinfo or timezone.utc
        ).isoformat(timespec="seconds")
        self._manifest["files"] = sorted(p.name for p in self.run_dir.iterdir() if p.is_file())
        self.write_json("manifest.json", self._manifest)
        return self.run_dir

    def update_manifest(self, fields: Mapping[str, Any]) -> None:
        self._manifest.update(_jsonable(fields))
        if self._started:
            self.write_json("manifest.json", self._manifest)

    @property
    def manifest(self) -> dict[str, Any]:
        return dict(self._manifest)

    # -- primitives d'ecriture ---------------------------------------------
    def _check_name(self, name: str) -> str:
        if not name or Path(name).name != name or name in (".", ".."):
            raise ValueError(f"nom de fichier invalide : {name!r}")
        return name

    def _ensure_started(self) -> Path:
        return self.start() if not self._started else self.run_dir

    def write_text(self, name: str, content: str) -> Path:
        path = self._ensure_started() / self._check_name(name)
        if not isinstance(content, str):
            raise TypeError("content doit etre une chaine")
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, name: str, payload: Any) -> Path:
        text = json.dumps(_jsonable(payload), indent=2, ensure_ascii=False) + "\n"
        return self.write_text(name, text)

    # -- methodes metier ----------------------------------------------------
    def record_retrieved(self, retrieved: Any) -> Path:
        return self.write_json("retrieved.json", retrieved)

    def record_holdout(self, holdout: Any) -> Path:
        return self.write_json("holdout.json", holdout)

    def record_prompt(self, prompt: str) -> Path:
        return self.write_text("prompt.txt", prompt)

    def record_llm_raw(self, raw: str) -> Path:
        return self.write_text("llm_raw.txt", raw)

    def record_candidate(self, version: int, yaml_text: str) -> Path:
        if int(version) < 1:
            raise ValueError("version doit etre >= 1")
        return self.write_text(f"candidate_v{int(version)}.yml", yaml_text)

    def record_validation(self, validation: Any) -> Path:
        return self.write_json("validation.json", validation)

    def record_tests(self, version: int, outcome: Any) -> Path:
        if int(version) < 1:
            raise ValueError("version doit etre >= 1")
        return self.write_json(f"tests_v{int(version)}.json", outcome)

    def record_evidence(self, evidence: Any) -> Path:
        return self.write_json("evidence.json", evidence)

    def record_metrics(self, metrics: Mapping[str, Any]) -> Path:
        return self.write_json("metrics.json", metrics)


__all__ = ["RunCollector"]
