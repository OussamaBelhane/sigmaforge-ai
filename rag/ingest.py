"""Ingestion SigmaHQ (lot A, F1 amont).

load_sigmahq() lit le clone local du depot SigmaHQ (commit epingle) et retourne une
liste de SigmaDocument normalises a sept champs : title, description, logsource,
detection, tags, id, path.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from contract.models import LogSource

DEFAULT_RULE_DIRS = ("rules", "rules-emerging-threats", "rules-threat-hunting",
                     "rules-dfir", "rules-compliance")


@dataclass(frozen=True)
class SigmaDocument:
    """Regle SigmaHQ normalisee (type interne au lot A)."""
    id: str
    title: str
    description: str
    logsource: LogSource
    detection: dict
    tags: list[str] = field(default_factory=list)
    path: str = ""

    @property
    def attack_techniques(self) -> list[str]:
        """Tags ATT&CK de technique, ex. ['t1059.001']."""
        return [t.split(".", 1)[1] for t in self.tags
                if t.startswith("attack.t") and t[8:9].isdigit()]

    def embedding_text(self) -> str:
        """Texte encode : une regle = un document (chunk_policy one_rule_per_document)."""
        ls = self.logsource
        parts = [self.title, self.description,
                 f"logsource {ls.category or ''} {ls.product or ''} {ls.service or ''}",
                 "tags " + " ".join(self.tags),
                 "fields " + " ".join(sorted(_detection_fields(self.detection)))]
        return "\n".join(p for p in parts if p.strip())


@dataclass
class IngestReport:
    documents: list[SigmaDocument]
    files_seen: int
    errors: list[tuple[str, str]]          # (chemin, message)
    skipped_non_rules: list[str]           # documents sans 'detection' (ex. collections)


def _detection_fields(detection: dict) -> set[str]:
    out: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k != "condition":
                    out.add(str(k).split("|", 1)[0])
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for name, sel in detection.items():
        if name not in ("condition", "timeframe"):
            if isinstance(sel, dict):
                walk(sel)
            elif isinstance(sel, list):
                for item in sel:
                    walk(item)
    return out


def normalize(doc: dict, path: str = "") -> SigmaDocument:
    """Normalise un dictionnaire YAML de regle Sigma en SigmaDocument (7 champs)."""
    if not isinstance(doc, dict):
        raise ValueError("document YAML non mappe")
    if "detection" not in doc or not isinstance(doc["detection"], dict):
        raise ValueError("champ detection absent")
    ls = doc.get("logsource") or {}
    if not isinstance(ls, dict):
        raise ValueError("logsource invalide")

    def s(v):
        return None if v is None else str(v)

    return SigmaDocument(
        id=str(doc.get("id") or Path(path).stem),
        title=str(doc.get("title") or Path(path).stem),
        description=str(doc.get("description") or "").strip(),
        logsource=LogSource(category=s(ls.get("category")), product=s(ls.get("product")),
                            service=s(ls.get("service"))),
        detection=doc["detection"],
        tags=[str(t).lower() for t in (doc.get("tags") or [])],
        path=path,
    )


def ingest(repo_path: str | Path, rule_dirs: tuple[str, ...] = DEFAULT_RULE_DIRS) -> IngestReport:
    """Variante detaillee de load_sigmahq : retourne aussi les erreurs et les ignores."""
    repo = Path(repo_path)
    docs: list[SigmaDocument] = []
    errors: list[tuple[str, str]] = []
    skipped: list[str] = []
    files = sorted(p for d in rule_dirs if (repo / d).is_dir()
                   for p in (repo / d).rglob("*.yml"))
    seen_ids: set[str] = set()
    for f in files:
        rel = f.relative_to(repo).as_posix()
        try:
            parts = [d for d in yaml.safe_load_all(f.read_text(encoding="utf-8")) if d]
        except yaml.YAMLError as exc:
            errors.append((rel, f"YAML: {exc}"))
            continue
        for i, part in enumerate(parts):
            if not isinstance(part, dict) or "detection" not in part:
                skipped.append(f"{rel}#{i}")
                continue
            try:
                d = normalize(part, rel)
            except ValueError as exc:
                errors.append((rel, str(exc)))
                continue
            if d.id in seen_ids:           # identifiant duplique : on garde le premier
                skipped.append(f"{rel}#{i} (id duplique)")
                continue
            seen_ids.add(d.id)
            docs.append(d)
    return IngestReport(docs, len(files), errors, skipped)


def load_sigmahq(repo_path: str | Path) -> list[SigmaDocument]:
    """Lit le depot SigmaHQ et retourne les SigmaDocument normalises."""
    return ingest(repo_path).documents
