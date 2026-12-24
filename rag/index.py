"""Index ChromaDB persistant (lot A).

Regle d'or L1 : le garde-fou anti-fuite tourne AVANT ChromaDB. build_index() refuse
de construire si on ne lui passe pas explicitement les documents deja filtres ET
la liste des identifiants exclus. Un index sans aucune exclusion (mode fuyant) exige
en plus allow_leaky=True : impossible de le creer par oubli.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from rag.embed import encode, encoder_id
from rag.ingest import SigmaDocument

COLLECTION = "sigmahq"
BATCH = 256


@dataclass
class IndexReport:
    path: str
    total_input: int
    indexed: int
    excluded_ids: list[str]
    encoder: str


def doc_fingerprint(doc: SigmaDocument) -> str:
    raw = json.dumps({"id": doc.id, "title": doc.title, "detection": doc.detection},
                     sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def _metadata(doc: SigmaDocument) -> dict:
    ls = doc.logsource
    return {
        "rule_id": doc.id, "title": doc.title, "path": doc.path,
        "category": ls.category or "", "product": ls.product or "", "service": ls.service or "",
        "tags": ",".join(doc.tags),
    }


def build_index(docs: list[SigmaDocument], *, persist_dir: str | Path,
                excluded_ids: list[str], total_before_holdout: int,
                allow_leaky: bool = False) -> IndexReport:
    """Construit (ou reconstruit) la collection ChromaDB persistante.

    `docs` doit deja avoir traverse exclude_holdout() (voir scripts/build_index.py).
    Verifie qu'aucun identifiant exclu n'est present : sinon, refus. Un index sans
    exclusion (ablation de fuite) doit demander allow_leaky=True explicitement.
    """
    import chromadb
    from chromadb.config import Settings

    leaked = {d.id for d in docs} & set(excluded_ids)
    if leaked:
        raise ValueError(f"garde-fou viole : regles cibles encore presentes {sorted(leaked)}")
    if total_before_holdout - len(docs) != len(excluded_ids):
        raise ValueError("nombre indexe != total - exclus : partition incoherente")
    if not excluded_ids and not allow_leaky:
        raise ValueError("index sans garde-fou refuse : exclusion vide "
                         "(passer allow_leaky=True explicitement)")

    persist_dir = Path(persist_dir)
    persist_dir.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(persist_dir),
                                       settings=Settings(anonymized_telemetry=False))
    try:
        client.delete_collection(COLLECTION)
    except Exception:
        pass
    col = client.create_collection(COLLECTION, metadata={
        "hnsw:space": "cosine", "encoder": encoder_id(),
        "excluded": ",".join(excluded_ids), "chunk_policy": "one_rule_per_document"})
    for i in range(0, len(docs), BATCH):
        batch = docs[i:i + BATCH]
        col.add(ids=[d.id for d in batch],
                embeddings=encode([d.embedding_text() for d in batch]),
                metadatas=[_metadata(d) for d in batch],
                documents=[d.embedding_text() for d in batch])
    return IndexReport(str(persist_dir), total_before_holdout, col.count(),
                       list(excluded_ids), encoder_id())
