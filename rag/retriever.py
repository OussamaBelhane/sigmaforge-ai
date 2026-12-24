"""Recherche hybride (lot A, fonctionnalite F1).

Ordre : (1) filtre de metadonnees sur logsource, (2) similarite vectorielle,
(3) fusion avec un score de jeton exact (identifiant ATT&CK dans les tags), top k.

Arbitrage defendu : un identifiant comme T1059.001 est un jeton exact que les
embeddings diluent ; le filtre logsource et le score exact le preservent.
"""
from __future__ import annotations

from pathlib import Path

from contract.models import LogSource, RetrievedRule, Scenario
from rag.config import load_config, path
from rag.embed import encode
from rag.index import COLLECTION


def scenario_query_text(s: Scenario) -> str:
    ls = s.logsource
    return (f"{s.technique} attack.{s.technique.lower()}\n{s.description}\n"
            f"logsource {ls.category or ''} {ls.product or ''} {ls.service or ''}")


def _where(ls: LogSource, keys: tuple[str, ...]) -> dict | None:
    conds = [{k: getattr(ls, k)} for k in keys if getattr(ls, k)]
    if not conds:
        return None
    return conds[0] if len(conds) == 1 else {"$and": conds}


def exact_score(technique: str, tags: list[str]) -> float:
    """1.0 si la sous-technique exacte est taguee, 0.5 si seule la technique parente l'est."""
    t = technique.lower().strip()
    tagset = {x.removeprefix("attack.") for x in tags}
    if t in tagset:
        return 1.0
    parent = t.split(".", 1)[0]
    return 0.5 if parent in tagset or any(x.startswith(parent + ".") for x in tagset) else 0.0


class Retriever:
    """Encapsule une collection ChromaDB ouverte (aucun acces disque dans search)."""

    def __init__(self, persist_dir: str | Path):
        import chromadb
        from chromadb.config import Settings
        self.client = chromadb.PersistentClient(path=str(persist_dir),
                                                settings=Settings(anonymized_telemetry=False))
        self.col = self.client.get_collection(COLLECTION)
        cfg = load_config()["retrieval"]
        self.n_candidates = int(cfg["candidates"])
        self.w_vec = float(cfg["weight_vector"])
        self.w_exact = float(cfg["weight_exact"])
        encode(["warm-up"])   # charge l'encodeur ici : search() reste sous 1 s

    def _query(self, emb, where, n):
        res = self.col.query(query_embeddings=[emb], n_results=n, where=where,
                             include=["metadatas", "distances"])
        return list(zip(res["metadatas"][0], res["distances"][0]))

    def search(self, scenario: Scenario, k: int = 4, *, hybrid: bool = True,
               use_exact: bool = True) -> list[RetrievedRule]:
        emb = encode([scenario_query_text(scenario)])[0]
        hits: list = []
        if hybrid:
            # filtre logsource ; relache par paliers si trop peu de regles comparables
            for keys in (("category", "product", "service"), ("category", "product"),
                         ("product", "service"), ("product",)):
                where = _where(scenario.logsource, keys)
                if where is None:
                    continue
                hits = self._query(emb, where, self.n_candidates)
                if len(hits) >= k:
                    break
        if len(hits) < k:
            hits = self._query(emb, None, self.n_candidates)

        ranked = []
        for meta, dist in hits:
            vec = 1.0 - float(dist)                 # distance cosinus -> similarite
            tags = [t for t in meta.get("tags", "").split(",") if t]
            bonus = self.w_exact * exact_score(scenario.technique, tags) if use_exact else 0.0
            score = self.w_vec * vec + bonus if hybrid else vec
            ranked.append((score, meta, tags))
        ranked.sort(key=lambda x: (-x[0], x[1]["rule_id"]))  # tri deterministe
        return [RetrievedRule(
            rule_id=m["rule_id"], title=m["title"], path=m["path"],
            logsource=LogSource(category=m["category"] or None, product=m["product"] or None,
                                service=m["service"] or None),
            attack_tags=[t for t in tags if t.startswith("attack.t")],
            similarity=round(s, 4)) for s, m, tags in ranked[:k]]


_default: Retriever | None = None


def configure(persist_dir: str | Path | None = None) -> Retriever:
    """Ouvre l'index par defaut (config.paths.chroma) une fois pour toutes."""
    global _default
    _default = Retriever(persist_dir or path("chroma"))
    return _default


def search(scenario: Scenario, k: int = 4) -> list[RetrievedRule]:
    """Interface figee J1 : top k regles classees pour un scenario."""
    if _default is None:
        configure()
    return _default.search(scenario, k)
