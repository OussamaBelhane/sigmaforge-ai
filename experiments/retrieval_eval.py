"""Recall@4 sur vingt requetes annotees a la main (lot A - chiffre defendu).

Recall@4 = part des requetes dont au moins une regle pertinente (presente dans l'index)
figure dans le top 4 de search(). Mesure sur l'index OFFICIEL (garde-fou actif).
Le meme protocole est rejoue avec filtre logsource + vecteur sans jeton exact,
puis en vecteur seul, pour attribuer l'ecart au filtre et au jeton exact.

    python -m experiments.retrieval_eval
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from contract.models import LogSource, Scenario
from rag.config import holdout_ids, load_config, path
from rag.embed import encoder_id
from rag.retriever import Retriever


def _run(retriever: Retriever, queries: list[dict], held: set[str], k: int, hybrid: bool,
         use_exact: bool = True):
    rows, hits, lat = [], 0, []
    for q in queries:
        sc = Scenario(scenario_id=q["query_id"], technique=q["technique"],
                      description=q["description"], logsource=LogSource(**q["logsource"]))
        t0 = time.perf_counter()
        top = retriever.search(sc, k, hybrid=hybrid, use_exact=use_exact)
        lat.append(time.perf_counter() - t0)
        relevant = [r for r in q["relevant"] if r not in held]   # une regle exclue ne peut pas compter
        found = [r.rule_id for r in top if r.rule_id in relevant]
        hits += bool(found)
        rank = next((i + 1 for i, r in enumerate(top) if r.rule_id in relevant), None)
        rows.append({"query_id": q["query_id"], "technique": q["technique"],
                     "relevant_indexed": relevant, "found": found, "first_rank": rank,
                     "top": [{"rank": i + 1, "rule_id": r.rule_id, "title": r.title,
                              "similarity": r.similarity} for i, r in enumerate(top)]})
    n = len(queries)
    lat_sorted = sorted(lat)
    return {"recall_at_k": round(hits / n, 4) if n else None, "hits": hits, "n_queries": n,
            "mrr": round(sum(1 / r["first_rank"] for r in rows if r["first_rank"]) / n, 4) if n else None,
            "latency_s": {"max": round(max(lat), 4), "p50": round(lat_sorted[n // 2], 4)},
            "per_query": rows}


def evaluate() -> dict:
    """Ecrit retrieval_eval.json et retourne son contenu."""
    k = int(load_config()["retrieval"]["k"])
    spec = json.loads(path("eval_queries").read_text(encoding="utf-8"))
    held = set(holdout_ids().values())
    retriever = Retriever(path("chroma"))
    hybrid = _run(retriever, spec["queries"], held, k, hybrid=True)
    filter_vector = _run(retriever, spec["queries"], held, k, hybrid=True, use_exact=False)
    vector = _run(retriever, spec["queries"], held, k, hybrid=False)
    out = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "k": k, "index": "data/chroma (garde-fou actif, 5 regles cibles exclues)",
        "encoder": encoder_id(), "sigmahq_commit": spec.get("sigmahq_commit"),
        "metric": "Recall@4 = requetes avec >= 1 regle pertinente dans le top 4 / requetes",
        "hybrid": hybrid,
        "filter_vector": {k2: v for k2, v in filter_vector.items() if k2 != "per_query"},
        "vector_only": {k2: v for k2, v in vector.items() if k2 != "per_query"},
        "delta_recall_hybrid_minus_filter_vector": round(
            hybrid["recall_at_k"] - filter_vector["recall_at_k"], 4),
        "delta_recall_filter_vector_minus_vector": round(
            filter_vector["recall_at_k"] - vector["recall_at_k"], 4),
        "delta_recall_hybrid_minus_vector": round(
            hybrid["recall_at_k"] - vector["recall_at_k"], 4),
        "vector_only_per_query": vector["per_query"],
    }
    dest = path("retrieval_eval")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out


if __name__ == "__main__":
    r = evaluate()
    h, f, v = r["hybrid"], r["filter_vector"], r["vector_only"]
    print(f"encodeur={r['encoder']}")
    print(f"Recall@{r['k']} hybride        = {h['recall_at_k']} ({h['hits']}/{h['n_queries']}), "
          f"MRR={h['mrr']}, latence max={h['latency_s']['max']}s")
    print(f"Recall@{r['k']} filtre+vecteur = {f['recall_at_k']} ({f['hits']}/{f['n_queries']}), "
          f"MRR={f['mrr']}")
    print(f"Recall@{r['k']} vecteur seul   = {v['recall_at_k']} ({v['hits']}/{v['n_queries']}), "
          f"MRR={v['mrr']}")
    for q in h["per_query"]:
        if not q["found"]:
            print(f"  echec {q['query_id']} {q['technique']} : top1={q['top'][0]['title'] if q['top'] else '-'}")
