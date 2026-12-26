"""Construit l'index ChromaDB et le manifeste de fuite (lot A, regle L1).

Ordre impose : ingestion -> exclude_holdout() (lot C) -> filtrage -> ChromaDB.
Le garde-fou tourne AVANT ChromaDB, jamais apres.

    python scripts/build_index.py              # index officiel, 5 regles cibles exclues
    python scripts/build_index.py --leaky      # index SANS garde-fou (ablation de fuite uniquement)
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rag.config import ROOT, holdout_ids, load_config, path  # noqa: E402
from rag.deps import exclude_holdout, using_stubs  # noqa: E402
from rag.index import build_index, doc_fingerprint  # noqa: E402
from rag.ingest import ingest  # noqa: E402


def sigmahq_commit(repo: Path) -> str:
    # Sans .git interne (snapshot livre dans le depot), ne pas interroger le git parent :
    # le commit epingle de config.yaml fait foi.
    if (repo / ".git").exists():
        try:
            return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"],
                                           text=True).strip()
        except (OSError, subprocess.CalledProcessError):
            pass
    return str(load_config()["sigmahq"]["commit"])


def update_manifest(fields: dict) -> None:
    mpath = path("manifest")
    data = json.loads(mpath.read_text(encoding="utf-8")) if mpath.exists() else {}
    data.update(fields)
    mpath.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--leaky", action="store_true", help="index sans garde-fou (ablation)")
    args = ap.parse_args()

    cfg = load_config()
    repo = path("sigmahq")
    t0 = time.time()
    rep = ingest(repo, tuple(cfg["sigmahq"]["rule_dirs"]))
    if rep.errors:
        print(f"ERREUR : {len(rep.errors)} regles illisibles, ex. {rep.errors[:3]}")
        return 1
    docs = rep.documents
    total = len(docs)

    if args.leaky:
        excluded: list[str] = []
        out_dir = path("chroma_leaky")
    else:
        # --- L1 : garde-fou AVANT ChromaDB --------------------------------------
        all_paths = [str(repo / d.path) for d in docs]
        returned = exclude_holdout(all_paths)
        if not isinstance(returned, list) or not all(isinstance(x, str) for x in returned):
            print("ERREUR garde-fou : exclude_holdout() doit retourner une liste de rule_id")
            return 1
        excluded = sorted(returned)
        expected = sorted(holdout_ids().values())
        if excluded != expected:
            print(f"ERREUR garde-fou : exclus={excluded} attendus={expected} "
                  "(exclude_holdout() doit retourner les rule_id exclus tries)")
            return 1
        out_dir = path("chroma")
    by_id = {d.id: d for d in docs}
    kept_docs = [d for d in docs if d.id not in set(excluded)]
    report = build_index(kept_docs, persist_dir=out_dir, excluded_ids=excluded,
                         total_before_holdout=total, allow_leaky=args.leaky)

    commit = sigmahq_commit(repo)
    if not args.leaky:
        sc_by_id = {v: k for k, v in holdout_ids().items()}
        manifest = {
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "sigmahq_commit": commit,
            "total_rules": total,
            "indexed": report.indexed,
            "holdout_rule_count": len(excluded),
            "excluded": [{"scenario_id": sc_by_id[i], "rule_id": i, "title": by_id[i].title,
                          "path": by_id[i].path, "sha256": doc_fingerprint(by_id[i])}
                         for i in excluded],
            "guard": "exclude_holdout() appele avant ChromaDB",
            "stubs": using_stubs(),
        }
        path("holdout_manifest").write_text(json.dumps(manifest, indent=2, ensure_ascii=False)
                                            + "\n", encoding="utf-8")
        update_manifest({"sigmahq_commit": commit, "embedding_model": report.encoder,
                         "holdout_rule_count": len(excluded), "indexed_rules": report.indexed,
                         "total_rules": total, "chunk_policy": "one_rule_per_document"})
    print(f"{'[LEAKY] ' if args.leaky else ''}index={report.path} total={total} "
          f"indexe={report.indexed} exclus={len(excluded)} encodeur={report.encoder} "
          f"({time.time() - t0:.1f}s)")
    if report.indexed != total - len(excluded):
        print("ERREUR : nombre indexe != total - exclus")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
