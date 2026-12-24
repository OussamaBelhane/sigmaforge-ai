"""Ablation de fuite (lot A - 3e axe de travail, regle L1).

Le meme pipeline (retrieval -> generation -> validation -> test) tourne deux fois sur
les cinq memes scenarios. Seule difference : l'index.
  * sans garde-fou : data/chroma_leaky (les 5 regles cibles presentes)
  * avec garde-fou : data/chroma      (les 5 regles cibles exclues)
Generateur : Generator du lot B (gabarit sans modele par defaut) ; score : lot C.
Sorties : leakage.csv (par scenario + agregat + ecart) et leakage_details.json.

    python -m experiments.leakage
"""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from contract.models import Scenario
from rag import deps
from rag.config import holdout_ids, load_config, path
from rag.embed import encoder_id
from rag.retriever import Retriever
from validation.chain import validate

CONDITIONS = (("sans_garde_fou", "chroma_leaky"), ("avec_garde_fou", "chroma"))


def _ratios(tp: int, fp: int, fn: int):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else None
    return p, r, f1


def _fmt(x):
    return "n/a" if x is None else f"{x:.2f}"


def load_scenarios() -> list[Scenario]:
    return [Scenario.model_validate_json(Path(f).read_text(encoding="utf-8"))
            for f in sorted(path("scenarios").glob("SC0?.json"))]


def run_once(retriever: Retriever, scenario: Scenario, generator, k: int) -> dict:
    target = holdout_ids().get(scenario.scenario_id)
    retrieved = retriever.search(scenario, k)
    rule_yaml = generator.generate(scenario, retrieved, [])
    val = validate(rule_yaml)
    row = {"scenario_id": scenario.scenario_id, "technique": scenario.technique,
           "target_in_top_k": any(r.rule_id == target for r in retrieved),
           "top1": retrieved[0].rule_id if retrieved else None,
           "retrieved": [r.rule_id for r in retrieved],
           "validation": val.model_dump(), "rule_yaml": rule_yaml,
           "tp": None, "fp": None, "tn": None, "fn": None, "scored": False}
    if val.subset_ok:                      # jamais de score sur une regle refusee
        out = deps.score(deps.parse_sigma(rule_yaml), scenario.events)
        row.update(tp=out.tp, fp=out.fp, tn=out.tn, fn=out.fn, scored=True)
    return row


def run_with_and_without_holdout() -> list[dict]:
    """Deux passes identiques ; ecrit leakage.csv et leakage_details.json."""
    k = int(load_config()["retrieval"]["k"])
    scenarios = load_scenarios()
    generator = deps.get_generator()
    details, table = {}, []
    for cond, key in CONDITIONS:
        retriever = Retriever(path(key))
        rows = [run_once(retriever, s, generator, k) for s in scenarios]
        details[cond] = rows
        for r in rows:
            p, rc, f1 = _ratios(r["tp"] or 0, r["fp"] or 0, r["fn"] or 0) if r["scored"] else (None,) * 3
            table.append({"condition": cond, "scenario_id": r["scenario_id"],
                          "target_in_top4": r["target_in_top_k"], "scored": r["scored"],
                          "tp": r["tp"], "fp": r["fp"], "tn": r["tn"], "fn": r["fn"],
                          "precision": _fmt(p), "recall": _fmt(rc), "f1": _fmt(f1)})
        scored = [r for r in rows if r["scored"]]
        tp, fp, tn, fn = (sum(r[x] for r in scored) for x in ("tp", "fp", "tn", "fn"))
        p, rc, f1 = _ratios(tp, fp, fn)
        table.append({"condition": cond, "scenario_id": "TOTAL (micro)",
                      "target_in_top4": sum(r["target_in_top_k"] for r in rows),
                      "scored": len(scored), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                      "precision": _fmt(p), "recall": _fmt(rc), "f1": _fmt(f1),
                      "_p": p, "_r": rc, "_f1": f1})

    tot = {r["condition"]: r for r in table if r["scenario_id"] == "TOTAL (micro)"}
    a, b = tot["sans_garde_fou"], tot["avec_garde_fou"]

    def d(x):
        return None if a[x] is None or b[x] is None else b[x] - a[x]
    table.append({"condition": "ecart (avec - sans)", "scenario_id": "TOTAL (micro)",
                  "target_in_top4": "", "scored": "", "tp": "", "fp": "", "tn": "", "fn": "",
                  "precision": _fmt(d("_p")), "recall": _fmt(d("_r")), "f1": _fmt(d("_f1"))})

    dest = path("leakage")
    dest.parent.mkdir(parents=True, exist_ok=True)
    cols = ["condition", "scenario_id", "target_in_top4", "scored", "tp", "fp", "tn", "fn",
            "precision", "recall", "f1"]
    with open(dest, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(table)
    meta = {"created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "encoder": encoder_id(), "generator": getattr(generator, "name", type(generator).__name__),
            "stubs": deps.using_stubs(), "k": k, "details": details}
    dest.with_name("leakage_details.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return table


if __name__ == "__main__":
    for row in run_with_and_without_holdout():
        print(f"{row['condition']:22} {row['scenario_id']:14} top4_cible={str(row['target_in_top4']):5} "
              f"TP={row['tp']} FP={row['fp']} TN={row['tn']} FN={row['fn']} "
              f"P={row['precision']} R={row['recall']} F1={row['f1']}")
