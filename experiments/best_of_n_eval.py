"""Evaluation of Best-of-N verifier-guided generation on the strict v3 split.

For each scenario:
1. retrieve rules from the development metadata;
2. sample K structured specifications on the development scenario;
3. compile, validate and score every candidate on development only;
4. select the best candidate using F1, error count, FP count and parsimony;
5. repair the selected candidate with development counter-examples;
6. evaluate the final rule once on the separated test split when requested.

Usage:
    python -m experiments.best_of_n_eval --evaluate-test
    python -m experiments.best_of_n_eval --evaluate-test --k 3 --max-revisions 2
"""
from __future__ import annotations

import argparse
import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from contract.models import Scenario
from experiments.leakage import _fmt, _ratios
from llm import ollama_client
from prompts.sigma_v3 import PROMPT_VERSION
from rag import deps
from rag.config import load_config, path
from rag.retriever import Retriever
from refinement.best_of_n import DEFAULT_TEMPERATURES, run_best_of_n_pipeline
from scripts.data_splits import (
    SCENARIO_IDS,
    manifest_digest,
    split_manifest_summary,
    split_scenario_by_manifest,
)

SPLIT_FILE = Path(__file__).resolve().parent.parent / "data/splits/v3.json"


def _zero_alert(scenario: Scenario) -> dict[str, Any]:
    pos = sum(ev.label == "malicious" for ev in scenario.events)
    neg = len(scenario.events) - pos
    return {"scored": False, "usable": False, "tp": 0, "fp": 0, "tn": neg,
            "fn": pos, "precision": None, "recall": 0.0 if pos else None, "f1": None,
            "false_positives": []}


def _eval_on(rule_yaml: str | None, validation: Any, scenario: Scenario) -> dict[str, Any]:
    if not rule_yaml or validation is None or not getattr(validation, "subset_ok", False):
        return _zero_alert(scenario)
    rule = deps.parse_sigma(rule_yaml)
    out = deps.score(rule, scenario.events)
    return {
        "scored": True, "usable": True,
        "tp": out.tp, "fp": out.fp, "tn": out.tn, "fn": out.fn,
        "precision": out.precision, "recall": out.recall, "f1": out.f1,
        "false_positives": [fp.model_dump(mode="json") for fp in out.false_positives[:20]],
        "false_positive_count": len(out.false_positives),
    }


def _summary(rows: list[dict[str, Any]], split: str) -> dict[str, Any]:
    block = "test" if split == "test" else "dev"
    valid = sum(1 for r in rows if (r.get(block) or {}).get("usable"))
    totals = {k: 0 for k in ("tp", "fp", "tn", "fn")}
    per = []
    for r in rows:
        b = r.get(block) or {}
        for k in totals:
            totals[k] += int(b.get(k) or 0)
        per.append({"scenario_id": r["scenario_id"], "usable": bool(b.get("usable")),
                    "tp": int(b.get("tp") or 0), "fp": int(b.get("fp") or 0),
                    "tn": int(b.get("tn") or 0), "fn": int(b.get("fn") or 0),
                    "precision": b.get("precision"), "recall": b.get("recall"),
                    "f1": b.get("f1")})
    p, rc, f1 = _ratios(totals["tp"], totals["fp"], totals["fn"])
    f1s = [float(x["f1"]) if x["f1"] is not None else 0.0 for x in per]
    return {
        "scenarios": len(rows), "usable": valid,
        "micro": {**totals, "precision": p, "recall": rc, "f1": f1},
        "macro_f1": round(sum(f1s) / len(f1s), 4) if f1s else None,
        "per_scenario": per,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, default=3)
    ap.add_argument("--temperatures", default=",".join(str(x) for x in DEFAULT_TEMPERATURES))
    ap.add_argument("--max-revisions", type=int, default=2)
    ap.add_argument("--validation-retries", type=int, default=1)
    ap.add_argument("--evaluate-test", action="store_true")
    ap.add_argument("--scenarios", default="all")
    ap.add_argument("--out", default="experiments/out/best_of_n_eval.json")
    args = ap.parse_args(argv)

    temps = tuple(float(x) for x in args.temperatures.split(",") if x.strip())
    ids = list(SCENARIO_IDS) if args.scenarios == "all" else [
        s.strip().upper() for s in args.scenarios.split(",") if s.strip()
    ]
    manifest = json.loads(SPLIT_FILE.read_text(encoding="utf-8"))
    if manifest.get("digest") != manifest_digest(manifest):
        print("manifeste de split invalide")
        return 1
    retriever = Retriever(path("chroma"))
    k_retrieval = int(load_config()["retrieval"]["k"])
    result: dict[str, Any] = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": "best_of_n_verifier_guided",
        "k": args.k,
        "temperatures": list(temps),
        "max_revisions": args.max_revisions,
        "max_validation_retries": args.validation_retries,
        "model": ollama_client._model(),
        "prompt_version": PROMPT_VERSION,
        "split_digest": manifest["digest"],
        "evaluate_test": bool(args.evaluate_test),
        "scenarios_requested": ids,
        "rows": [],
    }
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = Path(__file__).resolve().parent.parent / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)

    for sid in ids:
        full = Scenario.model_validate_json((path("scenarios") / f"{sid}.json").read_text(encoding="utf-8"))
        dev, test = split_scenario_by_manifest(full, manifest["scenarios"][sid])
        retrieved = retriever.search(dev, k_retrieval)
        print(f"[{sid}] starting Best-of-N k={args.k} temps={temps} on dev={len(dev.events)}", flush=True)
        t0 = time.perf_counter()
        res = run_best_of_n_pipeline(
            dev, retrieved, k=args.k, temperatures=temps, use_rag=True,
            max_revisions=args.max_revisions,
            max_validation_retries=args.validation_retries,
        )
        payload = res.to_dict()
        test_eval = _eval_on(payload["final_rule_yaml"], res.final_validation, test) if args.evaluate_test else None
        dev_eval = _eval_on(payload["final_rule_yaml"], res.final_validation, dev)
        row = {
            "scenario_id": sid,
            "evaluate_test": bool(args.evaluate_test),
            "dev": dev_eval if payload["final_rule_yaml"] else _zero_alert(dev),
            "test": test_eval,
            "usable_dev": bool((dev_eval or {}).get("usable")),
            "selected_index": payload["selected_index"],
            "candidates": payload["candidates"],
            "repair_history": payload["repair_history"],
            "uncertainty": payload["uncertainty"],
            "final_spec": payload["final_spec"],
            "final_rule_yaml": payload["final_rule_yaml"],
            "final_validation": payload["final_validation"],
            "generator_calls": payload["generator_calls"],
            "accepted_revisions": payload["accepted_revisions"],
            "seconds": round(time.perf_counter() - t0, 2),
            "error": payload["error"],
            "retrieved": [r.rule_id for r in retrieved],
        }
        result["rows"].append(row)
        result["summary_dev"] = _summary(result["rows"], "dev")
        if args.evaluate_test:
            result["summary_test"] = _summary(result["rows"], "test")
        result["split_summary"] = split_manifest_summary(manifest)
        out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        b = row["test"] if args.evaluate_test else row["dev"]
        print(
            f"[{sid}] selected={row['selected_index']} valid_cand={row['uncertainty'].get('valid_candidates')} "
            f"uncertainty={row['uncertainty'].get('disagreement_rate')} "
            f"TP={b.get('tp')} FP={b.get('fp')} FN={b.get('fn')} F1={_fmt(b.get('f1'))} "
            f"calls={row['generator_calls']} {row['seconds']}s err={row['error'] or ''}",
            flush=True,
        )

    # Write summary and scenario CSV files.
    summary_path = out_path.with_name(out_path.stem + "_summary.csv")
    cols = ["split", "scenarios", "usable", "tp", "fp", "tn", "fn",
            "precision", "recall", "f1", "macro_f1"]
    with summary_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for split_name in (["dev", "test"] if args.evaluate_test else ["dev"]):
            info = result["summary_" + split_name]
            m = info["micro"]
            w.writerow({
                "split": split_name, "scenarios": info["scenarios"], "usable": info["usable"],
                "tp": m["tp"], "fp": m["fp"], "tn": m["tn"], "fn": m["fn"],
                "precision": "" if m["precision"] is None else round(m["precision"], 4),
                "recall": "" if m["recall"] is None else round(m["recall"], 4),
                "f1": "" if m["f1"] is None else round(m["f1"], 4),
                "macro_f1": info["macro_f1"],
            })
    scen_path = out_path.with_name(out_path.stem + "_scenarios.csv")
    cols2 = ["scenario_id", "usable", "tp", "fp", "tn", "fn", "precision", "recall",
             "f1", "selected_index", "valid_candidates", "disagreement_rate",
             "generator_calls", "accepted_revisions", "seconds", "error"]
    with scen_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols2)
        w.writeheader()
        for row in result["rows"]:
            b = row["test"] if args.evaluate_test else row["dev"]
            b = b or {}
            w.writerow({
                "scenario_id": row["scenario_id"], "usable": b.get("usable"),
                "tp": b.get("tp"), "fp": b.get("fp"), "tn": b.get("tn"), "fn": b.get("fn"),
                "precision": "" if b.get("precision") is None else round(b["precision"], 4),
                "recall": "" if b.get("recall") is None else round(b["recall"], 4),
                "f1": "" if b.get("f1") is None else round(b["f1"], 4),
                "selected_index": row["selected_index"],
                "valid_candidates": row["uncertainty"].get("valid_candidates"),
                "disagreement_rate": row["uncertainty"].get("disagreement_rate"),
                "generator_calls": row["generator_calls"],
                "accepted_revisions": row["accepted_revisions"],
                "seconds": row["seconds"], "error": row["error"] or "",
            })
    print(f"ecrit: {out_path}, {summary_path}, {scen_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
