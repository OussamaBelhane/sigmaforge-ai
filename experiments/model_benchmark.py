"""AI benchmark: local models and output representation on the strict v3 split.

Configurations:
- qwen2.5-coder:3b, structured JSON + deterministic compiler (reference from eval_v3)
- qwen2.5:3b, structured JSON + compiler (fresh run)
- llama3.2:3b, structured JSON + compiler (fresh run)
- qwen2.5-coder:3b, raw YAML prompt v1 (legacy representation baseline)

All fresh configurations use RAG retrieval, temperature 0, no counterexample
repair, and the same strict development / test split. Test events are never sent
to the model.

Usage:
    python -m experiments.model_benchmark --evaluate-test
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from contract.models import Scenario
from experiments.leakage import _fmt, _ratios
from llm import ollama_client
from llm.raw_yaml_generator import RawYamlGenerator
from llm.spec_generator import StructuredSpecGenerator
from prompts.sigma_v3 import PROMPT_VERSION as STRUCT_PROMPT_VERSION
from prompts.sigma_v3_yaml import RAW_YAML_PROMPT_VERSION
from rag import deps
from rag.config import load_config, path
from rag.retriever import Retriever
from refinement.counterexample_loop import run_counterexample_pipeline
from scripts.data_splits import SCENARIO_IDS, manifest_digest, split_scenario_by_manifest
from validation.chain import validate

ROOT = Path(__file__).resolve().parent.parent
SPLIT_FILE = ROOT / "data/splits/v3.json"
EVAL_V3 = ROOT / "experiments/out/eval_v3.json"

FRESH_CONFIGS = [
    {
        "id": "qwen25_3b_structured",
        "model": "qwen2.5:3b",
        "representation": "structured_json_compiler",
        "prompt_version": STRUCT_PROMPT_VERSION,
        "description": "Qwen2.5 3B, JSON structure, compilateur deterministe",
    },
    {
        "id": "llama32_3b_structured",
        "model": "llama3.2:3b",
        "representation": "structured_json_compiler",
        "prompt_version": STRUCT_PROMPT_VERSION,
        "description": "Llama 3.2 3B, JSON structure, compilateur deterministe",
    },
    {
        "id": "qwen25_coder_3b_raw_yaml",
        "model": "qwen2.5-coder:3b",
        "representation": "raw_yaml_same_prompt",
        "prompt_version": RAW_YAML_PROMPT_VERSION,
        "description": "Qwen2.5-Coder 3B, YAML brut avec les memes exemples (sans compilateur)",
    },
]
REFERENCE_CONFIG = {
    "id": "qwen25_coder_3b_structured",
    "model": "qwen2.5-coder:3b",
    "representation": "structured_json_compiler",
    "prompt_version": STRUCT_PROMPT_VERSION,
    "description": "Qwen2.5-Coder 3B, JSON structure, compilateur deterministe (reference eval_v3)",
}


def _zero_alert(scenario: Scenario) -> dict[str, Any]:
    pos = sum(ev.label == "malicious" for ev in scenario.events)
    neg = len(scenario.events) - pos
    return {"scored": False, "usable": False, "tp": 0, "fp": 0, "tn": neg,
            "fn": pos, "precision": None, "recall": 0.0 if pos else None,
            "f1": None, "false_positives": []}


def _eval_on(rule_yaml: str | None, validation: Any, scenario: Scenario) -> dict[str, Any]:
    if not rule_yaml or validation is None or not getattr(validation, "subset_ok", False):
        return _zero_alert(scenario)
    try:
        rule = deps.parse_sigma(rule_yaml)
        out = deps.score(rule, scenario.events)
    except Exception:  # noqa: BLE001
        return _zero_alert(scenario)
    return {
        "scored": True, "usable": True,
        "tp": out.tp, "fp": out.fp, "tn": out.tn, "fn": out.fn,
        "precision": out.precision, "recall": out.recall, "f1": out.f1,
        "false_positives": [fp.model_dump(mode="json") for fp in out.false_positives[:20]],
        "false_positive_count": len(out.false_positives),
    }


def _compact_history(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for step in history:
        out.append({k: v for k, v in step.items() if k != "prompt"})
    return out


def run_structured_config(
    dev: Scenario, test: Scenario, retrieved: list[Any], model_id: str,
    *,
    evaluate_test: bool,
    max_validation_retries: int = 0,
    max_predict: int = 320,
) -> dict[str, Any]:
    old = os.environ.get("SIGMAFORGE_OLLAMA_MODEL")
    old_pred = os.environ.get("SIGMAFORGE_OLLAMA_NUM_PREDICT")
    os.environ["SIGMAFORGE_OLLAMA_MODEL"] = model_id
    os.environ["SIGMAFORGE_OLLAMA_NUM_PREDICT"] = str(max_predict)
    try:
        gen = StructuredSpecGenerator(temperature=0)
        t0 = time.perf_counter()
        result = run_counterexample_pipeline(
            dev, retrieved, generator=gen, use_rag=True, max_revisions=0,
            max_validation_retries=max_validation_retries,
        )
        seconds = round(time.perf_counter() - t0, 2)
        payload = result.to_dict()
        dev_eval = _eval_on(payload["final_rule_yaml"], result.final_validation, dev)
        test_eval = (
            _eval_on(payload["final_rule_yaml"], result.final_validation, test)
            if evaluate_test else None
        )
        return {
            "dev": dev_eval,
            "test": test_eval,
            "usable": bool(dev_eval.get("usable")),
            "rule_yaml": payload["final_rule_yaml"],
            "spec": payload["final_spec"],
            "validation": payload["final_validation"],
            "raw_response": gen.last_raw,
            "steps": _compact_history(payload["history"]),
            "calls": payload["generator_calls"],
            "seconds": seconds,
            "error": payload["error"],
        }
    finally:
        if old is None:
            os.environ.pop("SIGMAFORGE_OLLAMA_MODEL", None)
        else:
            os.environ["SIGMAFORGE_OLLAMA_MODEL"] = old
        if old_pred is None:
            os.environ.pop("SIGMAFORGE_OLLAMA_NUM_PREDICT", None)
        else:
            os.environ["SIGMAFORGE_OLLAMA_NUM_PREDICT"] = old_pred


def run_raw_yaml_config(
    dev: Scenario, test: Scenario, retrieved: list[Any], model_id: str,
    *,
    evaluate_test: bool,
    max_predict: int = 320,
    max_attempts: int = 1,
) -> dict[str, Any]:
    old = os.environ.get("SIGMAFORGE_OLLAMA_MODEL")
    old_pred = os.environ.get("SIGMAFORGE_OLLAMA_NUM_PREDICT")
    old_att = os.environ.get("SIGMAFORGE_OLLAMA_MAX_ATTEMPTS")
    os.environ["SIGMAFORGE_OLLAMA_MODEL"] = model_id
    os.environ["SIGMAFORGE_OLLAMA_NUM_PREDICT"] = str(max_predict)
    os.environ["SIGMAFORGE_OLLAMA_MAX_ATTEMPTS"] = str(max_attempts)
    try:
        gen = RawYamlGenerator(client=ollama_client, temperature=0)
        t0 = time.perf_counter()
        rule_yaml = None
        validation = None
        error = None
        calls = 0
        try:
            calls = 1
            rule_yaml = gen.generate(dev, retrieved, [])
            validation = validate(rule_yaml)
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}"
        seconds = round(time.perf_counter() - t0, 2)
        dev_eval = _eval_on(rule_yaml, validation, dev)
        test_eval = _eval_on(rule_yaml, validation, test) if evaluate_test else None
        return {
            "dev": dev_eval,
            "test": test_eval,
            "usable": bool(dev_eval.get("usable")),
            "rule_yaml": rule_yaml,
            "spec": None,
            "validation": validation.model_dump(mode="json") if validation else None,
            "raw_response": gen.last_raw,
            "steps": [],
            "calls": calls,
            "seconds": seconds,
            "error": error,
        }
    finally:
        if old is None:
            os.environ.pop("SIGMAFORGE_OLLAMA_MODEL", None)
        else:
            os.environ["SIGMAFORGE_OLLAMA_MODEL"] = old
        if old_pred is None:
            os.environ.pop("SIGMAFORGE_OLLAMA_NUM_PREDICT", None)
        else:
            os.environ["SIGMAFORGE_OLLAMA_NUM_PREDICT"] = old_pred
        if old_att is None:
            os.environ.pop("SIGMAFORGE_OLLAMA_MAX_ATTEMPTS", None)
        else:
            os.environ["SIGMAFORGE_OLLAMA_MAX_ATTEMPTS"] = old_att


def load_reference_rows(ids: list[str]) -> list[dict[str, Any]]:
    if not EVAL_V3.exists():
        return []
    data = json.loads(EVAL_V3.read_text(encoding="utf-8"))
    out = []
    for row in data.get("rows", []):
        if row.get("config") != "rag_llm_no_repair":
            continue
        sid = row["scenario_id"]
        if sid not in ids:
            continue
        out.append({
            "config_id": REFERENCE_CONFIG["id"],
            "model": row.get("model") or REFERENCE_CONFIG["model"],
            "representation": REFERENCE_CONFIG["representation"],
            "prompt_version": row.get("prompt_version") or REFERENCE_CONFIG["prompt_version"],
            "scenario_id": sid,
            "dev": row.get("dev"),
            "test": row.get("test"),
            "usable": bool((row.get("dev") or {}).get("usable")),
            "rule_yaml": row.get("rule_yaml"),
            "spec": row.get("spec"),
            "validation": row.get("validation"),
            "raw_response": None,
            "steps": [],
            "calls": row.get("calls", 1),
            "seconds": row.get("seconds", 0.0),
            "error": row.get("error"),
            "source": "reused from eval_v3.json rag_llm_no_repair",
        })
    return out


def summarize(rows: list[dict[str, Any]], configs: list[dict[str, Any]],
              split: str) -> dict[str, Any]:
    block = "test" if split == "test" else "dev"
    by_config: dict[str, Any] = {}
    for cfg in configs:
        cid = cfg["id"]
        crows = [r for r in rows if r["config_id"] == cid]
        usable = sum(1 for r in crows if (r.get(block) or {}).get("usable"))
        totals = {k: 0 for k in ("tp", "fp", "tn", "fn")}
        f1s = []
        for r in crows:
            b = r.get(block) or {}
            for k in totals:
                totals[k] += int(b.get(k) or 0)
            f1s.append(float(b["f1"]) if b.get("f1") is not None else 0.0)
        p, rc, f1 = _ratios(totals["tp"], totals["fp"], totals["fn"])
        by_config[cid] = {
            "model": cfg["model"],
            "representation": cfg["representation"],
            "prompt_version": cfg["prompt_version"],
            "scenarios": len(crows),
            "usable": usable,
            "valid_rate": round(usable / len(crows), 4) if crows else None,
            "micro": {**totals, "precision": p, "recall": rc, "f1": f1},
            "macro_f1": round(sum(f1s) / len(f1s), 4) if f1s else None,
            "total_calls": sum(int(r.get("calls") or 0) for r in crows),
            "total_seconds": round(sum(float(r.get("seconds") or 0) for r in crows), 2),
        }
    return by_config


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evaluate-test", action="store_true")
    ap.add_argument("--scenarios", default="all")
    ap.add_argument("--include-reference", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--validation-retries", type=int, default=0)
    ap.add_argument("--out", default="experiments/out/model_benchmark.json")
    args = ap.parse_args(argv)

    ids = list(SCENARIO_IDS) if args.scenarios == "all" else [
        s.strip().upper() for s in args.scenarios.split(",") if s.strip()
    ]
    manifest = json.loads(SPLIT_FILE.read_text(encoding="utf-8"))
    if manifest.get("digest") != manifest_digest(manifest):
        print("manifeste de split invalide")
        return 1
    configs = list(FRESH_CONFIGS)
    if args.include_reference:
        configs = [REFERENCE_CONFIG] + configs
    config_ids = {c["id"] for c in configs}
    retriever = Retriever(path("chroma"))
    k_retrieval = int(load_config()["retrieval"]["k"])
    result: dict[str, Any] = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "evaluate_test": bool(args.evaluate_test),
        "split_digest": manifest["digest"],
        "scenarios_requested": ids,
        "validation_retries": args.validation_retries,
        "structured_max_predict": 320,
        "configs": {c["id"]: {k: c[k] for k in ("model", "representation", "prompt_version", "description")}
                    for c in configs},
        "rows": [],
    }
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # Reference rows first.
    rows: list[dict[str, Any]] = []
    if args.include_reference:
        ref_rows = load_reference_rows(ids)
        for r in ref_rows:
            if r["config_id"] in config_ids:
                rows.append(r)
        print(f"reference chargee: {len(ref_rows)} ligne(s)", flush=True)

    scenarios_map: dict[str, tuple[Scenario, Scenario]] = {}
    for sid in ids:
        full = Scenario.model_validate_json(
            (path("scenarios") / f"{sid}.json").read_text(encoding="utf-8")
        )
        scenarios_map[sid] = split_scenario_by_manifest(full, manifest["scenarios"][sid])

    for cfg in FRESH_CONFIGS:
        if cfg["id"] not in config_ids:
            continue
        for sid in ids:
            dev, test = scenarios_map[sid]
            retrieved = retriever.search(dev, k_retrieval)
            print(f"[{cfg['id']}] {sid} starting ({cfg['model']})", flush=True)
            t0 = time.perf_counter()
            if cfg["representation"] == "structured_json_compiler":
                payload = run_structured_config(
                    dev, test, retrieved, cfg["model"],
                    evaluate_test=args.evaluate_test,
                    max_validation_retries=args.validation_retries,
                )
            else:
                payload = run_raw_yaml_config(
                    dev, test, retrieved, cfg["model"], evaluate_test=args.evaluate_test
                )
            row = {
                "config_id": cfg["id"],
                "model": cfg["model"],
                "representation": cfg["representation"],
                "prompt_version": cfg["prompt_version"],
                "scenario_id": sid,
                **payload,
                "retrieved": [r.rule_id for r in retrieved],
            }
            rows.append(row)
            result["rows"] = rows
            result["summary_dev"] = summarize(rows, configs, "dev")
            if args.evaluate_test:
                result["summary_test"] = summarize(rows, configs, "test")
            out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                                encoding="utf-8")
            b = row["test"] if args.evaluate_test else row["dev"]
            b = b or {}
            print(
                f"  usable={(b.get('usable'))} TP={b.get('tp')} FP={b.get('fp')} "
                f"FN={b.get('fn')} F1={_fmt(b.get('f1'))} calls={row['calls']} "
                f"{row['seconds']}s err={row.get('error') or ''}",
                flush=True,
            )

    result["rows"] = rows
    result["summary_dev"] = summarize(rows, configs, "dev")
    if args.evaluate_test:
        result["summary_test"] = summarize(rows, configs, "test")
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    for split_name in (["dev", "test"] if args.evaluate_test else ["dev"]):
        summary = result["summary_" + split_name]
        csv_path = out_path.with_name(f"{out_path.stem}_{split_name}_summary.csv")
        cols = ["config_id", "model", "representation", "prompt_version", "scenarios",
                "usable", "valid_rate", "tp", "fp", "tn", "fn", "precision", "recall",
                "f1", "macro_f1", "total_calls", "total_seconds"]
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for cid, info in summary.items():
                m = info["micro"]
                w.writerow({
                    "config_id": cid, "model": info["model"],
                    "representation": info["representation"],
                    "prompt_version": info["prompt_version"],
                    "scenarios": info["scenarios"], "usable": info["usable"],
                    "valid_rate": info["valid_rate"], "tp": m["tp"], "fp": m["fp"],
                    "tn": m["tn"], "fn": m["fn"],
                    "precision": "" if m["precision"] is None else round(m["precision"], 4),
                    "recall": "" if m["recall"] is None else round(m["recall"], 4),
                    "f1": "" if m["f1"] is None else round(m["f1"], 4),
                    "macro_f1": info["macro_f1"], "total_calls": info["total_calls"],
                    "total_seconds": info["total_seconds"],
                })
    scen_path = out_path.with_name(out_path.stem + "_scenarios.csv")
    cols2 = ["config_id", "model", "representation", "scenario_id", "usable",
             "tp", "fp", "tn", "fn", "precision", "recall", "f1", "calls", "seconds", "error"]
    with scen_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols2)
        w.writeheader()
        for r in rows:
            b = r["test"] if args.evaluate_test else r["dev"]
            b = b or {}
            w.writerow({
                "config_id": r["config_id"], "model": r["model"],
                "representation": r["representation"], "scenario_id": r["scenario_id"],
                "usable": b.get("usable"), "tp": b.get("tp"), "fp": b.get("fp"),
                "tn": b.get("tn"), "fn": b.get("fn"),
                "precision": "" if b.get("precision") is None else round(b["precision"], 4),
                "recall": "" if b.get("recall") is None else round(b["recall"], 4),
                "f1": "" if b.get("f1") is None else round(b["f1"], 4),
                "calls": r.get("calls"), "seconds": r.get("seconds"),
                "error": r.get("error") or "",
            })
    print(f"ecrit: {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
