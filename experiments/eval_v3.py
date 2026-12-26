"""Evaluation v3 sur partition stricte developpement / test.

Configurations comparees sur le meme jeu de test jamais vu par le LLM :
  1. retrieval_copy      : copie de la regle SigmaHQ la plus proche (baseline)
  2. llm_no_rag          : LLM local structure, sans retrieval, sans reparation
  3. rag_llm_no_repair   : LLM local structure avec retrieval, sans reparation
  4. rag_llm_repair      : pipeline complet avec reparation par contre-exemples (dev)

Le LLM ne recoit que le scenario de developpement. Le test n'est evalue qu'apres
que la regle a ete produite et figee ; cette etape est controlee par --evaluate-test.

Usage :
    python -m experiments.eval_v3 --evaluate-test
    python -m experiments.eval_v3 --scenarios SC04 --configs rag_llm_repair
    python -m experiments.eval_v3 --evaluate-test --configs all
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from contract.models import RetrievedRule, Scenario
from experiments.leakage import _fmt, _ratios
from llm import ollama_client
from llm.sigma_compiler import compile_rule
from llm.spec_generator import StructuredSpecGenerator
from metrics.compute import score as score_rule
from prompts.sigma_v3 import PROMPT_VERSION
from rag import deps
from rag.config import load_config, path
from rag.retriever import Retriever
from refinement.counterexample_loop import _objective, run_counterexample_pipeline
from scripts.data_splits import (
    SCENARIO_IDS,
    manifest_digest,
    split_manifest_summary,
    split_scenario_by_manifest,
)
from validation.chain import validate

CONFIGS = ("retrieval_copy", "llm_no_rag", "rag_llm_no_repair", "rag_llm_repair")
SPLIT_FILE = "data/splits/v3.json"


def _load_split_manifest() -> dict[str, Any]:
    fp = Path(SPLIT_FILE)
    if not fp.is_absolute():
        fp = Path(__file__).resolve().parent.parent / SPLIT_FILE
    return json.loads(fp.read_text(encoding="utf-8"))


def _load_scenarios(ids: tuple[str, ...] | list[str]) -> dict[str, Scenario]:
    out = {}
    for sid in ids:
        fp = path("scenarios") / f"{sid}.json"
        out[sid] = Scenario.model_validate_json(fp.read_text(encoding="utf-8"))
    return out


def _rule_counts_zero(scenario: Scenario) -> dict[str, Any]:
    pos = sum(ev.label == "malicious" for ev in scenario.events)
    neg = len(scenario.events) - pos
    p, r, f1 = _ratios(0, 0, pos)
    return {
        "scored": False, "tp": 0, "fp": 0, "tn": neg, "fn": pos,
        "precision": p, "recall": r, "f1": f1,
        "false_positives": [],
    }


def _eval_outcome(rule_yaml: str | None, val: Any, scenario: Scenario) -> dict[str, Any]:
    """Evalue une regle sur un scenario, avec repli zero-alerte si non utilisable."""
    if not rule_yaml or val is None or not getattr(val, "subset_ok", False):
        row = _rule_counts_zero(scenario)
        row["usable"] = False
        return row
    rule = deps.parse_sigma(rule_yaml)
    out = deps.score(rule, scenario.events)
    return {
        "scored": True, "usable": True,
        "tp": out.tp, "fp": out.fp, "tn": out.tn, "fn": out.fn,
        "precision": out.precision, "recall": out.recall, "f1": out.f1,
        "false_positives": [fp.model_dump(mode="json") for fp in out.false_positives[:20]],
        "false_positive_count": len(out.false_positives),
    }


def _dev_from_history(history: list[dict[str, Any]]) -> dict[str, Any] | None:
    for step in history:
        if step.get("kind") in ("initial", "validation_retry") and step.get("accepted"):
            return step
    return None


def _retrieval_copy_rule(scenario: Scenario, retrieved: list[RetrievedRule]) -> tuple[str | None, Any, str | None]:
    if not retrieved:
        return None, None, "aucune regle retrievee"
    rule_path = path("sigmahq") / retrieved[0].path
    try:
        text = rule_path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, None, f"lecture impossible: {exc}"
    val = validate(text)
    return text, val, None


def _history_has_test_leak(history: list[dict[str, Any]], test_scenario: Scenario) -> bool:
    """Verification d'audit : aucune source d'evenement de test dans les prompts."""
    sources = {ev.source for ev in test_scenario.events if ev.source}
    for step in history:
        prompt = step.get("prompt") or ""
        if any(src in prompt for src in sources):
            return True
    return False


def evaluate_scenario(
    sid: str,
    dev: Scenario,
    test: Scenario | None,
    retriever: Retriever,
    *,
    k: int,
    configs: tuple[str, ...],
    max_revisions: int,
    evaluate_test: bool,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    # Le retrieval n'utilise que les metadonnees du scenario (identiques dev/test).
    retrieved = retriever.search(dev, k)
    retrieved_ids = [r.rule_id for r in retrieved]

    if "retrieval_copy" in configs:
        t0 = time.perf_counter()
        yaml_text, val, err = _retrieval_copy_rule(dev, retrieved)
        dev_eval = _eval_outcome(yaml_text, val, dev)
        test_eval = _eval_outcome(yaml_text, val, test) if evaluate_test and test else None
        rows.append({
            "config": "retrieval_copy", "scenario_id": sid,
            "use_rag": True, "repair": False, "scored": dev_eval.get("scored", False),
            "usable_dev": dev_eval.get("usable", False),
            "dev": dev_eval, "test": test_eval,
            "validation": val.model_dump(mode="json") if val else None,
            "rule_yaml": yaml_text, "spec": None,
            "model": None, "prompt_version": None,
            "seconds": round(time.perf_counter() - t0, 2), "calls": 0,
            "accepted_revisions": 0, "error": err,
            "retrieved": retrieved_ids,
        })

    if "llm_no_rag" in configs:
        gen = StructuredSpecGenerator()
        t0 = time.perf_counter()
        result = run_counterexample_pipeline(
            dev, [], generator=gen, use_rag=False,
            max_revisions=0,
        )
        seconds = round(time.perf_counter() - t0, 2)
        # PipelineResult stocke les objets Pydantic : on passe par to_dict.
        payload = result.to_dict()
        dev_eval = _eval_outcome(payload["final_rule_yaml"], result.final_validation, dev)
        test_eval = _eval_outcome(payload["final_rule_yaml"], result.final_validation, test) if evaluate_test and test else None
        leak = _history_has_test_leak(payload["history"], test) if (test and evaluate_test) else False
        rows.append({
            "config": "llm_no_rag", "scenario_id": sid,
            "use_rag": False, "repair": False, "scored": dev_eval.get("scored", False),
            "usable_dev": dev_eval.get("usable", False),
            "dev": dev_eval, "test": test_eval,
            "validation": payload["final_validation"],
            "rule_yaml": payload["final_rule_yaml"], "spec": payload["final_spec"],
            "model": payload["model"], "prompt_version": PROMPT_VERSION,
            "seconds": seconds, "calls": payload["generator_calls"],
            "accepted_revisions": 0, "error": payload["error"],
            "retrieved": [], "history": payload["history"],
            "audit_test_leak_in_prompts": leak,
        })

    if "rag_llm_no_repair" in configs or "rag_llm_repair" in configs:
        gen = StructuredSpecGenerator()
        t0 = time.perf_counter()
        result = run_counterexample_pipeline(
            dev, retrieved, generator=gen, use_rag=True,
            max_revisions=max_revisions,
        )
        seconds = round(time.perf_counter() - t0, 2)
        payload = result.to_dict()
        initial = _dev_from_history(payload["history"])
        if "rag_llm_no_repair" in configs:
            prefix = []
            if initial:
                init_version = initial.get("version")
                prefix = [step for step in payload["history"]
                          if step.get("version", 0) <= init_version]
                init_yaml = initial.get("rule_yaml")
                init_val_dump = initial.get("validation")
                init_val = result.final_validation if init_yaml == payload["final_rule_yaml"] else None
                if init_val is None and init_val_dump is not None:
                    from contract.models import ValidationResult
                    init_val = ValidationResult.model_validate(init_val_dump)
            else:
                init_yaml, init_val = None, None
            init_seconds = round(sum(float(step.get("seconds") or 0) for step in prefix), 2)
            dev_eval = _eval_outcome(init_yaml, init_val, dev)
            test_eval = _eval_outcome(init_yaml, init_val, test) if evaluate_test and test else None
            rows.append({
                "config": "rag_llm_no_repair", "scenario_id": sid,
                "use_rag": True, "repair": False,
                "scored": dev_eval.get("scored", False),
                "usable_dev": dev_eval.get("usable", False),
                "dev": dev_eval, "test": test_eval,
                "validation": init_val_dump,
                "rule_yaml": init_yaml,
                "spec": initial.get("spec") if initial else None,
                "model": payload["model"], "prompt_version": PROMPT_VERSION,
                "seconds": init_seconds, "calls": len(prefix) if initial else 0,
                "accepted_revisions": 0, "error": None if initial else payload["error"],
                "retrieved": retrieved_ids,
            })

        if "rag_llm_repair" in configs:
            dev_eval = _eval_outcome(payload["final_rule_yaml"], result.final_validation, dev)
            test_eval = _eval_outcome(payload["final_rule_yaml"], result.final_validation, test) if evaluate_test and test else None
            leak = _history_has_test_leak(payload["history"], test) if (test and evaluate_test) else False
            rows.append({
                "config": "rag_llm_repair", "scenario_id": sid,
                "use_rag": True, "repair": True,
                "scored": dev_eval.get("scored", False),
                "usable_dev": dev_eval.get("usable", False),
                "dev": dev_eval, "test": test_eval,
                "validation": payload["final_validation"],
                "rule_yaml": payload["final_rule_yaml"],
                "spec": payload["final_spec"],
                "model": payload["model"], "prompt_version": PROMPT_VERSION,
                "seconds": seconds, "calls": payload["generator_calls"],
                "accepted_revisions": payload["accepted_revisions"],
                "error": payload["error"],
                "retrieved": retrieved_ids,
                "history": payload["history"],
                "audit_test_leak_in_prompts": leak,
            })
    return rows


def _row_metric(row: dict[str, Any], split: str, key: str) -> Any:
    block = row.get(split)
    if not block:
        return None
    return block.get(key)


def _summarize_config(rows: list[dict[str, Any]], split: str) -> dict[str, Any]:
    usable = sum(1 for r in rows if (r.get(split) or {}).get("usable"))
    scored = sum(1 for r in rows if (r.get(split) or {}).get("scored"))
    totals = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    per_scenario = []
    for row in rows:
        block = row.get(split) or {}
        for key in totals:
            totals[key] += int(block.get(key) or 0)
        f1 = block.get("f1")
        per_scenario.append({
            "scenario_id": row["scenario_id"],
            "usable": bool(block.get("usable")),
            "scored": bool(block.get("scored")),
            "tp": int(block.get("tp") or 0), "fp": int(block.get("fp") or 0),
            "tn": int(block.get("tn") or 0), "fn": int(block.get("fn") or 0),
            "precision": block.get("precision"), "recall": block.get("recall"),
            "f1": f1,
        })
    p, r, f1 = _ratios(totals["tp"], totals["fp"], totals["fn"])
    f1_values = [float(s["f1"]) if s["f1"] is not None else 0.0 for s in per_scenario]
    f1_usable = [float(s["f1"]) for s in per_scenario if s["scored"] and s["f1"] is not None]
    return {
        "scenarios": len(rows), "usable": usable, "scored": scored,
        "macro_f1_all_scenarios": round(sum(f1_values) / len(f1_values), 4) if f1_values else None,
        "macro_f1_scored": round(sum(f1_usable) / len(f1_usable), 4) if f1_usable else None,
        "micro": {
            **totals,
            "precision": p, "recall": r, "f1": f1,
        },
        "per_scenario": per_scenario,
    }


def _write_csv(path_out: Path, rows: list[dict[str, Any]], evaluate_test: bool) -> None:
    cols = ["config", "scenario_id", "usable", "tp", "fp", "tn", "fn",
            "precision", "recall", "f1", "calls", "seconds", "accepted_revisions", "error"]
    with path_out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        for row in rows:
            block = row.get("test") if evaluate_test else row.get("dev")
            block = block or {}
            writer.writerow({
                "config": row["config"], "scenario_id": row["scenario_id"],
                "usable": block.get("usable"),
                "tp": block.get("tp"), "fp": block.get("fp"),
                "tn": block.get("tn"), "fn": block.get("fn"),
                "precision": "" if block.get("precision") is None else round(block["precision"], 4),
                "recall": "" if block.get("recall") is None else round(block["recall"], 4),
                "f1": "" if block.get("f1") is None else round(block["f1"], 4),
                "calls": row.get("calls"), "seconds": row.get("seconds"),
                "accepted_revisions": row.get("accepted_revisions"),
                "error": row.get("error") or "",
            })


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", default="all",
                    help="all ou liste separee par des virgules parmi " + ",".join(CONFIGS))
    ap.add_argument("--scenarios", default="all", help="all ou SC01,SC04,...")
    ap.add_argument("--max-revisions", type=int, default=3)
    ap.add_argument("--evaluate-test", action="store_true",
                    help="evalue le split de test apres generation (a utiliser une fois le protocole fige)")
    ap.add_argument("--out", default="experiments/out/eval_v3.json")
    args = ap.parse_args(argv)

    configs = CONFIGS if args.configs == "all" else tuple(
        c.strip() for c in args.configs.split(",") if c.strip()
    )
    for c in configs:
        if c not in CONFIGS:
            print(f"configuration inconnue: {c}")
            return 2
    ids = list(SCENARIO_IDS) if args.scenarios == "all" else [
        s.strip().upper() for s in args.scenarios.split(",") if s.strip()
    ]
    for sid in ids:
        if sid not in SCENARIO_IDS:
            print(f"scenario inconnu: {sid}")
            return 2

    manifest = _load_split_manifest()
    if manifest.get("digest") != manifest_digest(manifest):
        print("manifeste de split incoherent : relancer scripts/build_splits.py --check")
        return 1
    scenarios_full = _load_scenarios(ids)
    dev_test: dict[str, tuple[Scenario, Scenario]] = {}
    for sid, full in scenarios_full.items():
        dev, test = split_scenario_by_manifest(full, manifest["scenarios"][sid])
        if {e.index for e in dev.events} & {e.index for e in test.events}:
            print(f"{sid}: recouvrement dev/test interdit")
            return 1
        dev_test[sid] = (dev, test)

    k = int(load_config()["retrieval"]["k"])
    retriever = Retriever(path("chroma"))
    rows: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "version": "v3",
        "model": ollama_client._model(),
        "prompt_version": PROMPT_VERSION,
        "split_manifest": SPLIT_FILE,
        "split_digest": manifest["digest"],
        "evaluate_test": bool(args.evaluate_test),
        "configs": list(configs),
        "scenarios_requested": ids,
        "k": k,
        "encoder": None,
        "processor": None,
        "rows": rows,
    }
    try:
        from rag.embed import encoder_id
        result["encoder"] = encoder_id()
    except Exception:
        pass
    try:
        result["processor"] = ollama_client.processor_label()
    except Exception:
        pass

    for sid in ids:
        dev, test = dev_test[sid]
        t0 = time.perf_counter()
        print(f"[{sid}] dev={len(dev.events)} ({sum(e.label == 'malicious' for e in dev.events)} pos) "
              f"test={len(test.events)} ({sum(e.label == 'malicious' for e in test.events)} pos) "
              f"configs={','.join(configs)}", flush=True)
        new_rows = evaluate_scenario(
            sid, dev, test, retriever, k=k, configs=configs,
            max_revisions=args.max_revisions,
            evaluate_test=bool(args.evaluate_test),
        )
        for row in new_rows:
            rows.append(row)
            block = row.get("test") if args.evaluate_test else row.get("dev")
            block = block or {}
            print(f"  {row['config']:18} usable={block.get('usable')} "
                  f"TP={block.get('tp')} FP={block.get('fp')} TN={block.get('tn')} "
                  f"FN={block.get('fn')} F1={_fmt(block.get('f1'))} "
                  f"calls={row.get('calls')} {row.get('seconds')}s "
                  f"err={row.get('error') or ''}", flush=True)
        print(f"[{sid}] done in {round(time.perf_counter() - t0, 1)}s", flush=True)
        # Sauvegarde incrementale pour ne rien perdre en cas d'interruption.
        out_path = Path(args.out)
        if not out_path.is_absolute():
            out_path = Path(__file__).resolve().parent.parent / args.out
        out_path.parent.mkdir(parents=True, exist_ok=True)
        result["summary_dev"] = {
            c: _summarize_config([r for r in rows if r["config"] == c], "dev")
            for c in configs
        }
        if args.evaluate_test:
            result["summary_test"] = {
                c: _summarize_config([r for r in rows if r["config"] == c], "test")
                for c in configs
            }
        out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8")
        csv_path = out_path.with_name(out_path.stem + "_scenarios.csv")
        _write_csv(csv_path, rows, bool(args.evaluate_test))

    # Resume final par configuration.
    summary_dev = {
        c: _summarize_config([r for r in rows if r["config"] == c], "dev")
        for c in configs
    }
    result["summary_dev"] = summary_dev
    if args.evaluate_test:
        result["summary_test"] = {
            c: _summarize_config([r for r in rows if r["config"] == c], "test")
            for c in configs
        }
    result["split_summary"] = split_manifest_summary(manifest)
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = Path(__file__).resolve().parent.parent / args.out
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
    _write_csv(out_path.with_name(out_path.stem + "_scenarios.csv"), rows,
               bool(args.evaluate_test))
    sum_path = out_path.with_name(out_path.stem + "_summary.csv")
    with sum_path.open("w", newline="", encoding="utf-8") as fh:
        cols = ["split", "config", "scenarios", "usable", "scored", "tp", "fp", "tn", "fn",
                "precision", "recall", "f1", "macro_f1_all_scenarios", "macro_f1_scored"]
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        summaries = [("dev", summary_dev)]
        if args.evaluate_test:
            summaries.append(("test", result["summary_test"]))
        for split, by_config in summaries:
            for config, info in by_config.items():
                micro = info["micro"]
                writer.writerow({
                    "split": split, "config": config,
                    "scenarios": info["scenarios"], "usable": info["usable"],
                    "scored": info["scored"], "tp": micro["tp"], "fp": micro["fp"],
                    "tn": micro["tn"], "fn": micro["fn"],
                    "precision": "" if micro["precision"] is None else round(micro["precision"], 4),
                    "recall": "" if micro["recall"] is None else round(micro["recall"], 4),
                    "f1": "" if micro["f1"] is None else round(micro["f1"], 4),
                    "macro_f1_all_scenarios": info["macro_f1_all_scenarios"],
                    "macro_f1_scored": info["macro_f1_scored"],
                })
    print(f"resultats ecrits: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
