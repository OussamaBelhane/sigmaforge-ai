"""Three-arm ablation: baseline/template, LLM only, RAG+LLM.

Designed to be testable with fixtures. Full real execution depends on local
Ollama and indexed data; this module does not invent numbers.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Callable

from contract.models import Scenario
from llm.generator import LlmGenerator
from llm.template_gen import TemplateGenerator
from rag.config import path
from validation.chain import validate


def _load_scenarios(limit: int | None = None) -> list[Scenario]:
    files = sorted(path("scenarios").glob("SC*.json"))
    scenarios = [Scenario.model_validate_json(p.read_text(encoding="utf-8")) for p in files]
    return scenarios[:limit] if limit else scenarios


def _maybe_retriever(index_dir: Path | None):
    if index_dir is None:
        index_dir = path("chroma")
    if not index_dir.exists():
        return None
    from rag.retriever import Retriever

    return Retriever(index_dir)


def _row(arm: str, scenario: Scenario, rule_yaml: str, retrieved_ids: list[str], error: str | None = None) -> dict[str, Any]:
    res = validate(rule_yaml) if rule_yaml else None
    return {
        "arm": arm,
        "scenario_id": scenario.scenario_id,
        "technique": scenario.technique,
        "retrieved_count": len(retrieved_ids),
        "retrieved_ids": ";".join(retrieved_ids),
        "yaml_ok": getattr(res, "yaml_ok", False),
        "schema_ok": getattr(res, "schema_ok", False),
        "pysigma_ok": getattr(res, "pysigma_ok", False),
        "subset_ok": getattr(res, "subset_ok", False),
        "error": error or "",
    }


def run_ablation(
    *,
    scenarios: list[Scenario] | None = None,
    retriever: Any | None = None,
    llm_generator: LlmGenerator | None = None,
    template_generator: TemplateGenerator | None = None,
    k: int = 4,
    out_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Run three arms and write CSV results.

    Arms:
    - baseline_template: deterministic template with retrieved rules when available
    - llm_only: local LLM without retrieved rules
    - rag_llm: local LLM with retrieved rules
    """
    scenarios = scenarios or _load_scenarios()
    template_generator = template_generator or TemplateGenerator()
    llm_generator = llm_generator or LlmGenerator()
    if retriever is None:
        retriever = _maybe_retriever(None)

    rows: list[dict[str, Any]] = []
    for scenario in scenarios:
        retrieved = retriever.search(scenario, k) if retriever is not None else []
        retrieved_ids = [r.rule_id for r in retrieved]

        # Baseline / reference arm (deterministic)
        try:
            yaml_text = template_generator.generate(scenario, retrieved, [])
            rows.append(_row("baseline_template", scenario, yaml_text, retrieved_ids))
        except Exception as exc:  # noqa: BLE001
            rows.append(_row("baseline_template", scenario, "", retrieved_ids, error=str(exc)))

        # LLM only
        try:
            yaml_text = llm_generator.generate(scenario, [], [])
            rows.append(_row("llm_only", scenario, yaml_text, []))
        except Exception as exc:  # noqa: BLE001
            rows.append(_row("llm_only", scenario, "", [], error=str(exc)))

        # RAG + LLM
        try:
            yaml_text = llm_generator.generate(scenario, retrieved, [])
            rows.append(_row("rag_llm", scenario, yaml_text, retrieved_ids))
        except Exception as exc:  # noqa: BLE001
            rows.append(_row("rag_llm", scenario, "", retrieved_ids, error=str(exc)))

    out = out_path or (path("leakage").parent / "ablation.csv")
    out.parent.mkdir(parents=True, exist_ok=True)
    cols = [
        "arm",
        "scenario_id",
        "technique",
        "retrieved_count",
        "retrieved_ids",
        "yaml_ok",
        "schema_ok",
        "pysigma_ok",
        "subset_ok",
        "error",
    ]
    with open(out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)
    return rows


if __name__ == "__main__":
    # Fixture-friendly local run: will use deterministic baseline and local LLM when available.
    rows = run_ablation()
    print(json.dumps({"rows": len(rows), "out": str(path("leakage").parent / "ablation.csv")}, ensure_ascii=False))
