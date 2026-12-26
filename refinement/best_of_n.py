"""Best-of-N verifier-guided generation for SigmaForge AI.

The language model is sampled K times with controlled decoding temperatures.
Each candidate is compiled and validated deterministically, then scored only on
the development split. The best candidate is repaired with counter-examples if
it still makes development errors. The test split is never passed to this
module.

This turns generation into an AI search/selection pipeline:
    sample K JSON specifications -> compile -> validate -> score on dev ->
    select with parsimony -> counterexample repair -> final rule.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import yaml

from contract.models import RetrievedRule, Scenario, TestOutcome, ValidationResult
from llm.sigma_compiler import RuleSpec, compile_rule, spec_to_json
from llm.spec_generator import StructuredSpecGenerator
from prompts.sigma_v3 import PROMPT_VERSION, build_spec_prompt
from rag import deps
from refinement.counterexample_loop import (
    _compile_and_evaluate,
    _objective,
    _revision_feedback,
    _summary_text,
)
from validation.chain import validate

DEFAULT_TEMPERATURES = (0.0, 0.5, 0.8)


@dataclass
class CandidateRecord:
    index: int
    temperature: float
    prompt: str
    raw_response: str | None
    spec: RuleSpec | None
    rule_yaml: str | None
    validation: ValidationResult | None
    dev: TestOutcome | None
    error: str | None
    seconds: float
    parsimony: int | None = None
    selected: bool = False
    attempts: int = 1


@dataclass
class BestOfNResult:
    final_spec: RuleSpec | None
    final_rule_yaml: str | None
    final_validation: ValidationResult | None
    final_dev: TestOutcome | None
    candidates: list[dict[str, Any]] = field(default_factory=list)
    repair_history: list[dict[str, Any]] = field(default_factory=list)
    selected_index: int | None = None
    generator_calls: int = 0
    accepted_revisions: int = 0
    seconds: float = 0.0
    uncertainty: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    model: str | None = None
    prompt_version: str = PROMPT_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "final_spec": self.final_spec.model_dump(mode="json") if self.final_spec else None,
            "final_rule_yaml": self.final_rule_yaml,
            "final_validation": self.final_validation.model_dump(mode="json") if self.final_validation else None,
            "final_dev": self.final_dev.model_dump(mode="json") if self.final_dev else None,
            "candidates": self.candidates,
            "repair_history": self.repair_history,
            "selected_index": self.selected_index,
            "generator_calls": self.generator_calls,
            "accepted_revisions": self.accepted_revisions,
            "seconds": round(self.seconds, 2),
            "uncertainty": self.uncertainty,
            "error": self.error,
            "model": self.model,
            "prompt_version": self.prompt_version,
        }


def rule_complexity(spec: RuleSpec | None) -> int:
    """Number of clauses plus number of stored values (parsimony tie-breaker)."""
    if spec is None:
        return 10**9
    total = 0
    for clause in [*spec.selection, *spec.filter]:
        total += 1 + len(clause.values)
    return total


def _predictions(rule_yaml: str, scenario: Scenario) -> list[bool]:
    from testing.matcher import match, parse_sigma

    rule = parse_sigma(rule_yaml)
    return [match(rule, ev.event) for ev in scenario.events]


def compute_self_consistency(
    candidates: list[dict[str, Any]], dev_scenario: Scenario
) -> dict[str, Any]:
    """Mesure l'accord comportemental entre candidats valides sur le dev.

    Deux candidats sont d'accord sur un evenement s'ils prennent la meme decision
    binaire. L'incertitude est le complement de l'accord moyen par paires.
    """
    valid = [c for c in candidates if c.get("rule_yaml") and c.get("dev")]
    if not valid:
        return {
            "valid_candidates": 0,
            "distinct_rules": 0,
            "mean_pairwise_agreement": None,
            "disagreement_rate": None,
            "dev_f1_min": None,
            "dev_f1_max": None,
            "dev_f1_spread": None,
        }
    preds: list[list[bool]] = []
    for cand in valid:
        try:
            preds.append(_predictions(cand["rule_yaml"], dev_scenario))
        except Exception:  # noqa: BLE001
            continue
    agreements: list[float] = []
    for i in range(len(preds)):
        for j in range(i + 1, len(preds)):
            if not dev_scenario.events:
                continue
            same = sum(1 for a, b in zip(preds[i], preds[j]) if a == b)
            agreements.append(same / len(dev_scenario.events))
    distinct = set()
    for cand in valid:
        try:
            doc = yaml.safe_load(cand["rule_yaml"]) or {}
            distinct.add(json.dumps(doc.get("detection"), sort_keys=True, default=str))
        except Exception:  # noqa: BLE001
            pass
    f1s = [c["dev"].get("f1") for c in valid if c["dev"].get("f1") is not None]
    mean_agreement = sum(agreements) / len(agreements) if agreements else None
    f1_min = min(f1s) if f1s else None
    f1_max = max(f1s) if f1s else None
    return {
        "valid_candidates": len(valid),
        "distinct_rules": len(distinct),
        "mean_pairwise_agreement": round(mean_agreement, 4) if mean_agreement is not None else None,
        "disagreement_rate": round(1 - mean_agreement, 4) if mean_agreement is not None else None,
        "dev_f1_min": round(min(f1s), 4) if f1s else None,
        "dev_f1_max": round(max(f1s), 4) if f1s else None,
        "dev_f1_spread": round(max(f1s) - min(f1s), 4) if len(f1s) >= 2 else None,
    }


def _candidate_to_dict(c: CandidateRecord) -> dict[str, Any]:
    return {
        "index": c.index,
        "temperature": c.temperature,
        "prompt": c.prompt,
        "raw_response": c.raw_response,
        "spec": c.spec.model_dump(mode="json") if c.spec else None,
        "rule_yaml": c.rule_yaml,
        "validation": c.validation.model_dump(mode="json") if c.validation else None,
        "dev": c.dev.model_dump(mode="json") if c.dev else None,
        "error": c.error,
        "seconds": round(c.seconds, 2),
        "parsimony": c.parsimony,
        "selected": c.selected,
        "attempts": c.attempts,
    }


def _select_best(records: list[CandidateRecord]) -> CandidateRecord | None:
    valid = [c for c in records if c.spec is not None and c.dev is not None]
    if not valid:
        return None

    def key(c: CandidateRecord) -> tuple[Any, ...]:
        return (*_objective(c.dev), -(c.parsimony or 0), -c.index)

    return max(valid, key=key)


def _repair_selected(
    dev_scenario: Scenario,
    retrieved: list[RetrievedRule],
    selected: CandidateRecord,
    *,
    use_rag: bool,
    max_revisions: int,
    repair_generator: Any = None,
) -> tuple[CandidateRecord, list[dict[str, Any]], int]:
    """Repair the selected candidate on dev only, keeping only strict improvements."""
    history: list[dict[str, Any]] = []
    calls = 0
    best = selected
    for round_number in range(1, max_revisions + 1):
        if best.dev is None or (best.dev.fp == 0 and best.dev.fn == 0):
            break
        feedback = _revision_feedback(
            dev_scenario, best.spec, best.dev, round_number=round_number
        )
        prompt = build_spec_prompt(dev_scenario, retrieved, feedback, use_rag=use_rag)

        def attempt(p: str, kind: str) -> tuple[CandidateRecord, dict[str, Any]]:
            nonlocal calls
            t0 = time.perf_counter()
            calls += 1
            gen = repair_generator if repair_generator is not None else StructuredSpecGenerator(temperature=0.0)
            try:
                spec = gen.complete(p)
                raw = gen.last_raw
                rule_yaml, val, outcome, error = _compile_and_evaluate(dev_scenario, spec)
            except Exception as exc:  # noqa: BLE001
                spec, raw, rule_yaml, val, outcome = None, gen.last_raw, None, None, None
                error = f"{type(exc).__name__}: {exc}"
            secs = time.perf_counter() - t0
            rec = CandidateRecord(
                index=-1, temperature=0.0, prompt=p, raw_response=raw, spec=spec,
                rule_yaml=rule_yaml, validation=val, dev=outcome, error=error,
                seconds=secs, parsimony=rule_complexity(spec) if spec else None,
            )
            hist = {
                "version": len(history) + 1,
                "kind": kind,
                "prompt": p,
                "raw_response": raw,
                "spec": spec.model_dump(mode="json") if spec else None,
                "rule_yaml": rule_yaml,
                "validation": val.model_dump(mode="json") if val else None,
                "dev": outcome.model_dump(mode="json") if outcome else None,
                "seconds": round(secs, 2),
                "accepted": False,
                "note": error or (outcome is not None and _summary_text(outcome)) or "",
            }
            return rec, hist

        cand, hist = attempt(prompt, "revision")
        history.append(hist)
        if cand is None or cand.dev is None:
            retry_prompt = build_spec_prompt(
                dev_scenario, retrieved,
                "REVISION COMPILATION ERROR:\n- "
                + str(cand.error if cand is not None else "reponse invalide"),
                use_rag=use_rag,
            )
            cand, hist = attempt(retry_prompt, "revision_retry")
            history.append(hist)
            if cand is None or cand.dev is None:
                break
        accepted = _objective(cand.dev) > _objective(best.dev)
        hist["accepted"] = accepted
        if accepted:
            hist["note"] = (
                f"accepted: {_summary_text(best.dev)} -> {_summary_text(cand.dev)}"
            )
            cand.selected = True
            best = cand
        else:
            hist["note"] = (
                f"rejected: {_summary_text(best.dev)} -> {_summary_text(cand.dev)}"
            )
        if not accepted:
            break
    return best, history, calls

def run_best_of_n_pipeline(
    dev_scenario: Scenario,
    retrieved: list[RetrievedRule] | None = None,
    *,
    k: int = 3,
    temperatures: tuple[float, ...] = DEFAULT_TEMPERATURES,
    use_rag: bool = True,
    max_revisions: int = 2,
    max_validation_retries: int = 1,
    generator_factory: Callable[[int, float], StructuredSpecGenerator] | None = None,
    repair_generator: Any = None,
) -> BestOfNResult:
    """Generate K candidates on dev, select with verifier, optionally repair."""
    if k < 1:
        raise ValueError("k doit etre >= 1")
    if not temperatures:
        raise ValueError("temperatures ne peut pas etre vide")
    retrieved = list(retrieved or []) if use_rag else []
    prompt = build_spec_prompt(dev_scenario, retrieved, None, use_rag=use_rag)
    records: list[CandidateRecord] = []
    total_calls = 0
    t_start = time.perf_counter()
    for i in range(k):
        temp = float(temperatures[i % len(temperatures)])
        gen = (
            generator_factory(i, temp)
            if generator_factory is not None
            else StructuredSpecGenerator(temperature=temp)
        )
        t0 = time.perf_counter()
        spec = raw = rule_yaml = val = outcome = error = None
        call_prompt = prompt
        attempts = 0
        for attempt in range(max_validation_retries + 1):
            attempts = attempt + 1
            if attempt > 0:
                call_prompt = build_spec_prompt(dev_scenario, retrieved, feedback, use_rag=use_rag)
            try:
                spec = gen.complete(call_prompt)
                raw = gen.last_raw
                rule_yaml, val, outcome, error = _compile_and_evaluate(dev_scenario, spec)
            except Exception as exc:  # noqa: BLE001
                spec, raw, rule_yaml, val, outcome = None, getattr(gen, "last_raw", None), None, None, None
                error = f"{type(exc).__name__}: {exc}"
            total_calls += 1
            if error is None and outcome is not None:
                break
            feedback = (
                "REJECTED CANDIDATE. Return a corrected JSON specification.\n"
                f"Error: {error}\n"
                "Respect at most 3 values per clause, at most 2 selection clauses "
                "and use only fields and values present in the development events."
            )
        secs = time.perf_counter() - t0
        record = CandidateRecord(
            index=i, temperature=temp, prompt=call_prompt, raw_response=raw, spec=spec,
            rule_yaml=rule_yaml, validation=val, dev=outcome, error=error,
            seconds=secs, parsimony=rule_complexity(spec) if spec else None,
            attempts=attempts,
        )
        records.append(record)

    selected = _select_best(records)
    if selected is None:
        candidates = [_candidate_to_dict(c) for c in records]
        return BestOfNResult(
            final_spec=None, final_rule_yaml=None, final_validation=None,
            final_dev=None, candidates=candidates, repair_history=[],
            selected_index=None, generator_calls=total_calls,
            seconds=time.perf_counter() - t_start, error="aucun candidat valide",
            model=None, uncertainty=compute_self_consistency(candidates, dev_scenario),
        )
    selected.selected = True

    best = selected
    repair_hist: list[dict[str, Any]] = []
    accepted_revisions = 0
    if max_revisions > 0:
        best, repair_hist, extra_calls = _repair_selected(
            dev_scenario, retrieved, selected, use_rag=use_rag,
            max_revisions=max_revisions, repair_generator=repair_generator,
        )
        total_calls += extra_calls
        accepted_revisions = sum(1 for h in repair_hist if h.get("accepted"))

    candidates = [_candidate_to_dict(c) for c in records]
    uncertainty = compute_self_consistency(candidates, dev_scenario)
    model_name = None
    try:
        from llm import ollama_client

        model_name = ollama_client._model()
    except Exception:  # noqa: BLE001
        pass
    return BestOfNResult(
        final_spec=best.spec,
        final_rule_yaml=best.rule_yaml,
        final_validation=best.validation,
        final_dev=best.dev,
        candidates=candidates,
        repair_history=repair_hist,
        selected_index=selected.index,
        generator_calls=total_calls,
        accepted_revisions=accepted_revisions,
        seconds=time.perf_counter() - t_start,
        uncertainty=uncertainty,
        error=None,
        model=model_name,
    )


__all__ = [
    "BestOfNResult", "CandidateRecord", "DEFAULT_TEMPERATURES",
    "compute_self_consistency", "rule_complexity", "run_best_of_n_pipeline",
]
