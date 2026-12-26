"""Boucle de generation et de reparation par contre-exemples (dev uniquement).

Deroulement :
1. le LLM produit une specification JSON (RuleSpec) ;
2. le compilateur deterministe construit le YAML Sigma ;
3. la validation a quatre drapeaux verifie la regle ;
4. la regle est testee sur le split de developpement ;
5. en cas de faux positifs ou de faux negatifs, ces contre-exemples sont renvoyes
   au LLM avec la specification courante ;
6. la meilleure regle de developpement est conservee.

Le scenario de test n'est jamais accepte par cette boucle : l'appelant doit lui
passer uniquement le scenario de developpement (ou le scenario de demonstration).
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from contract.models import RetrievedRule, Scenario, TestOutcome, ValidationResult
from llm.sigma_compiler import (
    PREFERRED_FIELDS,
    RuleSpec,
    SpecCompileError,
    compile_rule,
    spec_to_json,
)
from llm.spec_generator import SpecGenerationError, StructuredSpecGenerator
from prompts.sigma_v3 import PROMPT_VERSION, build_spec_prompt
from rag import deps
from validation.chain import validate


@dataclass
class PipelineResult:
    final_spec: RuleSpec | None
    final_rule_yaml: str | None
    final_validation: ValidationResult | None
    final_dev: TestOutcome | None
    history: list[dict[str, Any]] = field(default_factory=list)
    generator_calls: int = 0
    accepted_revisions: int = 0
    error: str | None = None
    model: str | None = None
    prompt_version: str = PROMPT_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "final_spec": self.final_spec.model_dump(mode="json") if self.final_spec else None,
            "final_rule_yaml": self.final_rule_yaml,
            "final_validation": self.final_validation.model_dump(mode="json") if self.final_validation else None,
            "final_dev": self.final_dev.model_dump(mode="json") if self.final_dev else None,
            "history": self.history,
            "generator_calls": self.generator_calls,
            "accepted_revisions": self.accepted_revisions,
            "error": self.error,
            "model": self.model,
            "prompt_version": self.prompt_version,
        }


def _event_summary(event: dict[str, Any], fields: list[str], limit: int = 140) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in fields:
        if key in event and isinstance(event[key], (str, int, float, bool)) and str(event[key]).strip():
            value = event[key]
            if isinstance(value, str):
                value = value.replace("\r", " ").replace("\n", " ")[:limit]
            out[key] = value
    return out


def _display_fields(dev: Scenario) -> list[str]:
    available = set()
    for ev in dev.events:
        for key, value in ev.event.items():
            if isinstance(value, (str, int, float, bool)) and str(value).strip():
                available.add(key)
    fields = [f for f in PREFERRED_FIELDS if f in available]
    return (fields or sorted(available))[:8]


def _fmt_metric(value: Any) -> str:
    return "n/a" if value is None else f"{value:.3f}" if isinstance(value, float) else str(value)


def _summary_text(outcome: TestOutcome | None) -> str:
    if outcome is None:
        return "non evaluee"
    return (
        f"TP={outcome.tp} FP={outcome.fp} TN={outcome.tn} FN={outcome.fn} "
        f"precision={_fmt_metric(outcome.precision)} rappel={_fmt_metric(outcome.recall)} "
        f"F1={_fmt_metric(outcome.f1)}"
    )


def _objective(outcome: TestOutcome | None) -> tuple[float, int, int, int]:
    if outcome is None:
        return (-1.0, -10**9, -10**9, 0)
    f1 = outcome.f1 if outcome.f1 is not None else 0.0
    return (round(float(f1), 8), -(outcome.fp + outcome.fn), -outcome.fp, outcome.tp)


def _serialize_validation(val: ValidationResult | None) -> dict[str, Any] | None:
    return val.model_dump(mode="json") if val is not None else None


def _serialize_outcome(out: TestOutcome | None) -> dict[str, Any] | None:
    return out.model_dump(mode="json") if out is not None else None


def _revision_feedback(
    dev: Scenario,
    spec: RuleSpec,
    outcome: TestOutcome,
    *,
    round_number: int,
) -> str:
    fields = _display_fields(dev)
    by_index = {ev.index: ev for ev in dev.events}

    fp_lines: list[str] = []
    seen_clauses: set[str] = set()
    for fp in outcome.false_positives:
        clause = fp.matched_clause or "(clause inconnue)"
        if clause in seen_clauses and len(fp_lines) >= 1:
            continue
        seen_clauses.add(clause)
        ev = by_index.get(fp.event_index)
        summary = _event_summary(ev.event, fields) if ev else {}
        fp_lines.append(
            f"- index={fp.event_index} clause_matchee={clause!r} "
            f"evenement={json.dumps(summary, ensure_ascii=False)}"
        )
        if len(fp_lines) >= 3:
            break

    from testing.matcher import match

    rule = deps.parse_sigma(compile_rule(dev, spec))
    fn_lines: list[str] = []
    for ev in dev.events:
        if ev.label != "malicious":
            continue
        if match(rule, ev.event):
            continue
        fn_lines.append(
            f"- index={ev.index} evenement={json.dumps(_event_summary(ev.event, fields), ensure_ascii=False)}"
        )
        if len(fn_lines) >= 2:
            break

    fp_header = (
        f"FALSE POSITIVES: {outcome.fp} benign development event(s) matched by the current rule."
        if outcome.fp else "FALSE POSITIVES: none."
    )
    fn_header = (
        f"FALSE NEGATIVES: {outcome.fn} malicious development event(s) missed by the current rule."
        if outcome.fn else "FALSE NEGATIVES: none."
    )
    parts = [
        f"REVISION ROUND {round_number} (development split only).",
        f"Current JSON specification: {spec_to_json(spec)}",
        f"Current development results: {_summary_text(outcome)}",
        fp_header,
        *(fp_lines or ["- none"]),
        fn_header,
        *(fn_lines or ["- none"]),
        "Fix the specification so that it removes the false positives and/or recovers "
        "the false negatives while staying general for unseen hosts and campaigns.",
        "Keep the JSON small and valid. Do not memorize hostnames, user names, unique "
        "process IDs, timestamps or one-off hashes.",
        "Use only allowed fields and values that occur in the development events shown above.",
        "Return the complete corrected JSON specification only.",
    ]
    return "\n".join(parts)


def _compile_and_evaluate(
    dev: Scenario, spec: RuleSpec
) -> tuple[str | None, ValidationResult | None, TestOutcome | None, str | None]:
    """Compile, valide et evalue sur le dev. Retourne aussi le message d'erreur."""
    try:
        rule_yaml = compile_rule(dev, spec)
    except SpecCompileError as exc:
        return None, None, None, "COMPILATION ERROR:\n" + "\n".join(f"- {e}" for e in exc.errors)
    except Exception as exc:  # noqa: BLE001 - remonte au LLM comme feedback lisible
        return None, None, None, f"COMPILATION ERROR:\n- {type(exc).__name__}: {exc}"
    val = validate(rule_yaml)
    if not val.subset_ok:
        msg = "VALIDATION ISSUES:\n" + "\n".join(
            f"- [{i.stage}] {i.code}: {i.message}" for i in val.issues
        )
        return rule_yaml, val, None, msg
    try:
        rule = deps.parse_sigma(rule_yaml)
        outcome = deps.score(rule, dev.events)
    except Exception as exc:  # noqa: BLE001
        return rule_yaml, val, None, f"EVALUATION ERROR:\n- {type(exc).__name__}: {exc}"
    return rule_yaml, val, outcome, None


def _history_entry(
    version: int,
    kind: str,
    prompt: str,
    raw: str | None,
    spec: RuleSpec | None,
    rule_yaml: str | None,
    validation: ValidationResult | None,
    outcome: TestOutcome | None,
    *,
    accepted: bool,
    note: str,
    elapsed_s: float | None = None,
) -> dict[str, Any]:
    return {
        "version": version,
        "kind": kind,
        "accepted": accepted,
        "note": note,
        "prompt_version": PROMPT_VERSION,
        "prompt": prompt,
        "raw_response": raw,
        "spec": spec.model_dump(mode="json") if spec else None,
        "rule_yaml": rule_yaml,
        "validation": _serialize_validation(validation),
        "dev": _serialize_outcome(outcome),
        "seconds": round(elapsed_s, 2) if elapsed_s is not None else None,
    }


def run_counterexample_pipeline(
    dev_scenario: Scenario,
    retrieved: list[RetrievedRule] | None = None,
    *,
    generator: StructuredSpecGenerator | None = None,
    use_rag: bool = True,
    max_validation_retries: int = 1,
    max_revisions: int = 3,
) -> PipelineResult:
    """Genere, valide, evalue sur dev et repare par contre-exemples.

    Le parametre dev_scenario doit etre uniquement le split de developpement.
    """
    retrieved = list(retrieved or []) if use_rag else []
    generator = generator or StructuredSpecGenerator()
    history: list[dict[str, Any]] = []
    version = 0
    calls_before = getattr(generator, "calls", 0)

    # --- generation initiale avec eventuels retours de compilation/validation ---
    best_spec: RuleSpec | None = None
    best_yaml: str | None = None
    best_val: ValidationResult | None = None
    best_outcome: TestOutcome | None = None
    feedback: str | None = None
    last_error: str | None = None

    for attempt in range(max_validation_retries + 1):
        prompt = build_spec_prompt(dev_scenario, retrieved, feedback, use_rag=use_rag)
        version += 1
        t_call = time.perf_counter()
        try:
            spec = generator.complete(prompt)
            call_s = time.perf_counter() - t_call
        except Exception as exc:  # noqa: BLE001 - erreur JSON/Ollama conservee
            call_s = time.perf_counter() - t_call
            raw = generator.last_raw
            last_error = f"{type(exc).__name__}: {exc}"
            history.append(_history_entry(
                version, "initial" if attempt == 0 else "validation_retry",
                prompt, raw, None, None, None, None, accepted=False, note=last_error,
                elapsed_s=call_s,
            ))
            feedback = (
                "INVALID MODEL RESPONSE:\n"
                f"- {last_error}\n"
                "Return exactly one JSON object with keys selection and filter, "
                "each clause having field, modifier and values."
            )
            continue

        rule_yaml, val, outcome, error = _compile_and_evaluate(dev_scenario, spec)
        raw = generator.last_raw
        if error is None and outcome is not None:
            best_spec, best_yaml, best_val, best_outcome = spec, rule_yaml, val, outcome
            history.append(_history_entry(
                version, "initial" if attempt == 0 else "validation_retry",
                prompt, raw, spec, rule_yaml, val, outcome, accepted=True,
                note="initial candidate valid", elapsed_s=call_s,
            ))
            break
        last_error = error or "sortie invalide"
        history.append(_history_entry(
            version, "initial" if attempt == 0 else "validation_retry",
            prompt, raw, spec, rule_yaml, val, outcome, accepted=False, note=last_error,
            elapsed_s=call_s,
        ))
        feedback = last_error

    if best_spec is None or best_outcome is None:
        return PipelineResult(
            final_spec=None, final_rule_yaml=None, final_validation=None,
            final_dev=None, history=history,
            generator_calls=getattr(generator, "calls", calls_before) - calls_before,
            error=last_error or "aucun brouillon valide",
            model=_model_name(generator),
        )

    # --- revisions par contre-exemples (dev uniquement) ---
    accepted_revisions = 0
    for round_number in range(1, max_revisions + 1):
        if best_outcome.fp == 0 and best_outcome.fn == 0:
            break
        feedback = _revision_feedback(dev_scenario, best_spec, best_outcome,
                                      round_number=round_number)
        prompt = build_spec_prompt(dev_scenario, retrieved, feedback, use_rag=use_rag)
        version += 1
        t_call = time.perf_counter()
        try:
            candidate_spec = generator.complete(prompt)
            call_s = time.perf_counter() - t_call
        except Exception as exc:  # noqa: BLE001
            call_s = time.perf_counter() - t_call
            note = f"{type(exc).__name__}: {exc}"
            history.append(_history_entry(
                version, "revision", prompt, generator.last_raw, None, None,
                None, None, accepted=False, note=note, elapsed_s=call_s,
            ))
            last_error = note
            break

        cand_yaml, cand_val, cand_outcome, cand_error = _compile_and_evaluate(
            dev_scenario, candidate_spec
        )
        raw = generator.last_raw
        if cand_error is not None or cand_outcome is None:
            note = cand_error or "revision invalide"
            history.append(_history_entry(
                version, "revision", prompt, raw, candidate_spec, cand_yaml,
                cand_val, cand_outcome, accepted=False, note=note, elapsed_s=call_s,
            ))
            last_error = note
            # Une seule tentative de correction de compilation par revision.
            retry_prompt = build_spec_prompt(dev_scenario, retrieved, note, use_rag=use_rag)
            version += 1
            t_retry = time.perf_counter()
            try:
                candidate_spec = generator.complete(retry_prompt)
                retry_s = time.perf_counter() - t_retry
                cand_yaml, cand_val, cand_outcome, cand_error = _compile_and_evaluate(
                    dev_scenario, candidate_spec
                )
                raw = generator.last_raw
                if cand_error is not None or cand_outcome is None:
                    history.append(_history_entry(
                        version, "revision_retry", retry_prompt, raw, candidate_spec,
                        cand_yaml, cand_val, cand_outcome, accepted=False,
                        note=cand_error or "revision invalide", elapsed_s=retry_s,
                    ))
                    last_error = cand_error or "revision invalide"
                    break
            except Exception as exc:  # noqa: BLE001
                retry_s = time.perf_counter() - t_retry
                history.append(_history_entry(
                    version, "revision_retry", retry_prompt, generator.last_raw,
                    None, None, None, None, accepted=False, note=str(exc),
                    elapsed_s=retry_s,
                ))
                last_error = str(exc)
                break

        accepted = _objective(cand_outcome) > _objective(best_outcome)
        if accepted:
            before = _summary_text(best_outcome)
            best_spec, best_yaml, best_val, best_outcome = (
                candidate_spec, cand_yaml, cand_val, cand_outcome
            )
            accepted_revisions += 1
            note = f"accepted: {before} -> {_summary_text(best_outcome)}"
        else:
            note = (
                "rejected: no improvement over "
                f"{_summary_text(best_outcome)} (candidate {_summary_text(cand_outcome)})"
            )
        history.append(_history_entry(
            version, "revision", prompt, raw, candidate_spec, cand_yaml, cand_val,
            cand_outcome, accepted=accepted, note=note, elapsed_s=call_s,
        ))
        if not accepted:
            # Temperature 0 : reessayer avec le meme etat produirait souvent la meme
            # proposition. On garde la meilleure regle et on s'arrete proprement.
            break

    return PipelineResult(
        final_spec=best_spec,
        final_rule_yaml=best_yaml,
        final_validation=best_val,
        final_dev=best_outcome,
        history=history,
        generator_calls=getattr(generator, "calls", calls_before) - calls_before,
        accepted_revisions=accepted_revisions,
        error=last_error if best_outcome is None else None,
        model=_model_name(generator),
    )


def _model_name(generator: StructuredSpecGenerator) -> str | None:
    try:
        from llm import ollama_client

        return ollama_client._model()
    except Exception:  # noqa: BLE001
        return None


def revise_spec_with_counterexample(
    dev_scenario: Scenario,
    current_spec: RuleSpec,
    retrieved: list[RetrievedRule] | None = None,
    *,
    generator: StructuredSpecGenerator | None = None,
    use_rag: bool = True,
) -> dict[str, Any]:
    """Une revision interactive (onglet Tests) a partir d'un contre-exemple du dev.

    Retourne un dictionnaire avec candidate_spec, rule_yaml, validation, dev,
    accepted, note et prompt. Ne touche jamais au test : le scenario fourni est
    celui charge dans l'interface (scenario de demonstration).
    """
    generator = generator or StructuredSpecGenerator()
    retrieved = list(retrieved or []) if use_rag else []
    rule_yaml = compile_rule(dev_scenario, current_spec)
    val = validate(rule_yaml)
    if not val.subset_ok:
        raise ValueError("la specification courante n'est pas valide")
    outcome = deps.score(deps.parse_sigma(rule_yaml), dev_scenario.events)
    if outcome.fp == 0 and outcome.fn == 0:
        return {
            "candidate_spec": current_spec,
            "rule_yaml": rule_yaml,
            "validation": val,
            "dev": outcome,
            "accepted": False,
            "note": "aucun faux positif ni faux negatif sur le jeu courant",
            "prompt": None,
            "raw_response": None,
        }
    feedback = _revision_feedback(dev_scenario, current_spec, outcome, round_number=1)
    prompt = build_spec_prompt(dev_scenario, retrieved, feedback, use_rag=use_rag)
    candidate = generator.complete(prompt)
    cand_yaml, cand_val, cand_outcome, cand_error = _compile_and_evaluate(
        dev_scenario, candidate
    )
    if cand_error is not None or cand_outcome is None:
        raise ValueError(cand_error or "revision invalide")
    accepted = _objective(cand_outcome) > _objective(outcome)
    return {
        "candidate_spec": candidate,
        "rule_yaml": cand_yaml,
        "validation": cand_val,
        "dev": cand_outcome,
        "accepted": accepted,
        "note": (
            f"acceptee: {_summary_text(outcome)} -> {_summary_text(cand_outcome)}"
            if accepted else f"rejetee: {_summary_text(outcome)} -> {_summary_text(cand_outcome)}"
        ),
        "prompt": prompt,
        "raw_response": generator.last_raw,
        "previous_dev": outcome,
        "previous_rule_yaml": rule_yaml,
    }


__all__ = [
    "PipelineResult", "run_counterexample_pipeline",
    "revise_spec_with_counterexample",
]
