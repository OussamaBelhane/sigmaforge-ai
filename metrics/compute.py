"""Calcul des metriques de test d'une regle Sigma (lot C, SF-ARCH-02 §4.4).

    score(rule: SigmaRule, events: list[AnnotatedEvent]) -> TestOutcome

Regles de comptage :
    predit=True  et label="malicious" -> TP
    predit=True  et label="benign"    -> FP (+ FalsePositive avec autopsie)
    predit=False et label="benign"    -> TN
    predit=False et label="malicious" -> FN

Conventions n/a : un denominateur nul donne None, jamais 0.
"""
from __future__ import annotations

from contract.models import AnnotatedEvent, FalsePositive, TestOutcome
from testing.autopsy import explain
from testing.matcher import match


def _ratios(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    if precision is None or recall is None or (precision + recall) == 0:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return precision, recall, f1


def score(rule, events: list[AnnotatedEvent]) -> TestOutcome:
    """Evalue une regle Sigma sur une liste d'evenements annotes."""
    tp = fp = tn = fn = 0
    false_positives: list[FalsePositive] = []
    for ev in events:
        hit = match(rule, ev.event)
        malicious = ev.label == "malicious"
        if hit and malicious:
            tp += 1
        elif hit and not malicious:
            fp += 1
            clause = explain(ev.event, rule) or "(clause non identifiee)"
            false_positives.append(FalsePositive(
                event_index=ev.index,
                matched_clause=clause,
                reason=f"evenement benin detecte par {clause}",
            ))
        elif malicious:
            fn += 1
        else:
            tn += 1
    precision, recall, f1 = _ratios(tp, fp, fn)
    return TestOutcome(
        tp=tp, fp=fp, tn=tn, fn=fn,
        precision=precision, recall=recall, f1=f1,
        false_positives=false_positives,
    )


__all__ = ["score"]
