"""Onglet Tests du lot C : tableau des metriques et autopsie des faux positifs.

    render(S) -> None

S est l'etat partage Streamlit de interface/app.py. Le calcul utilise
rag.deps.parse_sigma / rag.deps.score (modules reels du lot C). Aucun score
n'est calcule si la validation a refuse la regle (subset_ok=False).
"""
from __future__ import annotations

import difflib
from collections.abc import Mapping, MutableMapping
from typing import Any

import streamlit as st

from llm.sigma_compiler import RuleSpec
from prompts.sigma_v3 import PROMPT_VERSION
from rag import deps
from refinement.counterexample_loop import revise_spec_with_counterexample
from refinement.loop import revise
from testing.autopsy import explain
from testing.counterfactual import explain_case, format_counterfactual
from testing.matcher import match, parse_sigma
from validation.chain import validate


def _get(S: Any, key: str, default: Any = None) -> Any:
    if isinstance(S, Mapping):
        return S.get(key, default)
    return getattr(S, key, default)


def _set(S: Any, key: str, value: Any) -> None:
    if isinstance(S, MutableMapping):
        S[key] = value
    else:
        setattr(S, key, value)


def _fmt_metric(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.2f}"
    return str(value)


def _false_positive_rows(false_positives: list[Any], rule: Any = None,
                          events: list[Any] | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    events_by_index = {getattr(ev, "index", i): ev for i, ev in enumerate(events or [])}
    for fp in false_positives:
        clause = getattr(fp, "matched_clause", "") or ""
        reason = getattr(fp, "reason", "") or ""
        idx = getattr(fp, "event_index", None)
        if rule is not None and idx in events_by_index:
            detail = explain(getattr(events_by_index[idx], "event", {}), rule)
            if detail:
                clause = detail
        rows.append({"event_index": idx, "matched_clause": clause, "reason": reason})
    return rows


def _short(value: Any, limit: int = 90) -> str:
    if value is None:
        return "(absent)"
    text = str(value).replace("\n", " ").replace("\r", " ")
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _render_counterfactuals(rule_yaml: str, outcome: Any, scenario: Any) -> None:
    """Render XAI trace and minimal single-field counterfactuals for one event."""
    try:
        by_index = {ev.index: ev for ev in getattr(scenario, "events", [])}
        target = None
        if outcome.false_positives:
            target = by_index.get(outcome.false_positives[0].event_index)
        if target is None:
            try:
                rule = parse_sigma(rule_yaml)
                target = next(
                    (ev for ev in getattr(scenario, "events", [])
                     if ev.label == "malicious" and match(rule, ev.event)),
                    None,
                )
                if target is None:
                    target = next(
                        (ev for ev in getattr(scenario, "events", [])
                         if ev.label == "malicious"), None
                    )
            except Exception:  # noqa: BLE001
                target = None
        if target is None:
            return
        case = explain_case(rule_yaml, target.event, scenario)
        if case.get("error"):
            return
        st.markdown("#### Pourquoi cette décision ? (XAI)")
        if case.get("matched"):
            st.markdown(
                f"**Événement n°{target.index} : détecté.** La règle se déclenche "
                f"car la condition active est vérifiée : "
                f"`{case.get('explanation') or '(non identifiée)'}`."
            )
        else:
            st.markdown(
                f"**Événement n°{target.index} : non détecté.** La condition active "
                f"de la règle n'est pas vérifiée."
            )
        cfs = case.get("counterfactuals") or []
        if cfs:
            st.caption(
                "Expérience : on remplace un seul champ par une valeur réelle "
                "d'un autre événement, puis on observe si la décision change."
            )
            st.dataframe(
                [
                    {
                        "Champ": cf["field"],
                        "Valeur actuelle": _short(cf["original"]),
                        "Valeur de remplacement": _short(cf["replacement"]),
                        "Décision avant": "détecté" if cf["before"] else "non détecté",
                        "Décision après": "détecté" if cf["after"] else "non détecté",
                        "Source de la valeur": (
                            f"événement n°{cf['source_event_index']}, "
                            f"{'bénin' if cf['source_label'] == 'benign' else 'malveillant'}"
                        ),
                    }
                    for cf in cfs
                ],
                width="stretch",
                hide_index=True,
            )
            st.info(format_counterfactual(cfs[0]))
        else:
            st.caption("Aucun contre-factuel minimal à un champ trouvé.")
    except Exception:  # noqa: BLE001 - l'explication ne doit pas casser les tests
        return


def render(S: Any) -> None:
    st.subheader("Tests de la règle")
    rule_yaml = _get(S, "rule_yaml", "") or ""
    validation = _get(S, "validation", None)
    scenario = _get(S, "scenario", None)
    if not rule_yaml or validation is None:
        st.info("Produisez et validez un brouillon d'abord.")
        return
    if not getattr(validation, "subset_ok", False):
        st.error("Règle refusée par la validation : aucun score n'est calculé.")
        for issue in getattr(validation, "issues", []) or []:
            st.caption(f"[{getattr(issue, 'stage', '?')}] {getattr(issue, 'code', '?')} "
                       f"{getattr(issue, 'message', '')}")
        return
    if scenario is None:
        st.info("Chargez un scénario avant de lancer les tests.")
        return

    rule_origin = _get(S, "rule_scenario", None)
    scenario_id = getattr(scenario, "scenario_id", None)
    if rule_origin is not None and scenario_id is not None and rule_origin != scenario_id:
        st.error(f"Désaccord de scénarios : la règle en cours a été générée pour "
                 f"**{rule_origin}**, le scénario actif est **{scenario_id}**. "
                 f"Rechargez le scénario {rule_origin} ou générez un nouveau brouillon.")
        return

    if st.button("Exécuter les tests", type="primary", key="lot_c_run_tests"):
        try:
            rule = deps.parse_sigma(rule_yaml)
            result = deps.score(rule, scenario.events)
            _set(S, "tests", result)
            _set(S, "revision_flash", None)
        except Exception as exc:  # erreur reelle affichee, pas de score invente
            st.error(f"Calcul des tests impossible : {type(exc).__name__} : {exc}")
            return

    outcome = _get(S, "tests", None)
    if outcome is None:
        st.info("Aucun test exécuté pour l'instant.")
        return

    flash = _get(S, "revision_flash", None)
    if flash:
        st.success(str(flash.get("message") or "Révision appliquée."))
        if flash.get("diff"):
            st.markdown("**Différentiel v1 → v2**")
            st.code(str(flash["diff"]), language="diff")

    _render_counterfactuals(rule_yaml, outcome, scenario)

    cols = st.columns(7)
    metrics = [
        ("TP", outcome.tp), ("FP", outcome.fp), ("TN", outcome.tn), ("FN", outcome.fn),
        ("Precision", outcome.precision), ("Rappel", outcome.recall), ("F1", outcome.f1),
    ]
    for col, (label, value) in zip(cols, metrics):
        col.metric(label, _fmt_metric(value))

    if outcome.false_positives:
        st.markdown("#### Faux positifs et autopsie")
        rule = None
        try:
            rule = deps.parse_sigma(rule_yaml)
        except Exception:
            rule = None
        rows = _false_positive_rows(outcome.false_positives, rule,
                                    getattr(scenario, "events", None))
        st.dataframe(rows, width="stretch", hide_index=True)
        for row in rows:
            st.caption(f"Événement {row['event_index']} : {row['matched_clause']}")

        if st.button("F5 · Réviser (retirer le faux positif)", key="lot_c_revise"):
            false_positive = outcome.false_positives[0]
            retrieved = _get(S, "retrieved", []) or []
            spec_data = _get(S, "rule_spec", None)
            if spec_data:
                try:
                    current_spec = RuleSpec.model_validate(spec_data)
                    result = revise_spec_with_counterexample(
                        scenario, current_spec, retrieved, use_rag=True
                    )
                except Exception as exc:  # erreur reelle affichee, aucune substitution
                    st.error(f"Révision structurée échouée : {type(exc).__name__} : {exc}")
                    return
                if not result.get("accepted"):
                    st.warning("Révision proposée non retenue : " + str(result.get("note")))
                    return
                revised_yaml = result["rule_yaml"]
                _set(S, "rule_yaml_prev", rule_yaml)
                _set(S, "rule_yaml", revised_yaml)
                _set(S, "rule_yaml_from_spec", revised_yaml)
                _set(S, "rule_spec", result["candidate_spec"].model_dump(mode="json"))
                _set(S, "validation", result["validation"])
                _set(S, "tests", result["dev"])
                if result.get("raw_response"):
                    _set(S, "rule_raw", result.get("raw_response"))
                    _set(S, "prompt_version", PROMPT_VERSION)
                history = list(_get(S, "repair_history", []) or [])
                history.append({
                    "note": result.get("note"),
                    "raw_response": result.get("raw_response"),
                    "previous_rule_yaml": rule_yaml,
                    "rule_yaml": revised_yaml,
                })
                _set(S, "repair_history", history)
                message = ("Version n+1 générée par IA locale, compilée, validée et "
                           "réévaluée sur le scénario courant. " + str(result.get("note") or ""))
                diff_text = "\n".join(difflib.unified_diff(
                    rule_yaml.splitlines(), revised_yaml.splitlines(),
                    fromfile="v1", tofile="v2", lineterm=""))
                _set(S, "revision_flash", {"message": message, "diff": diff_text})
                st.success(message)
                st.markdown("**Différentiel v1 → v2**")
                st.code(diff_text, language="diff")
                if hasattr(st, "rerun"):
                    st.rerun()
                return
            # Repli pour les regles issues du gabarit deterministe (sans RuleSpec).
            try:
                revised_yaml = revise(rule_yaml, false_positive,
                                      scenario=scenario, retrieved=retrieved)
            except Exception as exc:  # erreur reelle affichee, aucune substitution
                st.error(f"Révision échouée : {type(exc).__name__} : {exc}")
                return
            _set(S, "rule_yaml_prev", rule_yaml)
            _set(S, "rule_yaml", revised_yaml)
            _set(S, "validation", validate(revised_yaml))
            _set(S, "tests", None)
            st.success("Version n+1 générée par IA locale et validée. "
                       "Relancez les tests pour mesurer le nouvel impact.")
            diff_lines = difflib.unified_diff(
                rule_yaml.splitlines(), revised_yaml.splitlines(),
                fromfile="v1", tofile="v2", lineterm="")
            st.markdown("**Différentiel v1 → v2**")
            st.code("\n".join(diff_lines), language="diff")
            if hasattr(st, "rerun"):
                st.rerun()
    else:
        st.success("Aucun faux positif sur ce jeu de test.")


__all__ = ["render"]
