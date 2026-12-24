"""Streamlit Draft tab (Lot B).

Primary action uses local Ollama via LlmGenerator. The deterministic template
is available only as an explicit secondary action for tests/ablation.
"""
from __future__ import annotations

import streamlit as st

from llm.generator import LlmGenerator
from rag import deps
from validation.chain import validate


def _render_validation(res) -> None:
    cols = st.columns(4)
    for c, (label, ok) in zip(
        cols,
        [
            ("YAML", res.yaml_ok),
            ("Schema", res.schema_ok),
            ("pySigma", res.pysigma_ok),
            ("Sous-ensemble", res.subset_ok),
        ],
    ):
        c.metric(label, "OK" if ok else "refus")
    if res.issues:
        st.dataframe(
            [
                {
                    "stage": i.stage,
                    "code": i.code,
                    "line": i.line,
                    "message": i.message,
                }
                for i in res.issues
            ],
            width="stretch",
            hide_index=True,
        )


def render(S) -> None:
    st.subheader("Brouillon Sigma (LLM local)")
    if S.scenario is None or not S.retrieved:
        st.info("Choisissez un scénario puis lancez le retrieval avant de générer un brouillon.")
        return

    st.caption(
        "Génération par Ollama local, sans API cloud. En cas d'échec, l'erreur réelle est affichée."
    )

    col1, col2 = st.columns([2, 1])
    with col1:
        generate = st.button("Produire un brouillon (Ollama local)", type="primary")
    with col2:
        use_template = st.button("Gabarit déterministe (tests uniquement)")

    if generate:
        try:
            with st.status(
                "Génération via Ollama local en cours (plus longue si le modèle n'est pas "
                "encore chargé)...",
                expanded=False,
            ):
                gen = LlmGenerator()
                S.rule_yaml = gen.generate(S.scenario, S.retrieved, [])
            S.rule_raw = gen.last_raw
            S.validation = validate(S.rule_yaml)
            S.tests = None
            S.rule_scenario = S.scenario.scenario_id
            st.success("Brouillon généré par Ollama local et validé.")
        except Exception as exc:  # noqa: BLE001 - show real local error
            S.rule_raw = getattr(locals().get("gen"), "last_raw", None)
            S.validation = None
            S.tests = None
            st.error(f"Génération Ollama échouée : {type(exc).__name__} : {exc}")
            st.info("Aucun brouillon gabarit n'a été substitué automatiquement.")

    if use_template:
        gen = deps.get_generator()
        S.rule_yaml = gen.generate(S.scenario, S.retrieved, [])
        S.rule_raw = None
        S.validation = validate(S.rule_yaml)
        S.tests = None
        S.rule_scenario = S.scenario.scenario_id
        st.warning("Brouillon déterministe généré (tests/ablation uniquement, pas la démo LLM).")

    raw = getattr(S, "rule_raw", None)
    if raw:
        st.markdown("**YAML brut (réponse LLM)**")
        st.code(raw, language="yaml")
    cleaned = S.rule_yaml or ""
    st.markdown("**YAML nettoyé (utilisé par le pipeline)**")
    S.rule_yaml = st.text_area("YAML Sigma", cleaned, height=320, label_visibility="collapsed")

    if S.rule_yaml and st.button("F3 · Valider le YAML nettoyé"):
        S.validation = validate(S.rule_yaml)
        S.tests = None
        if S.scenario is not None:
            S.rule_scenario = S.scenario.scenario_id

    if S.validation is not None:
        st.markdown("**Résultat de validation**")
        _render_validation(S.validation)
