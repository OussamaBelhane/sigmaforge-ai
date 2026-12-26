"""Streamlit Draft tab (Lot B, pipeline v3).

Le LLM produit une specification JSON (RuleSpec) ; le compilateur deterministe
llm/sigma_compiler.py construit le YAML Sigma et les controles de validation
sont ensuite appliques. Le gabarit deterministe reste disponible comme action
secondaire reservee aux tests et ablations.
"""
from __future__ import annotations

import streamlit as st

from collections import Counter
from llm.sigma_compiler import RuleSpec, compile_rule
from llm.spec_generator import StructuredSpecGenerator
from prompts.sigma_v3 import PROMPT_VERSION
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
        "Le modèle local produit une spécification JSON. Le compilateur Python la "
        "transforme en YAML Sigma, puis les quatre contrôles de validation s'appliquent. "
        "Aucune sortie du modèle n'est exécutée directement."
    )

    col1, col2, col3 = st.columns([2, 1, 1])
    with col1:
        generate = st.button("Brouillon Ollama local", type="primary")
    with col2:
        use_template = st.button("Gabarit (tests)")
    with col3:
        use_broad_demo = st.button("Démo F5 large")

    if generate:
        try:
            with st.status(
                "Génération structurée via Ollama local en cours (plus longue si le "
                "modèle n'est pas encore chargé)...",
                expanded=False,
            ):
                gen = StructuredSpecGenerator()
                spec = gen.generate_spec(S.scenario, S.retrieved, use_rag=True)
                rule_yaml = compile_rule(S.scenario, spec)
            S.rule_spec = spec.model_dump(mode="json")
            S.rule_yaml = rule_yaml
            S.rule_yaml_from_spec = rule_yaml
            S.rule_raw = gen.last_raw
            S.prompt_version = PROMPT_VERSION
            S.validation = validate(rule_yaml)
            S.tests = None
            S.repair_history = []
            S.revision_flash = None
            S.rule_scenario = S.scenario.scenario_id
            S.rule_yaml_prev = None
            st.success(
                "Spécification JSON générée par Ollama local, compilée en Sigma et "
                "soumise aux quatre contrôles de validation."
            )
        except Exception as exc:  # noqa: BLE001 - show real local error
            S.rule_raw = getattr(locals().get("gen"), "last_raw", None)
            S.rule_yaml = ""
            S.rule_spec = None
            S.rule_yaml_from_spec = None
            S.validation = None
            S.tests = None
            st.error(f"Génération ou compilation échouée : {type(exc).__name__} : {exc}")
            st.info("Aucun brouillon gabarit n'a été substitué automatiquement.")

    if use_template:
        gen = deps.get_generator()
        S.rule_yaml = gen.generate(S.scenario, S.retrieved, [])
        S.rule_yaml_from_spec = S.rule_yaml
        S.rule_spec = None
        S.rule_raw = None
        S.prompt_version = None
        S.validation = validate(S.rule_yaml)
        S.tests = None
        S.repair_history = []
        S.revision_flash = None
        S.rule_scenario = S.scenario.scenario_id
        S.rule_yaml_prev = None
        st.warning("Brouillon déterministe généré (tests/ablations uniquement, pas la démo LLM).")

    if use_broad_demo:
        # Brouillon volontairement large reserve a la demonstration de F5 :
        # on selectionne le champ constant le plus frequent (souvent Channel)
        # pour provoquer de faux positifs, puis F5 envoie les contre-examples au LLM.
        counts = Counter(
            str(ev.event.get("Channel")) for ev in S.scenario.events
            if ev.event.get("Channel") not in (None, "")
        )
        if not counts:
            st.error("Aucun champ Channel exploitable pour le brouillon de démonstration.")
        else:
            value = counts.most_common(1)[0][0]
            broad = RuleSpec.model_validate({
                "selection": [{"field": "Channel", "modifier": "exact", "values": [value]}],
                "filter": [],
            })
            rule_yaml = compile_rule(S.scenario, broad)
            S.rule_spec = broad.model_dump(mode="json")
            S.rule_yaml = rule_yaml
            S.rule_yaml_from_spec = rule_yaml
            S.rule_raw = None
            S.prompt_version = None
            S.validation = validate(rule_yaml)
            S.tests = None
            S.repair_history = []
            S.revision_flash = None
            S.rule_scenario = S.scenario.scenario_id
            S.rule_yaml_prev = None
            st.warning(
                "Brouillon large de démonstration charge (Channel=" + value + "). "
                "Lancez les tests : les faux positifs apparaitront, puis F5 les corrigera."
            )

    raw = getattr(S, "rule_raw", None)
    if raw:
        st.markdown("**Réponse brute du LLM (JSON)**")
        st.code(raw, language="json")
    spec = getattr(S, "rule_spec", None)
    if spec:
        st.markdown("**Spécification structurée compilée (selection / filter)**")
        st.json(spec)

    st.markdown("**YAML Sigma compilé (utilisé par le pipeline)**")
    current = st.text_area(
        "YAML Sigma", S.rule_yaml or "", height=320, label_visibility="collapsed"
    )
    from_spec = getattr(S, "rule_yaml_from_spec", None)
    if from_spec is not None and current != from_spec:
        # Edition manuelle : la specification JSON ne correspond plus au YAML.
        S.rule_spec = None
        S.rule_yaml_from_spec = None
    S.rule_yaml = current

    if S.rule_yaml and st.button("F3 · Valider le YAML"):
        S.validation = validate(S.rule_yaml)
        S.tests = None
        if S.scenario is not None:
            S.rule_scenario = S.scenario.scenario_id

    if S.validation is not None:
        st.markdown("**Résultat de validation**")
        _render_validation(S.validation)
