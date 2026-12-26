"""Onglet Export du lot C (F6) : telechargement YAML et export des preuves.

    render(S) -> None

L'ecriture et la relecture des trois fichiers sont faites par export/writer.py.
Le bloc evidence vient des regles recuperees, jamais du LLM.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import streamlit as st

from contract.models import EvidenceItem, RuleEnvelope
from export.writer import export
from rag.config import ROOT


def build_envelope(S: Any, now: datetime | None = None) -> RuleEnvelope:
    """Assemble l'enveloppe a partir de l'etat partage, sans inventer de valeur."""
    from llm.ollama_client import _model
    from prompts.sigma_v3 import PROMPT_VERSION

    # rule_raw n'est rempli que par une generation Ollama (voir draft.py) : le gabarit
    # deterministe ne doit jamais etre exporte comme une sortie du LLM.
    from_llm = bool(getattr(S, "rule_raw", None))
    history = list(getattr(S, "repair_history", []) or [])
    version = 1 + len(history)
    return RuleEnvelope(
        scenario_id=S.scenario.scenario_id,
        version=version,
        origin="rag_llm" if from_llm else "baseline",
        rule_yaml=S.rule_yaml,
        evidence=[EvidenceItem(kind="retrieved_rule", rule_id=r.rule_id, title=r.title,
                               similarity=r.similarity) for r in S.retrieved],
        validation=S.validation,
        tests=S.tests,
        model=_model() if from_llm else None,
        prompt_version=(getattr(S, "prompt_version", None) or PROMPT_VERSION) if from_llm else None,
        created_at=now or datetime.now(timezone.utc),
    )


def render(S: Any) -> None:
    st.subheader("F6 · Exporter la règle et ses preuves")
    if not S.rule_yaml or S.scenario is None:
        st.info("Rien à exporter pour l'instant : produisez d'abord un brouillon.")
        return
    if S.validation is None or not S.validation.subset_ok:
        st.error("Règle non validée : l'export est bloqué.")
        return
    origin = getattr(S, "rule_scenario", None)
    if origin is not None and origin != S.scenario.scenario_id:
        st.error(f"La règle vient de {origin}, le scénario actif est {S.scenario.scenario_id}.")
        return

    st.download_button("Télécharger la règle YAML", S.rule_yaml,
                       file_name=f"{S.scenario.scenario_id}_rule.yml", type="primary")
    if S.tests is None:
        st.caption("Tests non exécutés : le rapport le signalera.")
    if st.button("Exporter les preuves", key="lot_c_export"):
        now = datetime.now(timezone.utc)
        dest = ROOT / "runs" / f"export_{S.scenario.scenario_id}_{now:%Y%m%dT%H%M%S}"
        try:
            paths = export(build_envelope(S, now), dest)
        except Exception as exc:  # erreur reelle affichee
            st.error(f"Export échoué : {type(exc).__name__} : {exc}")
            return
        st.success("Export vérifié : les trois fichiers ont été écrits puis relus.")
        for key in ("yaml", "json", "report"):
            st.code(str(paths[key]), language=None)
    st.code(S.rule_yaml, language="yaml")


__all__ = ["build_envelope", "render"]
