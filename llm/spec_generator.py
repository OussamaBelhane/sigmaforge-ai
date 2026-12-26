"""Generateur de specification structuree via Ollama local.

Le modele ne produit pas de YAML : il remplit un schema JSON (RuleSpec). Le
compilateur deterministe de llm/sigma_compiler.py transforme ensuite cette
specification en regle Sigma. Cette separation supprime les erreurs YAML et permet
de verifier les champs et valeurs avant toute execution.
"""
from __future__ import annotations

import json
import re
from typing import Any

from contract.models import RetrievedRule, Scenario
from llm import ollama_client
from llm.sigma_compiler import RuleSpec, rule_spec_json_schema
from prompts.sigma_v3 import PROMPT_VERSION, build_spec_prompt

_FENCE_RE = re.compile(r"```(?:json)?\s*(?P<body>.*?)```", re.DOTALL | re.IGNORECASE)


class SpecGenerationError(ValueError):
    """Reponse du LLM illisible ou non conforme au schema RuleSpec."""


def parse_spec_response(raw: str) -> RuleSpec:
    """Extrait et valide un RuleSpec depuis la reponse texte du modele."""
    if not isinstance(raw, str) or not raw.strip():
        raise SpecGenerationError("reponse LLM vide")
    text = raw.strip()
    match = _FENCE_RE.search(text)
    if match:
        text = match.group("body").strip()
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start < 0 or end <= start:
            raise SpecGenerationError(f"JSON introuvable dans la reponse LLM: {raw[:160]!r}")
        try:
            payload = json.loads(text[start:end + 1])
        except json.JSONDecodeError as exc:
            raise SpecGenerationError(f"JSON LLM invalide: {exc}") from exc
    if not isinstance(payload, dict):
        raise SpecGenerationError("la specification doit etre un objet JSON")
    try:
        return RuleSpec.model_validate(payload)
    except Exception as exc:  # pydantic ValidationError ou ValueError
        raise SpecGenerationError(f"specification non conforme: {exc}") from exc


class StructuredSpecGenerator:
    """Appelle Ollama avec le schema JSON et retourne un RuleSpec valide."""

    name = "structured_llm"

    def __init__(self, client: Any = ollama_client, temperature: float = 0):
        self.client = client
        self.temperature = temperature
        self.last_raw: str | None = None
        self.last_prompt: str | None = None
        self.prompt_version = PROMPT_VERSION
        self.calls = 0

    def complete(self, prompt: str) -> RuleSpec:
        self.last_prompt = prompt
        self.calls += 1
        raw = self.client.generate(
            prompt, schema=rule_spec_json_schema(), temperature=self.temperature
        )
        self.last_raw = raw
        return parse_spec_response(raw)

    def generate_spec(
        self,
        scenario: Scenario,
        retrieved: list[RetrievedRule] | None = None,
        feedback: str | None = None,
        *,
        use_rag: bool = True,
    ) -> RuleSpec:
        prompt = build_spec_prompt(
            scenario, retrieved or [], feedback, use_rag=use_rag
        )
        return self.complete(prompt)

    def generate(self, scenario: Scenario, retrieved: list[RetrievedRule],
                 issues: list[Any]) -> str:
        """Compatibilite avec l'ancien contrat de generateur (retourne le YAML).

        Le pipeline v3 utilise directement generate_spec() et compile_rule(); cette
        methode existe pour les appelants qui attendent encore un YAML valide.
        """
        from llm.sigma_compiler import compile_rule

        feedback = None
        if issues:
            feedback = "VALIDATION ISSUES:\n" + "\n".join(
                f"- [{getattr(i, 'stage', '?')}] {getattr(i, 'code', '?')}: "
                f"{getattr(i, 'message', str(i))}" for i in issues
            )
        spec = self.generate_spec(scenario, retrieved, feedback)
        return compile_rule(scenario, spec)


__all__ = ["SpecGenerationError", "StructuredSpecGenerator", "parse_spec_response"]
