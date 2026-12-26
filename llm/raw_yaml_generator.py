"""Raw YAML v3 generator used only for the representation ablation."""
from __future__ import annotations

from typing import Any

from contract.models import RetrievedRule, Scenario, ValidationIssue
from llm import ollama_client
from llm.generator import extract_yaml
from prompts.sigma_v3_yaml import RAW_YAML_PROMPT_VERSION, build_raw_yaml_prompt


class RawYamlGenerator:
    name = "raw_yaml_v3"

    def __init__(self, client: Any = ollama_client, temperature: float = 0):
        self.client = client
        self.temperature = temperature
        self.last_raw: str | None = None
        self.last_prompt: str | None = None
        self.prompt_version = RAW_YAML_PROMPT_VERSION
        self.calls = 0

    def generate(
        self,
        scenario: Scenario,
        retrieved: list[RetrievedRule] | None = None,
        issues: list[ValidationIssue] | None = None,
    ) -> str:
        prompt = build_raw_yaml_prompt(scenario, retrieved or [], None)
        self.last_prompt = prompt
        self.calls += 1
        raw = self.client.generate(prompt, schema=None, temperature=self.temperature)
        self.last_raw = raw
        return extract_yaml(raw)


__all__ = ["RawYamlGenerator"]
