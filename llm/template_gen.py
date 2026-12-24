"""Deterministic template generator (Lot B, real replacement for stub).

This generator is used for tests/leakage ablation and never calls Ollama.
"""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import yaml

from contract.models import RetrievedRule, Scenario, ValidationIssue
from rag.config import path


class TemplateGenerator:
    name = "template"

    def generate(self, scenario: Scenario, retrieved: list[RetrievedRule], issues: list[ValidationIssue]) -> str:
        del issues  # deterministic generator does not repair
        detection = self._detection_from_top_rule(retrieved)
        if detection is None:
            detection = self._minimal_detection(scenario)
        rule = {
            "title": f"SigmaForge draft - {scenario.technique}",
            "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"sigmaforge:{scenario.scenario_id}")),
            "status": "experimental",
            "description": scenario.description,
            "logsource": scenario.logsource.model_dump(exclude_none=True),
            "detection": detection,
            "tags": [f"attack.{scenario.technique.lower()}"],
            "level": "medium",
        }
        return yaml.safe_dump(rule, sort_keys=False, allow_unicode=True)

    def _detection_from_top_rule(self, retrieved: list[RetrievedRule]) -> dict[str, Any] | None:
        if not retrieved:
            return None
        rule_path = path("sigmahq") / retrieved[0].path
        if not rule_path.exists():
            return None
        try:
            with open(rule_path, encoding="utf-8") as fh:
                docs = [d for d in yaml.safe_load_all(fh) if isinstance(d, dict)]
        except Exception:
            return None
        if not docs:
            return None
        detection = docs[0].get("detection")
        if isinstance(detection, dict) and detection:
            # Copy structure to avoid mutating source data.
            return yaml.safe_load(yaml.safe_dump(detection, sort_keys=False))
        return None

    def _minimal_detection(self, scenario: Scenario) -> dict[str, Any]:
        # Deterministic, schema-valid fallback. It does not call LLM or network.
        if scenario.events:
            ev = scenario.events[0].event
            for key in ("EventID", "Image", "CommandLine", "TargetObject", "TargetUserName"):
                if key in ev and ev[key] not in (None, ""):
                    return {
                        "selection": {key: ev[key]},
                        "condition": "selection",
                    }
        category = (scenario.logsource.category or "").lower()
        if category == "process_creation":
            return {"selection": {"Image|endswith": "\\\\example.exe"}, "condition": "selection"}
        if category == "registry_set":
            return {"selection": {"TargetObject|contains": "\\\\CurrentVersion\\\\Run\\\\"}, "condition": "selection"}
        return {"selection": {"EventID": 1}, "condition": "selection"}
