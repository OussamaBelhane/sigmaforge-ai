"""Contrat de regle SigmaForge AI (SF-ARCH-02, section 04) - fige J1.

Ce fichier definit le contrat commun aux modules de generation, de validation
et d'evaluation de SigmaForge AI.

Les classes AnnotatedEvent et Scenario (en bas) decrivent les evenements
annotes et les scenarios utilises par le pipeline v3.
"""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class LogSource(BaseModel):
    category: str | None = None
    product: str | None = None
    service: str | None = None


class RetrievedRule(BaseModel):
    rule_id: str
    title: str
    path: str
    logsource: LogSource
    attack_tags: list[str] = Field(default_factory=list)
    similarity: float = 0.0


class EvidenceItem(BaseModel):
    # Rempli par le systeme, jamais par le modele.
    kind: Literal["retrieved_rule", "baseline_rule", "field_reuse"]
    rule_id: str | None = None
    title: str | None = None
    similarity: float | None = None
    note: str | None = None


class ValidationIssue(BaseModel):
    stage: Literal["yaml", "schema", "pysigma", "subset"]
    code: str
    message: str
    line: int | None = None


class ValidationResult(BaseModel):
    yaml_ok: bool = False
    schema_ok: bool = False
    pysigma_ok: bool = False
    subset_ok: bool = False
    issues: list[ValidationIssue] = Field(default_factory=list)


class FalsePositive(BaseModel):
    event_index: int
    matched_clause: str
    reason: str


class TestOutcome(BaseModel):
    __test__ = False  # evite que pytest prenne cette classe pour une suite de tests

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    false_positives: list[FalsePositive] = Field(default_factory=list)


class RuleEnvelope(BaseModel):
    scenario_id: str
    version: int = 1
    origin: Literal["baseline", "llm_only", "rag_llm"]
    rule_yaml: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    validation: ValidationResult = Field(default_factory=ValidationResult)
    tests: TestOutcome | None = None
    model: str | None = None
    prompt_version: str | None = None
    created_at: datetime


# --- Specification de generation structuree (v3) ---------------------------

class AnnotatedEvent(BaseModel):
    index: int
    label: Literal["malicious", "benign"]
    source: str
    event: dict


class Scenario(BaseModel):
    scenario_id: str
    technique: str
    description: str
    logsource: LogSource
    events: list[AnnotatedEvent] = Field(default_factory=list)
