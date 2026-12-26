"""Modele structure de detection et compilateur deterministe vers Sigma YAML.

Le LLM ne produit plus de YAML brut : il produit un petit objet JSON (selection et
filtre optionnel) valide par Pydantic. Ce module verifie que chaque champ et chaque
valeur existent dans le jeu de developpement, construit le YAML Sigma avec des
metadonnees imposees par le code, puis laisse la validation a quatre drapeaux faire
son travail.

Le compilateur ne voit que le scenario de developpement fourni par l'appelant :
aucun evenement de test n'est requis ni lu ici.
"""
from __future__ import annotations

import uuid
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from contract.models import Scenario

RuleModifier = Literal["exact", "contains", "startswith", "endswith"]

# Champs trop volatils ou specifiques a une execution : le compilateur refuse de les
# utiliser dans une regle. Ils ne doivent jamais servir de signature de detection.
VOLATILE_FIELDS = {
    "@timestamp", "eventreceivedtime", "eventtime", "timecreated", "utctime",
    "processguid", "parentprocessguid", "logonguid", "sourceprocessguid",
    "targetprocessguid", "processid", "parentprocessid", "sourceprocessid",
    "targetprocessid", "sourceprocessid", "targetthreadid", "threadid",
    "executionprocessid", "recordnumber", "hashes", "hostname", "computer",
    "host", "port", "severityvalue", "keywords", "providerguid", "logonid",
    "subjectlogonid", "targetsid", "subjectusersid", "userid", "version",
    "task", "opcode", "opcodevalue", "eventtype", "eventtypeoriginal",
    "sourcemoduletype", "sourcemodulename", "message", "processid",
}

# Champs d'identite : utiles comme filtre (ex. exclure SYSTEM), mais interdits dans
# la selection pour eviter qu'un petit modele memorise des noms d'utilisateurs vus en dev.
IDENTITY_FIELDS = {
    "targetusername", "subjectusername", "targetdomainname", "samaccountname",
    "displayname", "user", "sourceuser", "subjectdomainname", "accountname",
}

MAX_RULE_VALUE_LEN = 100

PREFERRED_FIELDS = (
    "EventID", "Channel", "Image", "CommandLine", "ParentImage",
    "OriginalFileName", "TargetObject", "Details", "TargetImage",
    "GrantedAccess", "CallTrace", "SourceImage", "SourceUser", "User",
    "TargetUserName", "SubjectUserName", "TargetDomainName", "SamAccountName",
    "DisplayName", "Service", "DestinationPort", "QueryName",
)


class SpecCompileError(ValueError):
    """Erreur de compilation lisible, destinee au retour d'information au LLM."""

    def __init__(self, errors: list[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


class ClauseSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    field: str
    modifier: RuleModifier = "exact"
    values: list[str] = Field(min_length=1, max_length=3)

    @field_validator("field", mode="before")
    @classmethod
    def _field(cls, v: Any) -> str:
        if not isinstance(v, str) or not v.strip():
            raise ValueError("field doit etre une chaine non vide")
        return v.strip()

    @field_validator("modifier", mode="before")
    @classmethod
    def _modifier(cls, v: Any) -> str:
        if v is None:
            return "exact"
        if not isinstance(v, str):
            raise ValueError("modifier doit etre une chaine")
        return v.strip().lower()

    @field_validator("values", mode="before")
    @classmethod
    def _values(cls, v: Any) -> list[str]:
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            v = [v]
        if not isinstance(v, list):
            raise ValueError("values doit etre une liste")
        out: list[str] = []
        for item in v:
            if isinstance(item, bool) or item is None or isinstance(item, (dict, list)):
                continue
            text = str(item).strip()
            if text and text not in out:
                out.append(text)
        if not out:
            raise ValueError("values doit contenir au moins une valeur non vide")
        if len(out) > 3:
            raise ValueError("values limite a 3 valeurs")
        return out


class RuleSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    selection: list[ClauseSpec] = Field(min_length=1, max_length=2)
    filter: list[ClauseSpec] = Field(default_factory=list, max_length=1)


def rule_spec_json_schema() -> dict[str, Any]:
    """Schema JSON transmis a Ollama pour contraindre la sortie du modele."""
    clause = {
        "type": "object",
        "properties": {
            "field": {"type": "string", "maxLength": 64},
            "modifier": {
                "type": "string",
                "enum": ["exact", "contains", "startswith", "endswith"],
            },
            "values": {
                "type": "array",
                "items": {"type": ["string", "number", "integer"]},
                "minItems": 1,
                "maxItems": 8,
            },
        },
        "required": ["field", "modifier", "values"],
        "additionalProperties": False,
    }
    return {
        "type": "object",
        "properties": {
            "selection": {"type": "array", "items": clause, "minItems": 1, "maxItems": 2},
            "filter": {"type": "array", "items": clause, "minItems": 0, "maxItems": 1},
        },
        "required": ["selection", "filter"],
        "additionalProperties": False,
    }


def _is_scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool)) and value is not None


def _scalar_text(value: Any) -> str:
    return str(value).strip()


def scenario_field_values(scenario: Scenario, field_name: str) -> list[Any]:
    """Valeurs scalaires du champ dans les evenements fournis (dev uniquement)."""
    out: list[Any] = []
    for ev in scenario.events:
        value = ev.event.get(field_name)
        if _is_scalar(value) and _scalar_text(value):
            out.append(value)
    return out


def allowed_fields(scenario: Scenario) -> dict[str, str]:
    """Retourne {nom_minuscule: nom_canonique} des champs stables utilisables.

    Seuls les champs comportementaux de PREFERRED_FIELDS sont proposes au modele et
    acceptes par le compilateur. Cela evite qu'un petit modele choisisse un champ
    accessoire ou un identifiant d'execution present dans une seule trace.
    """
    present: set[str] = set()
    for ev in scenario.events:
        for key, value in ev.event.items():
            if _is_scalar(value) and _scalar_text(value):
                present.add(str(key).lower())
    out: dict[str, str] = {}
    for canonical in PREFERRED_FIELDS:
        if canonical.lower() in present and canonical.lower() not in VOLATILE_FIELDS:
            out[canonical.lower()] = canonical
    return out


def _relation_holds(actual: str, expected: str, modifier: RuleModifier) -> bool:
    a, e = actual.lower(), expected.lower()
    if modifier == "exact":
        return a == e
    if modifier == "contains":
        return e in a
    if modifier == "startswith":
        return a.startswith(e)
    if modifier == "endswith":
        return a.endswith(e)
    return False


def _numeric_field(scenario: Scenario, field_name: str) -> bool:
    raw = [v for v in scenario_field_values(scenario, field_name)
           if not isinstance(v, str)]
    return bool(raw) and all(isinstance(v, (int, float)) and not isinstance(v, bool)
                             for v in raw)


def _coerce_value(value: str, numeric: bool) -> Any:
    if numeric:
        try:
            if value.lstrip("-").isdigit():
                return int(value)
            return float(value)
        except ValueError:
            return value
    return value


def _compile_clause_map(clauses: list[ClauseSpec], scenario: Scenario,
                        fields_map: dict[str, str], label: str,
                        errors: list[str]) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for clause in clauses:
        canonical = fields_map.get(clause.field.lower())
        if canonical is None:
            errors.append(
                f"{label}: champ '{clause.field}' interdit ou absent du dev "
                f"(champs autorises: {', '.join(sorted(fields_map.values())[:18])}...)"
            )
            continue
        if label == "selection" and canonical.lower() in IDENTITY_FIELDS:
            errors.append(
                f"selection: champ d'identite '{canonical}' interdit dans la selection "
                "(il varie selon les hotes/campagnes ; l'utiliser seulement dans filter)"
            )
            continue
        raw_values = scenario_field_values(scenario, canonical)
        texts = [_scalar_text(v) for v in raw_values]
        numeric = _numeric_field(scenario, canonical)
        compiled_values: list[Any] = []
        for value in clause.values:
            if len(value) > MAX_RULE_VALUE_LEN:
                errors.append(
                    f"{label}: valeur trop longue ({len(value)} > {MAX_RULE_VALUE_LEN}) "
                    f"pour {canonical}; choisir un motif court et general"
                )
                continue
            if "\n" in value or "\r" in value:
                errors.append(f"{label}: valeur sur plusieurs lignes interdite pour {canonical}")
                continue
            if not any(_relation_holds(actual, value, clause.modifier) for actual in texts):
                errors.append(
                    f"{label}: la valeur '{value}' ({clause.modifier}) n'apparait dans "
                    f"aucun evenement de dev pour le champ {canonical}"
                )
                continue
            compiled_values.append(_coerce_value(value, numeric))
        if not compiled_values:
            continue
        key = canonical if clause.modifier == "exact" else f"{canonical}|{clause.modifier}"
        value: Any = compiled_values[0] if len(compiled_values) == 1 else compiled_values
        if key in mapping:
            previous = mapping[key]
            prev_list = previous if isinstance(previous, list) else [previous]
            new_list = compiled_values if isinstance(value, list) else [value]
            merged: list[Any] = []
            for item in [*prev_list, *new_list]:
                if item not in merged:
                    merged.append(item)
            mapping[key] = merged
        else:
            mapping[key] = value
    return mapping


def compile_rule(scenario: Scenario, spec: RuleSpec) -> str:
    """Compile un RuleSpec en YAML Sigma valide, ou leve SpecCompileError.

    Le scenario passe doit etre le scenario de developpement : ses evenements servent
    uniquement a verifier que les champs et valeurs proposes existent reellement.
    """
    if not isinstance(spec, RuleSpec):
        spec = RuleSpec.model_validate(spec)
    fields_map = allowed_fields(scenario)
    errors: list[str] = []
    selection = _compile_clause_map(spec.selection, scenario, fields_map,
                                    "selection", errors)
    filter_map = _compile_clause_map(spec.filter, scenario, fields_map,
                                     "filter", errors) if spec.filter else {}
    if not selection:
        errors.append("selection: aucune clause exploitable apres verification")
    if errors:
        raise SpecCompileError(errors)

    detection: dict[str, Any] = {"selection": selection}
    if filter_map:
        detection["filter"] = filter_map
        detection["condition"] = "selection and not filter"
    else:
        detection["condition"] = "selection"

    technique = scenario.technique.strip().lower()
    rule: dict[str, Any] = {
        "title": f"SigmaForge AI - {scenario.technique} - {scenario.scenario_id}",
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"sigmaforge-ai:v3:{scenario.scenario_id}")),
        "status": "experimental",
        "description": scenario.description,
        "logsource": scenario.logsource.model_dump(exclude_none=True),
        "detection": detection,
        "tags": [f"attack.{technique}"],
        "level": "medium",
    }
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=True).strip() + "\n"


def spec_to_json(spec: RuleSpec) -> str:
    """Serialisation stable pour les prompts de revision et les traces."""
    import json

    return json.dumps(spec.model_dump(mode="json"), ensure_ascii=False, sort_keys=True)


__all__ = [
    "ClauseSpec", "RuleSpec", "SpecCompileError", "PREFERRED_FIELDS",
    "IDENTITY_FIELDS", "MAX_RULE_VALUE_LEN", "VOLATILE_FIELDS",
    "allowed_fields", "compile_rule",
    "rule_spec_json_schema", "scenario_field_values", "spec_to_json",
]
