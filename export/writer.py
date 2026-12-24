"""Export final d'une enveloppe de regle : YAML, JSON et rapport (lot C, §4.7).

    export(envelope: RuleEnvelope, out_dir=None) -> dict[str, Path]

Ecrit les trois fichiers puis les relit pour verifier leur validite. Le bloc
evidence est celui de l'enveloppe : il est injecte par le systeme, jamais par
le LLM. Les trois fichiers sont :
    rule.yml    : YAML Sigma final
    rule.json   : enveloppe complete (validation, tests, evidence, metadonnees)
    report.md   : rapport lisible de la regle et de sa provenance
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from contract.models import RuleEnvelope
from rag.config import ROOT


def _report_text(envelope: RuleEnvelope) -> str:
    lines: list[str] = []
    lines.append(f"# Rapport d'export - {envelope.scenario_id} (v{envelope.version})")
    lines.append("")
    lines.append(f"- Origine : `{envelope.origin}`")
    lines.append(f"- Modele : `{envelope.model or 'n/a'}`")
    lines.append(f"- Prompt : `{envelope.prompt_version or 'n/a'}`")
    lines.append(f"- Cree le : `{envelope.created_at.isoformat()}`")
    lines.append("")
    lines.append("## Validation")
    lines.append("")
    v = envelope.validation
    lines.append(f"- YAML : {'OK' if v.yaml_ok else 'refus'}")
    lines.append(f"- Schema : {'OK' if v.schema_ok else 'refus'}")
    lines.append(f"- pySigma : {'OK' if v.pysigma_ok else 'refus'}")
    lines.append(f"- Sous-ensemble : {'OK' if v.subset_ok else 'refus'}")
    if v.issues:
        lines.append("")
        lines.append("### Issues")
        for issue in v.issues:
            lines.append(f"- [{issue.stage}] `{issue.code}` : {issue.message}")
    lines.append("")
    lines.append("## Tests")
    lines.append("")
    if envelope.tests is None:
        lines.append("Aucun test enregistre dans cette enveloppe.")
    else:
        t = envelope.tests
        lines.append("| TP | FP | TN | FN | Precision | Rappel | F1 |")
        lines.append("|---|---|---|---|---|---|---|")
        def fmt(x):
            return "n/a" if x is None else f"{x:.2f}" if isinstance(x, float) else str(x)
        lines.append(f"| {t.tp} | {t.fp} | {t.tn} | {t.fn} | {fmt(t.precision)} | {fmt(t.recall)} | {fmt(t.f1)} |")
        if t.false_positives:
            lines.append("")
            lines.append("### Faux positifs")
            for fp in t.false_positives:
                lines.append(f"- evenement {fp.event_index} : {fp.matched_clause} ({fp.reason})")
    lines.append("")
    lines.append("## Preuves (evidence)")
    lines.append("")
    if not envelope.evidence:
        lines.append("Aucune preuve fournie.")
    else:
        for item in envelope.evidence:
            bits = [f"type={item.kind}"]
            if item.rule_id:
                bits.append(f"rule_id={item.rule_id}")
            if item.title:
                bits.append(f"titre={item.title}")
            if item.similarity is not None:
                bits.append(f"similarite={item.similarity}")
            if item.note:
                bits.append(f"note={item.note}")
            lines.append("- " + ", ".join(bits))
    lines.append("")
    lines.append("## YAML final")
    lines.append("")
    lines.append("```yaml")
    lines.append(envelope.rule_yaml.rstrip("\n"))
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def export(envelope: RuleEnvelope, out_dir: str | Path | None = None) -> dict[str, Path]:
    """Ecrit rule.yml, rule.json et report.md, puis relit et valide les trois."""
    if not isinstance(envelope, RuleEnvelope):
        raise TypeError("envelope doit etre un RuleEnvelope du contrat")
    dest = Path(out_dir) if out_dir is not None else (
        ROOT / "export" / f"{envelope.scenario_id}_v{envelope.version}"
    )
    dest.mkdir(parents=True, exist_ok=True)
    yaml_path = dest / "rule.yml"
    json_path = dest / "rule.json"
    report_path = dest / "report.md"

    yaml_path.write_text(envelope.rule_yaml, encoding="utf-8")
    payload: dict[str, Any] = envelope.model_dump(mode="json")
    payload["exported_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report_path.write_text(_report_text(envelope), encoding="utf-8")

    # Relecture obligatoire des trois fichiers.
    try:
        parsed_yaml = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"export invalide : YAML illisible ({exc})") from exc
    if not isinstance(parsed_yaml, dict):
        raise ValueError("export invalide : le YAML relu n'est pas un mapping Sigma")
    parsed_json = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(parsed_json, dict) or parsed_json.get("scenario_id") != envelope.scenario_id:
        raise ValueError("export invalide : le JSON relu est incoherent")
    report_text = report_path.read_text(encoding="utf-8")
    if not report_text.strip():
        raise ValueError("export invalide : le rapport relu est vide")

    return {
        "dir": dest,
        "yaml": yaml_path,
        "json": json_path,
        "report": report_path,
    }


__all__ = ["export"]
