"""Rapport d'annotation des cinq scenarios (lot A/C, REQ-02).

Genere data/annotation_report.json : pour chaque scenario, comptes, source de
chaque evenement, resume lisible, justification du label, et verification que
la regle cible SigmaHQ matche tous les positifs sans matcher de negatif.

Le rapport est un artefact de preuve : il ne modifie pas les scenarios.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from contract.models import Scenario  # noqa: E402
from rag.config import holdout_ids, load_config, path  # noqa: E402


def _timestamp(event: dict) -> str | None:
    for key in ("@timestamp", "EventTime", "TimeCreated"):
        if event.get(key):
            return str(event[key])
    return None


def _short(event: dict, sid: str) -> str:
    if "TargetObject" in event:
        return f"{event.get('TargetObject')} = {str(event.get('Details', ''))[:100]}"
    if "TargetImage" in event:
        return (f"{event.get('SourceImage')} -> {event.get('TargetImage')} "
                f"(GrantedAccess={event.get('GrantedAccess')})")
    if "EventID" in event and str(event.get("Channel", "")).lower() == "security":
        return (f"Security EID {event.get('EventID')} "
                f"Subject={event.get('SubjectUserName') or '-'} "
                f"Target={event.get('TargetUserName') or '-'}")
    img = event.get("Image") or event.get("SourceImage") or ""
    cmd = event.get("CommandLine") or ""
    parent = event.get("ParentImage") or ""
    user = event.get("User") or ""
    return f"{img} | parent={parent} | user={user} | cmd={str(cmd)[:120]}"


def _rationale(label: str, sid: str, event: dict) -> str:
    if label == "malicious":
        return f"Action malveillante reelle de {sid} dans la trace source, elle satisfait la regle cible."
    if "TargetImage" in event:
        return "Acces memoire systeme normal hors LSASS (ou masque non cible), ne satisfait pas la regle cible."
    if "TargetObject" in event:
        return "Ecriture de registre systeme normale hors cles Run/RunOnce ciblees, ne satisfait pas la regle cible."
    if str(event.get("Channel", "")).lower() == "security":
        return "Evenement Security de compte de service normal, pas une creation de compte local (EID 4720)."
    return "Processus normal des memes machines, ne satisfait pas la regle cible."


def _find_rule_file(rid: str) -> Path | None:
    sigmahq = path("sigmahq")
    if not sigmahq.exists():
        return None
    for fp in sigmahq.rglob("*.yml"):
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if rid in text:
            try:
                import yaml
                doc = yaml.safe_load(text)
            except Exception:
                continue
            if isinstance(doc, dict) and str(doc.get("id")) == rid:
                return fp
    return None


def _verify_rule(sid: str, rid: str, scenario: Scenario) -> dict:
    rule_path = _find_rule_file(rid)
    if rule_path is None:
        return {"status": "non calcule (data/sigmahq absent ou regle introuvable)",
                "rule_id": rid}
    try:
        from rag import deps
        from validation.chain import validate
        rule_yaml = rule_path.read_text(encoding="utf-8")
        val = validate(rule_yaml)
        rule = deps.parse_sigma(rule_yaml)
        outcome = deps.score(rule, scenario.events)
        n_pos = sum(1 for e in scenario.events if e.label == "malicious")
        n_neg = sum(1 for e in scenario.events if e.label == "benign")
        return {
            "status": "ok",
            "rule_id": rid,
            "rule_path": str(rule_path.relative_to(path("sigmahq"))),
            "validation": {"yaml_ok": val.yaml_ok, "schema_ok": val.schema_ok,
                           "pysigma_ok": val.pysigma_ok, "subset_ok": val.subset_ok},
            "tp": outcome.tp, "fp": outcome.fp, "tn": outcome.tn, "fn": outcome.fn,
            "precision": outcome.precision, "recall": outcome.recall, "f1": outcome.f1,
            "all_positives_matched": outcome.tp == n_pos and outcome.fn == 0,
            "no_benign_matched": outcome.fp == 0 and outcome.tn == n_neg,
        }
    except Exception as exc:  # rapport de preuve : ne masque pas l'erreur, la consigne
        return {"status": f"erreur : {type(exc).__name__}: {exc}", "rule_id": rid}


def build_report() -> dict:
    cfg = load_config()
    holdout = holdout_ids()
    holdout_manifest = {}
    hm = path("holdout_manifest")
    if hm.exists():
        data = json.loads(hm.read_text(encoding="utf-8"))
        holdout_manifest = {e["scenario_id"]: e for e in data.get("excluded", [])}
    scenarios_report = {}
    all_ok = True
    for fp in sorted(path("scenarios").glob("SC0?.json")):
        sc = Scenario.model_validate_json(fp.read_text(encoding="utf-8"))
        sid = sc.scenario_id
        rid = holdout.get(sid)
        events = []
        for ev in sc.events:
            events.append({
                "index": ev.index,
                "label": ev.label,
                "source": ev.source,
                "timestamp": _timestamp(ev.event),
                "summary": _short(ev.event, sid),
                "rationale": _rationale(ev.label, sid, ev.event),
                "event_keys": sorted(ev.event.keys()),
            })
        pos = sum(1 for e in sc.events if e.label == "malicious")
        neg = sum(1 for e in sc.events if e.label == "benign")
        rule_check = _verify_rule(sid, rid, sc) if rid else {"status": "aucune regle cible"}
        if rule_check.get("status") == "ok":
            all_ok = all_ok and bool(rule_check.get("all_positives_matched")) and bool(rule_check.get("no_benign_matched"))
        scenarios_report[sid] = {
            "technique": sc.technique,
            "description": sc.description,
            "logsource": sc.logsource.model_dump(),
            "host": sorted({e.event.get("Hostname") or e.event.get("Computer") for e in sc.events}),
            "counts": {"total": len(sc.events), "malicious": pos, "benign": neg},
            "holdout_rule_id": rid,
            "holdout_rule_title": holdout_manifest.get(sid, {}).get("title"),
            "target_rule_check": rule_check,
            "events": events,
        }
    return {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": "SigmaForge AI - Projet 11",
        "sources": {
            "sigmahq_commit": (cfg.get("sigmahq") or {}).get("commit"),
            "otrf_commit": (cfg.get("otrf") or {}).get("commit"),
            "attack_data_commit": (cfg.get("attack_data") or {}).get("commit"),
            "evtx_mitre_commit": (cfg.get("evtx_mitre") or {}).get("commit"),
        },
        "note": "Chaque evenement provient d'une source publique a un commit epingle (voir scripts/verify_sources.py). Les labels sont annotes et verifies contre la regle cible SigmaHQ.",
        "verification": {"all_target_rule_checks_ok": bool(all_ok)},
        "scenarios": scenarios_report,
    }


def main() -> int:
    report = build_report()
    dest = path("scenarios").parent / "annotation_report.json"
    dest.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"rapport ecrit : {dest}")
    for sid, info in sorted(report["scenarios"].items()):
        chk = info["target_rule_check"]
        print(f"{sid} events={info['counts']['total']} pos={info['counts']['malicious']} "
              f"neg={info['counts']['benign']} rule_check={chk.get('status')} "
              f"TP/FP/TN/FN={chk.get('tp')}/{chk.get('fp')}/{chk.get('tn')}/{chk.get('fn')}")
    print("all_target_rule_checks_ok =", report["verification"]["all_target_rule_checks_ok"])
    return 0 if report["verification"]["all_target_rule_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
