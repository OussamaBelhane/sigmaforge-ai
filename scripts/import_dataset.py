"""Integre le jeu v2 (OTRF + Splunk attack_data + EVTX-to-MITRE) dans data/scenarios/.

Usage : python scripts/import_dataset.py DOSSIER   (contient SC01.json ... SC05.json)

Aucun evenement n'est modifie. Le script :
1. ecarte (ni positifs ni negatifs) les evenements dont le label serait trompeur, voir ECARTES ;
2. trie par date et renumerote les index ;
3. refuse d'ecrire si un label ne correspond pas a la regle cible.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from contract.models import Scenario  # noqa: E402
from rag.config import path  # noqa: E402
from scripts.build_dataset import (  # noqa: E402
    SCENARIOS, _event_timestamp, _load_rule, _rule_matches, _write_scenario)


def raison_ecart(sid: str, row: dict) -> str | None:
    e = row["event"]
    if sid == "SC04" and row["label"] == "malicious" and e.get("TargetUserName") == "krbtgt" \
            and e.get("SubjectUserName") == "ANONYMOUS LOGON":
        return "compte krbtgt cree par Windows a l'installation du controleur de domaine"
    if sid == "SC02" and row["label"] == "benign":
        cmd = str(e.get("CommandLine", "")).lower()
        if str(e.get("Image", "")).lower().endswith("\\cmd.exe") and "schtasks" in cmd and "/create" in cmd:
            return "cmd.exe parent qui lance la creation de tache : fait partie de l'attaque"
    if sid == "SC05" and row["label"] == "benign" \
            and str(e.get("SourceImage", "")).lower().endswith("\\winx64_payload.exe") \
            and str(e.get("TargetImage", "")).lower().endswith("\\lsass.exe"):
        return "charge Metasploit qui ouvre LSASS : fait partie de l'attaque"
    return None


def main(src: Path) -> int:
    ecartes, prets = [], []
    for sid in SCENARIOS:
        data = json.loads((src / f"{sid}.json").read_text(encoding="utf-8"))
        rule, rows = _load_rule(sid), []
        for row in data["events"]:
            raison = raison_ecart(sid, row)
            if raison:
                ecartes.append({"scenario_id": sid, "label_initial": row["label"],
                                "source": row["source"], "raison": raison})
                continue
            if (row["label"] == "malicious") != _rule_matches(rule, row["event"]):
                print(f"{sid} : label incoherent pour {row['source']}")
                return 1
            rows.append(row)
        rows.sort(key=lambda r: _event_timestamp(r["event"]))
        data["events"] = [{**r, "index": i} for i, r in enumerate(rows)]
        prets.append(Scenario.model_validate(data))
    for sc in prets:
        _write_scenario(sc, path("scenarios") / f"{sc.scenario_id}.json")
        pos = sum(e.label == "malicious" for e in sc.events)
        print(f"{sc.scenario_id} : {len(sc.events)} evenements, {pos} attaques, {len(sc.events) - pos} normaux")
    dest = path("scenarios").parent / "evenements_ecartes.json"
    dest.write_text(json.dumps(ecartes, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(ecartes)} evenements ecartes, liste dans {dest.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
