"""Construit data/scenarios/v1/SCxx_etendu.json : plus d'attaques OTRF reelles, multi-hotes.

Meme commit OTRF et meme regle cible que build_dataset.py. Differences assumees :
- toutes les archives Windows du depot sont parcourues (plusieurs hotes) ;
- les acces normaux que la regle cible attrape a tort sont ecartes (voir NORMAL) ;
- SC01..SC05 ne sont pas modifies : les resultats publies restent valables.

Usage : python scripts/build_extended.py CHEMIN_DU_CLONE_Security-Datasets
"""
from __future__ import annotations

import json
import sys
import tarfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from contract.models import Scenario  # noqa: E402
from rag.config import load_config, path  # noqa: E402
from scripts.build_dataset import SCENARIOS, _load_rule, _rule_matches  # noqa: E402

NEG_PER_HOST = 20
EVENT_ID = {"SC01": 1, "SC02": 1, "SC03": 13, "SC05": 10}
# Comportements normaux de Windows, ecartes (ni positifs ni negatifs).
NORMAL = {
    "SC05": lambda e: str(e.get("SourceImage", "")).lower().endswith(("\\wininit.exe", "\\csrss.exe")),
    "SC03": lambda e: "msascuil.exe" in str(e.get("Details", "")).lower(),
}


def _lines(f: Path):
    if f.suffix == ".zip":
        with zipfile.ZipFile(f) as z:
            for m in z.namelist():
                if m.endswith(".json"):
                    with z.open(m) as fh:
                        yield from enumerate(fh)
    elif f.name.endswith(".tar.gz"):
        with tarfile.open(f) as t:
            for m in t:
                if m.isfile() and m.name.endswith(".json"):
                    yield from enumerate(t.extractfile(m))


def _in_scope(sid: str, e: dict) -> bool:
    channel = f"{e.get('Channel', '')} {e.get('SourceName', '')}"
    if sid == "SC04":
        return "Security" in channel
    return str(e.get("EventID")) == str(EVENT_ID[sid]) and "Sysmon" in channel


def main(root: Path) -> int:
    commit = load_config()["otrf"]["commit"]
    rules = {sid: _load_rule(sid) for sid in SCENARIOS}
    base = {sid: json.loads((path("scenarios") / "v1" / f"{sid}.json").read_text(encoding="utf-8"))
            for sid in SCENARIOS}
    seen = {sid: {json.dumps(x["event"], sort_keys=True) for x in base[sid]["events"]}
            for sid in SCENARIOS}
    added = {sid: [] for sid in SCENARIOS}
    files = sorted(f for f in (root / "datasets").rglob("*")
                   if (f.suffix == ".zip" or f.name.endswith(".tar.gz")) and "pcap" not in str(f))
    for f in files:
        pos, neg = {s: [] for s in SCENARIOS}, {s: {} for s in SCENARIOS}
        for no, raw in _lines(f):
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(e, dict):
                continue
            for sid in SCENARIOS:
                if not _in_scope(sid, e) or (sid in NORMAL and NORMAL[sid](e)):
                    continue
                host = str(e.get("Hostname") or e.get("Computer"))
                if _rule_matches(rules[sid], e):
                    pos[sid].append((host, no, e))
                elif len(neg[sid].setdefault(host, [])) < 4000:
                    neg[sid][host].append((host, no, e))
        for sid in SCENARIOS:
            fresh = []
            for item in pos[sid]:
                key = json.dumps(item[2], sort_keys=True)
                if key not in seen[sid]:
                    seen[sid].add(key)
                    fresh.append(item)
            for host in sorted({h for h, _, _ in fresh}):
                pool = neg[sid].get(host, [])
                step = max(1, len(pool) // NEG_PER_HOST)
                chosen = [("benign", x) for x in pool[::step][:NEG_PER_HOST]]
                chosen += [("malicious", x) for x in fresh if x[0] == host]
                for label, (_, no, e) in sorted(chosen, key=lambda c: c[1][1]):
                    added[sid].append({"label": label, "event": e,
                        "source": f"otrf/Security-Datasets@{commit}/{f.relative_to(root)}#L{no}"})
    for sid in SCENARIOS:
        d = dict(base[sid], scenario_id=f"{sid}_etendu")
        d["events"] = [dict(x, index=i) for i, x in enumerate(base[sid]["events"] + added[sid])]
        sc = Scenario.model_validate(d)
        (path("scenarios") / "v1" / f"{sid}_etendu.json").write_text(
            json.dumps(sc.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        n = [sum(x["label"] == "malicious" for x in ev) for ev in (base[sid]["events"], d["events"])]
        print(f"{sid}_etendu : positifs {n[0]} -> {n[1]}, evenements {len(d['events'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
