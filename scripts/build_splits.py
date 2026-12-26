"""Genere et verifie data/splits/v3.json (partition stricte dev/test, deterministe).

    python scripts/build_splits.py            # ecrit le manifeste
    python scripts/build_splits.py --check    # verifie que le manifeste correspond aux donnees

Le script verifie aussi les empreintes SHA-256 des fichiers source et l'absence de
recouvrement entre developpement et test.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from contract.models import Scenario  # noqa: E402
from rag.config import path  # noqa: E402
from scripts.data_splits import (  # noqa: E402
    SCENARIO_IDS,
    SEED,
    manifest_digest,
    split_manifest_summary,
    split_scenario,
)


def _sha256_file(file_path: Path) -> str:
    return hashlib.sha256(file_path.read_bytes()).hexdigest()


def build_manifest() -> dict:
    scenarios = {}
    for sid in SCENARIO_IDS:
        fp = path("scenarios") / f"{sid}.json"
        sc = Scenario.model_validate_json(fp.read_text(encoding="utf-8"))
        entry = split_scenario(sc, SEED)
        entry["source_sha256"] = _sha256_file(fp)
        scenarios[sid] = entry
    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "version": "v3",
        "seed": SEED,
        "strategy": (
            "positifs groupes par hote (hotes positifs du test exclus du dev) ; "
            "negatifs du test jamais vus en dev ; aucun evenement en double"
        ),
        "source_files": {sid: f"data/scenarios/{sid}.json" for sid in SCENARIO_IDS},
        "scenarios": scenarios,
    }
    manifest["digest"] = manifest_digest(manifest)
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verifie le manifeste sans l'ecrire")
    args = ap.parse_args()
    dest = path("scenarios").parent / "splits" / "v3.json"
    fresh = build_manifest()
    if args.check:
        if not dest.exists():
            print(f"manifeste absent : {dest}")
            return 1
        current = json.loads(dest.read_text(encoding="utf-8"))
        if current.get("digest") != fresh.get("digest"):
            print("manifeste obsolete : relancer scripts/build_splits.py")
            return 1
        # Verification supplementaire des index et des empreintes source.
        for sid, entry in fresh["scenarios"].items():
            fp = path("scenarios") / f"{sid}.json"
            if entry["source_sha256"] != _sha256_file(fp):
                print(f"{sid} : empreinte source modifiee")
                return 1
            dev, test = set(entry["dev_indices"]), set(entry["test_indices"])
            if dev & test or not dev or not test:
                print(f"{sid} : partition invalide")
                return 1
        summary = split_manifest_summary(current)
        print(f"manifeste v3 valide : digest={current['digest'][:16]} total={summary['total']}")
        for sid, c in summary["per_scenario"].items():
            print(f"{sid}: dev={c['dev']} ({c['dev_positive']} pos) "
                  f"test={c['test']} ({c['test_positive']} pos) "
                  f"hotes_test={current['scenarios'][sid]['test_positive_hosts']}")
        return 0

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(fresh, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = split_manifest_summary(fresh)
    print(f"manifeste ecrit : {dest} (digest={fresh['digest'][:16]})")
    for sid, c in summary["per_scenario"].items():
        print(f"{sid}: dev={c['dev']} ({c['dev_positive']} pos) "
              f"test={c['test']} ({c['test_positive']} pos) "
              f"hotes_test={fresh['scenarios'][sid]['test_positive_hosts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
