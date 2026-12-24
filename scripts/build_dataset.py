"""Reconstruit le jeu v1 (data/scenarios/v1/) et verifie le jeu v2 (data/scenarios/).

Le jeu v2, plus grand et multi-hotes, est integre par scripts/import_dataset.py.
Ce script reconstruit le jeu v1 initial, utilise par le rapport du 21 decembre :

Selection reglee et automatique : pour chaque scenario, tous les evenements de
l'hote cible et du canal attendu sont extraits des zips OTRF (commit epingle,
SHA-256 verifies). Chaque evenement est confronte a la regle Sigma cible du
scenario (holdout_manifest.json) : un evenement est malicious si et seulement
si la regle cible le matche, benign sinon. Tous les positifs reels sont
conserves ; les negatifs sont echantillonnes regulierement dans l'ordre
chronologique jusqu'a max_negatives. Aucune selection manuelle, aucun label
invente : la regle cible est l'unique definition du label.

Prerequis : python scripts/fetch_otrf.py (ou bash scripts/fetch_data.sh),
et data/holdout_manifest.json (ecrit par scripts/build_index.py).
Mode par defaut : ecrit les scenarios manquants, sans ecraser un fichier existant.
Mode --force : regenere tous les scenarios depuis les zips OTRF.
Mode --check : valide les jeux v2 et v1 (contrat, provenance, ordre chronologique,
labels reverifies contre la regle cible ; hote unique pour v1) sans rien ecrire.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from contract.models import Scenario  # noqa: E402
from rag.config import load_config, path  # noqa: E402
from testing.matcher import parse_sigma  # noqa: E402

# Spec par scenario : hote, datasets OTRF (ids config.yaml), filtre de canal,
# plafond de negatifs. La regle cible vient de holdout_manifest.json.
SCENARIOS: dict[str, dict] = {
    "SC01": {
        "technique": "T1059.001",
        "description": "Empire PowerShell launcher avec commande encodee base64",
        "logsource": {"category": "process_creation", "product": "windows", "service": None},
        "host": "WORKSTATION6.theshire.local",
        "datasets": ["SDWIN-190518210652", "SDWIN-190518211456",
                     "SDWIN-190518210125", "SDWIN-190518213907"],
        "event_ids": {1},
        "channel": None,
        "max_negatives": 400,
    },
    "SC02": {
        "technique": "T1053.005",
        "description": "Creation de tache planifiee de persistance via schtasks.exe",
        "logsource": {"category": "process_creation", "product": "windows", "service": None},
        "host": "WORKSTATION5.theshire.local",
        "datasets": ["SDWIN-190319024742", "SDWIN-200921175806"],
        "event_ids": {1},
        "channel": None,
        "max_negatives": 400,
    },
    "SC03": {
        "technique": "T1547.001",
        "description": "Persistance par cle de registre Run CurrentVersion",
        "logsource": {"category": "registry_set", "product": "windows", "service": None},
        "host": "WORKSTATION5.theshire.local",
        "datasets": ["SDWIN-190319023812"],
        "event_ids": {13},
        "channel": None,
        "max_negatives": 400,
    },
    "SC04": {
        "technique": "T1136.001",
        "description": "Creation d'un compte local via WMI (compte backdoor)",
        "logsource": {"category": None, "product": "windows", "service": "security"},
        "host": "WORKSTATION6.theshire.local",
        "datasets": ["SDWIN-200914080546"],
        "event_ids": None,
        "channel": "Security",
        "max_negatives": 400,
    },
    "SC05": {
        "technique": "T1003.001",
        "description": "Acces memoire au processus LSASS (credential dumping)",
        "logsource": {"category": "process_access", "product": "windows", "service": None},
        "host": "WORKSTATION5",
        "datasets": ["SDWIN-201018225619", "SDWIN-201018195009"],
        "event_ids": {10},
        "channel": None,
        "max_negatives": 400,
    },
}


def _sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _target_rule_path(sid: str) -> Path:
    """Chemin de la regle cible du scenario, depuis holdout_manifest.json."""
    manifest_path = path("holdout_manifest")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest["excluded"]:
        if entry["scenario_id"] == sid:
            return path("sigmahq") / entry["path"]
    raise ValueError(f"{sid} absent de {manifest_path}")


def _load_rule(sid: str):
    return parse_sigma(_target_rule_path(sid).read_text(encoding="utf-8"))


def _iter_zip_events(zip_path: Path):
    """Yield (line_no, event) pour chaque ligne JSON du zip OTRF."""
    with zipfile.ZipFile(zip_path) as zf:
        member = zf.namelist()[0]
        with zf.open(member) as fh:
            for line_no, raw in enumerate(fh):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    yield line_no, json.loads(raw)
                except json.JSONDecodeError:
                    continue


def _event_matches_scope(event: dict, spec: dict) -> bool:
    """Filtre hote + canal attendu du scenario."""
    host = str(event.get("Hostname") or event.get("Computer") or "")
    if spec["host"] not in host:
        return False
    if spec["channel"] is not None:
        if spec["channel"] not in str(event.get("Channel", "")):
            return False
    if spec["event_ids"] is not None:
        event_id = event.get("EventID") or event.get("Event_ID")
        if event_id not in spec["event_ids"]:
            return False
    return True


def _event_timestamp(event: dict) -> datetime:
    """Horodatage de tri : @timestamp, puis EventTime, puis TimeCreated."""
    for key in ("@timestamp", "EventTime", "TimeCreated"):
        raw = event.get(key)
        if not raw:
            continue
        text = str(raw).strip().replace(" UTC", "+00:00").replace("Z", "+00:00")
        if " " in text and "T" not in text:
            text = text.replace(" ", "T", 1)
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    return datetime.max.replace(tzinfo=timezone.utc)


def _sample_negatives(negatives: list[dict], cap: int) -> list[dict]:
    """Echantillon regulier (pas constant) dans l'ordre chronologique."""
    if len(negatives) <= cap:
        return negatives
    stride = len(negatives) / cap
    return [negatives[int(i * stride)] for i in range(cap)]


def _select_events(sid: str, spec: dict, rule) -> list[dict]:
    """Selection reglee : tous les positifs + negatifs echantillonnes.

    Chaque candidat porte dataset_id, line_no, event ; le label vient du
    match de la regle cible, jamais d'une liste manuelle.
    """
    cfg = load_config()["otrf"]
    otrf_dir = path("otrf")
    candidates: list[dict] = []
    for dataset_id in spec["datasets"]:
        info = cfg["files"][dataset_id]
        zip_path = otrf_dir / Path(info["path"]).name
        if not zip_path.exists():
            raise FileNotFoundError(
                f"trace OTRF absente : {zip_path}. Lancez `python scripts/fetch_otrf.py` "
                "ou `bash scripts/fetch_data.sh`."
            )
        digest = _sha256(zip_path)
        if digest != info["sha256"]:
            raise ValueError(f"SHA-256 incorrect pour {zip_path} : {digest}")
        for line_no, event in _iter_zip_events(zip_path):
            if not _event_matches_scope(event, spec):
                continue
            candidates.append({"dataset_id": dataset_id, "line_no": line_no,
                               "event": event})
    positives = [c for c in candidates if _rule_matches(rule, c["event"])]
    negatives = [c for c in candidates if c not in positives]
    if not positives:
        raise ValueError(f"{sid} : aucun positif reel trouve pour la regle cible")
    for c in positives:
        c["label"] = "malicious"
    for c in _sample_negatives(negatives, spec["max_negatives"]):
        c["label"] = "benign"
    print(f"{sid} : {len(candidates)} candidats -> {len(positives)} positifs, "
          f"{len(negatives)} negatifs ({spec['max_negatives']} max conserves)")
    return positives + [c for c in negatives if "label" in c]


def _rule_matches(rule, event: dict) -> bool:
    """Match de la regle cible, robuste aux evenements non parsables."""
    from testing.matcher import match  # import local, la dependance est reelle
    try:
        return match(rule, event)
    except Exception:  # noqa: BLE001 - un evenement non matchable est benign
        return False


def _build_scenario(sid: str, spec: dict, commit: str, otrf_files: dict) -> Scenario:
    rule = _load_rule(sid)
    selected = _select_events(sid, spec, rule)
    ordered = sorted(selected, key=lambda c: _event_timestamp(c["event"]))
    rows = []
    for index, item in enumerate(ordered):
        zip_name = Path(otrf_files[item["dataset_id"]]["path"]).name
        source = (f"otrf/Security-Datasets@{commit}/{item['dataset_id']}/"
                  f"{zip_name}#L{item['line_no']}")
        rows.append({"index": index, "label": item["label"],
                     "source": source, "event": item["event"]})
    return Scenario.model_validate({
        "scenario_id": sid,
        "technique": spec["technique"],
        "description": spec["description"],
        "logsource": spec["logsource"],
        "events": rows,
    })


def _write_scenario(sc: Scenario, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(sc.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")


def build(force: bool) -> int:
    cfg = load_config()["otrf"]
    commit = cfg["commit"]
    sc_dir = path("scenarios") / "v1"
    sc_dir.mkdir(parents=True, exist_ok=True)
    todo = [sid for sid in SCENARIOS
            if force or not (sc_dir / f"{sid}.json").exists()]
    kept = len(SCENARIOS) - len(todo)
    for sid in todo:
        sc = _build_scenario(sid, SCENARIOS[sid], commit, cfg["files"])
        _write_scenario(sc, sc_dir / f"{sid}.json")
    print(f"{len(todo)} scenario(s) ecrit(s), {kept} conserve(s)")
    return check()


def _prefixes(cfg: dict) -> tuple[str, ...]:
    """Depots publics acceptes comme source, chacun a son commit epingle."""
    return (f"otrf/Security-Datasets@{cfg['otrf']['commit']}/",
            f"attack_data/splunk@{cfg['attack_data']['commit']}/",
            f"evtx_mitre/mdecrevoisier@{cfg['evtx_mitre']['commit']}/")


def _check_file(fp: Path, sid: str, prefixes: tuple[str, ...], v1: bool) -> bool:
    if not fp.exists():
        print(f"{sid} absent ({fp})")
        return False
    try:
        sc = Scenario.model_validate_json(fp.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"{sid} contrat invalide : {exc}")
        return False
    rule = _load_rule(sid)
    hosts = {e.event.get("Hostname") or e.event.get("Computer") for e in sc.events}
    provenance = all(e.source.startswith(prefixes) for e in sc.events)
    indices = [e.index for e in sc.events] == list(range(len(sc.events)))
    dates = [_event_timestamp(e.event) for e in sc.events]
    ordre = all(a <= b for a, b in zip(dates, dates[1:]))
    uniques = len({json.dumps(e.event, sort_keys=True) for e in sc.events}) == len(sc.events)
    labels = all((e.label == "malicious") == _rule_matches(rule, e.event) for e in sc.events)
    pos = sum(e.label == "malicious" for e in sc.events)
    valid = (provenance and indices and ordre and labels and pos > 0
             and sc.technique == SCENARIOS[sid]["technique"])
    # le jeu v1 vient d'un seul hote ; il garde les doublons eventuels de la trace
    valid = valid and (len(hosts) == 1 if v1 else uniques)
    print(f"{'v1' if v1 else 'v2'} {sid} {sc.technique}  evenements={len(sc.events)} attaques={pos} "
          f"hotes={len(hosts)} labels_reverifies={'oui' if labels else 'NON'} "
          f"{'OK' if valid else 'ERREUR'}")
    return valid


def check() -> int:
    """Valide contrat, provenance, ordre et labels des jeux v2 (actif) et v1 (archive)."""
    prefixes = _prefixes(load_config())
    root = path("scenarios")
    results = [_check_file(folder / f"{sid}.json", sid, prefixes, v1)
               for folder, v1 in ((root, False), (root / "v1", True)) for sid in SCENARIOS]
    return 0 if all(results) else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true",
                    help="regenere tous les scenarios depuis les traces OTRF")
    ap.add_argument("--check", action="store_true",
                    help="valide les scenarios existants sans ecrire")
    args = ap.parse_args()
    if args.check:
        return check()
    return build(force=args.force)


if __name__ == "__main__":
    raise SystemExit(main())
