"""Prouve l'origine des scenarios v2 : retelecharge les sources et compare chaque evenement.

    pip install evtx            # seulement pour les fichiers .evtx
    python scripts/verify_sources.py [DOSSIER_CACHE]

OTRF : egalite exacte avec la ligne d'origine. attack_data et EVTX : chaque valeur de
l'evenement doit se trouver dans l'enregistrement d'origine de meme RecordNumber.
Resultat : data/verification_sources.json
"""
from __future__ import annotations

import html
import json
import re
import sys
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rag.config import load_config, path  # noqa: E402

DERIVES = {"TimeCreated", "@timestamp", "Computer", "Hostname", "SourceName"}  # noms ou formats normalises


def _norm(value) -> str:
    return re.sub(r"\s+", "", html.unescape(str(value))).lower()


def _get(url: str, dest: Path) -> Path:
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=300) as resp:
            dest.write_bytes(resp.read())
    return dest


def _otrf_paths(cfg: dict, cache: Path) -> dict[str, list[str]]:
    """Nom de zip -> chemins dans le depot (un meme nom peut exister dans deux dossiers)."""
    tree = _get(f"https://api.github.com/repos/OTRF/Security-Datasets/git/trees/{cfg['commit']}?recursive=1",
                cache / "otrf_tree.json")
    out = defaultdict(list)
    for item in json.loads(tree.read_text(encoding="utf-8"))["tree"]:
        if item["path"].endswith(".zip"):
            out[Path(item["path"]).name].append(item["path"])
    return out


def _check_otrf(file: Path, rows: list[dict]) -> set[str]:
    wanted, ok = defaultdict(list), set()
    for r in rows:
        wanted[int(r["source"].rpartition("#L")[2])].append(r)
    with zipfile.ZipFile(file) as zf:
        for member in (m for m in zf.namelist() if m.endswith(".json")):
            for no, raw in enumerate(zf.open(member)):
                for r in wanted.get(no, []):
                    if json.loads(raw) == r["event"]:
                        ok.add(r["source"])
    return ok


def _records_log(file: Path) -> dict[str, list[str]]:
    text, out = file.read_text(encoding="utf-8", errors="replace"), defaultdict(list)
    for rec in re.findall(r"<Event .*?</Event>", text, flags=re.S):
        out[(re.search(r"<EventRecordID>(\d+)", rec) or ["", ""])[1]].append(_norm(rec))
    for rec in re.split(r"(?m)^(?=\d\d/\d\d/\d{4} \d\d:\d\d:\d\d)", text):
        found = re.search(r"RecordNumber=(\d+)", rec)
        if found:
            out[found[1]].append(_norm(rec))
    return out


def _records_evtx(file: Path) -> dict[str, list[str]]:
    from evtx import PyEvtxParser
    out = defaultdict(list)
    for rec in PyEvtxParser(str(file)).records():
        number = (re.search(r"<EventRecordID>(\d+)", rec["data"]) or ["", ""])[1]
        out[number].append(_norm(rec["data"]))
    return out


def _present(value, record: str) -> bool:
    text = _norm(value)
    if text in ("", "-", "none") or text in record:
        return True
    if re.fullmatch(r"0x[0-9a-f]+", text):      # 0x0000000008051950 et 0x8051950 : meme nombre
        return any(int(h, 16) == int(text, 16) for h in re.findall(r"0x[0-9a-f]+", record))
    return False


def _check_records(records: dict[str, list[str]], rows: list[dict]) -> set[str]:
    return {r["source"] for r in rows
            if any(all(k in DERIVES or _present(v, rec) for k, v in r["event"].items())
                   for rec in records.get(str(r["event"].get("RecordNumber")), []))}


def main(cache: Path) -> int:
    cfg, groups, total, bad = load_config(), defaultdict(list), defaultdict(int), []
    for fp in sorted(path("scenarios").glob("SC0?.json")):
        for row in json.loads(fp.read_text(encoding="utf-8"))["events"]:
            groups[row["source"].rpartition("#")[0]].append(row)
    zips = _otrf_paths(cfg["otrf"], cache)
    for prefix, rows in sorted(groups.items()):
        kind, _, inner = prefix.split("/", 2)
        if kind == "otrf":
            name = Path(inner).name
            ok = set()
            for repo_path in zips[name]:
                url = f"{cfg['otrf']['raw_base']}/{cfg['otrf']['commit']}/{repo_path}"
                ok |= _check_otrf(_get(url, cache / "otrf" / repo_path), rows)
        else:
            url = f"{cfg[kind]['raw_base']}/{cfg[kind]['commit']}/{urllib.parse.quote(inner)}"
            file = _get(url, cache / kind / inner)
            ok = _check_records((_records_evtx if kind == "evtx_mitre" else _records_log)(file), rows)
        total[kind] += len(ok)
        bad += [r["source"] for r in rows if r["source"] not in ok]
    report = {"evenements_retrouves": dict(total), "total": sum(total.values()), "non_retrouves": bad}
    (path("scenarios").parent / "verification_sources.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({**report, "non_retrouves": len(bad)}, ensure_ascii=False))
    print("\n".join(bad[:10]))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "data/cache_sources")))
