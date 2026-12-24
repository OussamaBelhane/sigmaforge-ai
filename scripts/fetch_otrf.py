"""Telecharge les traces OTRF epinglees dans data/otrf/ (lot A, REQ-13).

Source : OTRF/Security-Datasets, commit epingle dans config.yaml (section otrf),
licence MIT. Chaque zip est verifie par SHA-256 avant usage par
scripts/build_dataset.py. Aucune donnee OTRF n'est modifiee : les evenements
sont extraits tels quels et leur source est consignee dans chaque scenario.
"""
from __future__ import annotations

import hashlib
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rag.config import load_config  # noqa: E402


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url: str, dest: Path, expected: str, *, attempts: int = 5,
              timeout: int = 600) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        if _sha256(dest) == expected:
            print(f"[OTRF] deja present : {dest.name}")
            return
        dest.unlink()
    part = dest.with_name(dest.name + ".part")
    for attempt in range(1, attempts + 1):
        try:
            headers = {"User-Agent": "sigmaforge/1.0"}
            offset = part.stat().st_size if part.exists() else 0
            if offset:
                headers["Range"] = f"bytes={offset}-"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                append = offset > 0 and resp.status == 206
                mode = "ab" if append else "wb"
                with open(part, mode) as out:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        out.write(chunk)
            digest = _sha256(part)
            if digest != expected:
                part.unlink(missing_ok=True)
                raise RuntimeError(f"SHA-256 incorrect pour {dest.name} : {digest}")
            part.replace(dest)
            print(f"[OTRF] telecharge : {dest.name} ({dest.stat().st_size} octets)")
            return
        except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
            print(f"[OTRF] essai {attempt}/{attempts} echoue pour {dest.name} : {exc}",
                  file=sys.stderr)
            if attempt == attempts:
                raise
            time.sleep(min(30, 3 * attempt))


def main() -> int:
    cfg = load_config()
    otrf = cfg["otrf"]
    raw = otrf["raw_base"].rstrip("/")
    commit = otrf["commit"]
    dest_dir = ROOT / "data" / "otrf"
    for dataset_id, spec in otrf["files"].items():
        rel = spec["path"]
        dest = dest_dir / Path(rel).name
        url = f"{raw}/{commit}/{rel}"
        print(f"[OTRF] {dataset_id} : {rel}")
        _download(url, dest, spec["sha256"])
    print(f"[OTRF] {len(otrf['files'])} fichier(s) verifie(s) dans {dest_dir.relative_to(ROOT)}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
