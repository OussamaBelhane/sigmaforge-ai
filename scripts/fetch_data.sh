#!/usr/bin/env bash
# Recupere les sources de donnees du lot A (REQ-13).
#  - SigmaHQ/sigma au commit epingle de config.yaml (licence DRL 1.1)
#  - Les traces OTRF reelles (OTRF/Security-Datasets, commit epingle, licence MIT)
#    sont telechargees et verifiees par scripts/fetch_otrf.py ; scripts/build_dataset.py
#    en extrait les scenarios SC01..SC05 annotes
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PY:-python3}"
COMMIT=$("$PY" -c "import yaml;print(yaml.safe_load(open('config.yaml'))['sigmahq']['commit'])")
DEST=data/sigmahq
if [ ! -d "$DEST/.git" ]; then
  mkdir -p "$DEST"
  git -C "$DEST" init -q
  git -C "$DEST" remote add origin https://github.com/SigmaHQ/sigma.git
fi
git -C "$DEST" fetch -q --depth 1 origin "$COMMIT"
git -C "$DEST" checkout -q --detach FETCH_HEAD
echo "SigmaHQ epingle : $(git -C "$DEST" rev-parse HEAD)"
"$PY" scripts/fetch_otrf.py
