# Equivalent Windows (PowerShell) de "make setup" puis verification/evaluation.
# Usage : powershell -ExecutionPolicy Bypass -File run_windows.ps1
$ErrorActionPreference = "Stop"
python -m pip install "torch==2.16.0" --index-url https://download.pytorch.org/whl/cpu
python -m pip install -r requirements.txt
$commit = python -c "import yaml;print(yaml.safe_load(open('config.yaml'))['sigmahq']['commit'])"
if (-not (Test-Path data/sigmahq/.git)) {
  New-Item -ItemType Directory -Force data/sigmahq | Out-Null
  git -C data/sigmahq init -q
  git -C data/sigmahq remote add origin https://github.com/SigmaHQ/sigma.git
}
git -C data/sigmahq fetch -q --depth 1 origin $commit
git -C data/sigmahq checkout -q --detach FETCH_HEAD
python scripts/fetch_otrf.py
python scripts/build_dataset.py --check
python scripts/build_splits.py --check
python scripts/build_index.py
python -m experiments.retrieval_eval
python -m experiments.eval_v3 --evaluate-test
python -m pytest
Write-Host "Interface : python -m streamlit run interface/app.py"
