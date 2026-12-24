# Cibles du lot A - a fusionner dans le Makefile commun (REQ-11)
PY ?= python3
TORCH_VERSION ?= 2.16.0

setup:            ## une fois : dependances CPU + donnees + index
	$(PY) -m pip install "torch==$(TORCH_VERSION)" --index-url https://download.pytorch.org/whl/cpu
	$(PY) -m pip install -r requirements.txt
	PY="$(PY)" bash scripts/fetch_data.sh
	$(PY) scripts/build_dataset.py
	$(PY) scripts/build_index.py
	$(PY) scripts/build_index.py --leaky

dataset:          ## regenere les brouillons synthetiques (ecrase les scenarios existants)
	$(PY) scripts/build_dataset.py --force

index:            ## index officiel (garde-fou L1) + index sans garde-fou pour l'ablation
	$(PY) scripts/build_index.py
	$(PY) scripts/build_index.py --leaky

eval:             ## Recall@4 sur 20 requetes -> experiments/out/retrieval_eval.json
	$(PY) -m experiments.retrieval_eval

leakage:          ## ablation de fuite -> experiments/out/leakage.csv
	$(PY) -m experiments.leakage

demo:             ## interface 5 onglets, sans reseau
	HF_HUB_OFFLINE=1 $(PY) -m streamlit run interface/app.py

test:             ## sans GPU, sans Ollama, sans index
	$(PY) -m pytest

.PHONY: setup dataset index eval leakage demo test
