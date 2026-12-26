# Cibles utiles de SigmaForge AI (projet 11)
PY ?= python3
TORCH_VERSION ?= 2.16.0

setup:            ## une fois : dependances + donnees + index
	$(PY) -m pip install "torch==$(TORCH_VERSION)" --index-url https://download.pytorch.org/whl/cpu
	$(PY) -m pip install -r requirements.txt
	bash scripts/fetch_data.sh
	$(PY) scripts/build_dataset.py --check
	$(PY) scripts/build_splits.py --check
	$(PY) scripts/build_index.py

index:            ## index officiel avec garde-fou + index sans garde-fou pour l'ablation
	$(PY) scripts/build_index.py
	$(PY) scripts/build_index.py --leaky

splits:           ## regenere le manifeste de partition v3
	$(PY) scripts/build_splits.py

eval:             ## evaluation v3 sur le test separe -> experiments/out/eval_v3.json
	$(PY) -m experiments.eval_v3 --evaluate-test

retrieval:        ## Recall@4 sur 20 requetes -> experiments/out/retrieval_eval.json
	$(PY) -m experiments.retrieval_eval

demo:             ## interface 5 onglets
	HF_HUB_OFFLINE=1 $(PY) -m streamlit run interface/app.py

test:             ## tests sans GPU, sans Ollama, sans index
	$(PY) -m pytest

.PHONY: setup index splits eval retrieval demo test
