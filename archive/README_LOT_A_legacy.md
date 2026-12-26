# Lot A - Connaissance, intégrité et retrieval

Ce document résume le périmètre du Lot A dans le dépôt actuel (pipeline v3).
La documentation complète se trouve dans `README.md` et `DATA.md`.

## Responsabilités

- Ingestion du dépôt SigmaHQ épinglé (`rag/ingest.py`).
- Encodage et index ChromaDB persistant (`rag/embed.py`, `rag/index.py`).
- Recherche hybride par filtre logsource, similarité vectorielle et jeton ATT&CK exact
  (`rag/retriever.py`).
- Garde-fou anti-fuite L1 : les cinq règles cibles sont exclues avant la construction
  de l'index (`rag/holdout.py`, `scripts/build_index.py`).
- Validation des données et partition stricte développement / test
  (`scripts/build_dataset.py`, `scripts/build_splits.py`, `scripts/data_splits.py`).
- Validation YAML et schéma (`validation/yaml_validator.py`,
  `validation/schema_validator.py`).
- Coquille de l'application Streamlit (`interface/app.py`) et branchement des lots
  (`rag/deps.py`).

## Commandes

```bash
python scripts/build_dataset.py --check
python scripts/build_splits.py --check
python scripts/build_index.py
python -m experiments.retrieval_eval
python -m pytest -q
```

L'interface utilise le modèle local `qwen2.5-coder:3b` (Ollama). Les variables
`SIGMAFORGE_OLLAMA_MODEL`, `SIGMAFORGE_OLLAMA_TIMEOUT` et `OLLAMA_HOST` permettent
de les surcharger si nécessaire.
