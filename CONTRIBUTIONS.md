# SigmaForge AI - Contributions

Projet réalisé seul par **Oussama Belhane**.

## 1. Périmètre réalisé

| Domaine | Fichiers et travaux |
|---|---|
| Données et protocole | `data/scenarios/`, `data/splits/v3.json`, `scripts/build_dataset.py`, `scripts/import_dataset.py`, `scripts/verify_sources.py`, `scripts/data_splits.py`, `scripts/build_splits.py`, `DATA.md` |
| Recherche et validation | `rag/` (ingestion SigmaHQ, embeddings, index ChromaDB, retrieval hybride, holdout), `validation/` (YAML, schéma, pySigma, sous-ensemble), `contract/` |
| Génération IA | `llm/ollama_client.py`, `llm/spec_generator.py`, `llm/sigma_compiler.py`, `prompts/sigma_v3.py`, `prompts/sigma_v3_yaml.py`, `llm/raw_yaml_generator.py`, `llm/generator.py` |
| Réparation et extension IA | `refinement/counterexample_loop.py`, `refinement/best_of_n.py`, `testing/counterfactual.py`, `experiments/best_of_n_eval.py`, `experiments/model_benchmark.py` |
| Évaluation et preuve | `testing/` (matcher, autopsie, contre-factuels), `metrics/`, `export/`, `experiments/eval_v3.py`, `experiments/retrieval_eval.py`, `runs/`, `docs/screenshots/` |
| Interface | `interface/app.py`, `interface/tabs/draft.py`, `interface/tabs/tests.py`, `interface/tabs/export.py` |
| Tests et documentation | `tests/`, `README.md`, `DATA.md`, `demo_script.md`, `defense_qa.md` |

Le rapport (`Rapport_SigmaForge_AI.pdf`) et la présentation (`Presentation_SigmaForge_AI_v2.html`) sont conservés localement hors dépôt.

## 2. Vérifiabilité

- `python -m pytest -q` : **110 tests verts**.
- `python scripts/build_dataset.py --check` : labels et provenance vérifiés.
- `python scripts/build_splits.py --check` : partition stricte vérifiée.
- `python -m experiments.eval_v3 --evaluate-test` : résultats v3 sur le test séparé.
- `python -m experiments.best_of_n_eval --evaluate-test` : sélection Best-of-N sur le développement.
- `python -m experiments.model_benchmark --evaluate-test` : comparaison des modèles et de la représentation.
- `docs/screenshots/` : captures de l'interface, de la présentation et du rapport.

## 3. Partenaires et licences

Les sources de données tierces sont citées dans `DATA.md` et `NOTICE` :
SigmaHQ (DRL 1.1), OTRF Security-Datasets (MIT), Splunk attack_data
(Apache 2.0), EVTX-to-MITRE-Attack (CC0 1.0). Le code SigmaForge AI est
original.
