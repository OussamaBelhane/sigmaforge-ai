# SigmaForge AI - Répartition des contributions

Projet réalisé par **Otman Saadouni**, **Salah-Eddine Kouhail** et **Oussama Belhane**.

## 1. Répartition par membre

| Membre | Rôle principal | Périmètre | Tests |
|---|---|---|---:|
| Otman Saadouni | **Lot A** - Connaissance et intégrité | `rag/` (ingestion, embeddings, index, retrieval, holdout), `validation/` (YAML, schéma, chaîne), `interface/app.py`, `scripts/` de données, `contract/`, tests Lot A | 60 |
| Salah-Eddine Kouhail | **Lot B** - Génération LLM et état de l'art | `llm/` (client Ollama, gabarit), `prompts/`, `refinement/`, `interface/tabs/draft.py`, `experiments/ablation.py`, tests Lot B | 14 |
| Oussama Belhane | **Lot C** - Évaluation et preuve, puis intégration v3 | `testing/` (matcher, conformité, autopsie, contre-factuels), `metrics/`, `export/`, `validation/subset_check.py`, `interface/tabs/tests.py`, tests Lot C, puis pipeline v3 et extensions IA | 36 |

Total : **110 tests verts**.

### Phase d'intégration et refonte v3 (Oussama Belhane)

- Assemblage des trois lots dans un dépôt unique et suppression des bouchons.
- Mise à jour du modèle local par défaut vers `qwen2.5-coder:3b`.
- Partition stricte développement / test : `scripts/data_splits.py`,
  `scripts/build_splits.py`, `data/splits/v3.json`.
- Passage à une sortie LLM structurée JSON : `prompts/sigma_v3.py`,
  `llm/spec_generator.py`, `llm/sigma_compiler.py`.
- Boucle de réparation par contre-exemples sur le développement :
  `refinement/counterexample_loop.py`.
- Évaluation complète sur le test séparé : `experiments/eval_v3.py`.
- Extensions IA : Best-of-N avec vérificateur, benchmark des modèles et de la
  représentation, contre-factuels et auto-consistance.
- Mise à jour de l'interface Streamlit, des tests, du rapport et des documents
  de démonstration.

## 2. Vérifiabilité

- `python -m pytest -q` : **110 tests verts** :
  - Lot A : 60 tests (`test_rag.py`, `test_validation.py`, `test_sigma_subset.py`,
    `test_experiments.py`).
  - Lot B : 14 tests (`test_lot_b.py`).
  - Lot C : 19 tests (`test_lot_c.py`).
  - Intégration v3 et extensions : 17 tests (`test_v3_pipeline.py`, `test_ai_extensions.py`).
- `python scripts/build_dataset.py --check` : labels et provenance vérifiés.
- `python scripts/build_splits.py --check` : partition stricte vérifiée.
- `python -m experiments.eval_v3 --evaluate-test` : résultats v3 sur le test séparé.
- `python -m experiments.best_of_n_eval --evaluate-test` : sélection Best-of-N sur le développement.
- `python -m experiments.model_benchmark --evaluate-test` : comparaison des modèles et de la représentation.
- `git log` : historique des versions et des contributions.

## 3. Partage des fichiers principaux

| Fichier | Propriété |
|---|---|
| `contract/models.py` | Lot A, contrat partagé |
| `interface/app.py`, `interface/tabs/draft.py` | Lots A et B, adaptés à la v3 |
| `interface/tabs/tests.py`, `interface/tabs/export.py` | Lot C, adaptés à la v3 |
| `rag/deps.py` | Lot A, point de branchement B/C |
| `data/scenarios/` | Lot A pour l'extraction, labels vérifiés par le Lot C |
| `data/splits/v3.json` | Intégration v3, généré par `scripts/build_splits.py` |
| `llm/sigma_compiler.py`, `llm/spec_generator.py`, `prompts/sigma_v3.py` | Intégration v3 |
| `refinement/counterexample_loop.py`, `experiments/eval_v3.py` | Intégration v3 |
| `report.md`, `Rapport_SigmaForge_AI.pdf`, `Presentation_SigmaForge_AI_v2.html` | Rédaction et mise à jour par l'équipe, conservés localement hors dépôt |

## 4. Partenaires et licences

Les sources de données tierces sont citées dans `DATA.md` et `NOTICE` :
SigmaHQ (DRL 1.1), OTRF Security-Datasets (MIT), Splunk attack_data
(Apache 2.0), EVTX-to-MITRE-Attack (CC0 1.0). Le code SigmaForge AI est original.
