# SigmaForge AI - Répartition des contributions

> [!NOTE] Cadre
> Le cahier des charges (p. 22-23) demande la déclaration des contributions
> individuelles. Le projet est découpé en trois lots correspondant aux trois couches
> de l'architecture, puis en une phase d'intégration et de refonte v3.

## 1. Répartition par membre

| Membre | Rôle principal | Périmètre | Tests |
|---|---|---|---:|
| Otman Saadouni | **Lot A** - Connaissance et intégrité | `rag/` (ingest, embed, index, retriever, config, holdout), `validation/` (yaml, schema, chain), `interface/app.py`, `scripts/` de données, `contract/`, tests Lot A | 60 |
| Salah-Eddine Kouhail | **Lot B** - Génération LLM et état de l'art | `llm/` (client Ollama, gabarit), `prompts/`, `refinement/`, `interface/tabs/draft.py`, `experiments/ablation.py`, tests Lot B | 14 |
| Oussama Belhane | **Lot C** - Évaluation et preuve, puis intégration v3 | `testing/` (matcher, conformité, autopsie), `metrics/` (score, runs), `export/`, `validation/subset_check.py`, `rag/holdout.py`, `interface/tabs/tests.py`, tests Lot C, puis pipeline v3 et intégration | 19 + 9 |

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
- Mise à jour de l'interface Streamlit (brouillon structuré, F5 structuré),
  des tests, du rapport et des documents de démonstration.

## 2. Vérifiabilité

Chaque affirmation est vérifiable dans le dépôt :

- `git log` : historique des fichiers et des versions.
- `python -m pytest -q` : **102 tests verts** répartis ainsi :
  - Lot A : 60 tests (`test_rag.py`, `test_validation.py`, `test_sigma_subset.py`,
    `test_experiments.py`).
  - Lot B : 14 tests (`test_lot_b.py`).
  - Lot C : 19 tests (`test_lot_c.py`).
  - Intégration v3 : 9 tests (`test_v3_pipeline.py`).
- `rag/deps.py` : point unique de branchement, `using_stubs()` retourne une liste vide.
- `data/splits/v3.json` : index de développement et de test, sans recouvrement,
  vérifié par `scripts/build_splits.py --check`.
- `data/annotation_report.json` : justification de chaque label d'événement.

## 3. Partage des fichiers principaux

| Fichier | Propriété |
|---|---|
| `contract/models.py` | Lot A, figé au J1, validé par les trois lots |
| `interface/app.py`, `interface/tabs/draft.py` | Lot A et Lot B, adaptés à la v3 |
| `interface/tabs/tests.py`, `interface/tabs/export.py` | Lot C, adaptés à la v3 |
| `rag/deps.py` | Lot A, point de branchement B/C |
| `data/scenarios/` | Lot A pour l'extraction, labels vérifiés par le Lot C |
| `data/splits/v3.json` | Intégration v3, généré par `scripts/build_splits.py` |
| `llm/sigma_compiler.py`, `llm/spec_generator.py`, `prompts/sigma_v3.py` | Intégration v3 |
| `refinement/counterexample_loop.py`, `experiments/eval_v3.py` | Intégration v3 |
| `report.md`, `Rapport_SigmaForge_AI.pdf`, `Presentation_SigmaForge_AI_v2.html` | Rédaction et mise à jour par l'équipe |
