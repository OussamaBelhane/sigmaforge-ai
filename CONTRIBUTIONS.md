# SigmaForge AI — Répartition des contributions

> [!NOTE] Cadre
> Le cahier des charges (p. 22-23) demande la déclaration des contributions individuelles. Le projet est découpé en trois lots correspondant aux trois couches de l'architecture. Chaque fichier du dépôt appartient à un lot unique, identifié dans `manifest.json` et dans le README.

## 1. Répartition par lot

| Membre | Lot | Périmètre | Fichiers livrés | Tests |
|---|---|---|---|---|
| Oussama Belhane | **Lot C** — Évaluation et preuve | `testing/` (matcher, conformité, autopsie), `metrics/` (score, runs), `export/`, `validation/subset_check.py`, `rag/holdout.py`, `interface/tabs/tests.py`, `tests/test_lot_c.py` | 10 fichiers | 18 |
| [nom du coéquipier] | **Lot A** — Connaissance et intégrité | `rag/` (ingest, embed, index, retriever, config), `validation/` (yaml, schema, chain), `experiments/`, `interface/app.py`, `scripts/`, `contract/`, `tests/` Lot A | 20 fichiers | 60 |
| [nom du coéquipier] | **Lot B** — Génération LLM | `llm/` (ollama_client, generator, template_gen), `prompts/`, `refinement/`, `interface/tabs/draft.py`, `experiments/ablation.py`, `tests/test_lot_b.py` | 11 fichiers | 14 |

**Intégration (Oussama Belhane, en plus du Lot C) :** fusion des trois lots dans le dépôt unique, suppression des bouchons `stubs_lot_b/` et `stubs_lot_c/`, branchement via `rag/deps.py`, audit de l'archive Lot B (seuls les fichiers du périmètre B ont été retenus), correction du prompt après les tests réels, nettoyage YAML déterministe dans `llm/generator.py`, bouton F5 Réviser, installation et validation d'Ollama local, tests de bout en bout dans le navigateur, repasse visuelle de l'interface, rédaction du rapport, du script de démo et de ce fichier.

## 2. Vérifiabilité

Chaque affirmation de ce tableau est vérifiable dans le dépôt :

- `git log` / historique des fichiers : chaque fichier appartient à un lot unique.
- `python -m pytest -q` : 93 tests verts, répartis 60 / 19 / 14 par lot.
- `rag/deps.py` : point unique de branchement, `using_stubs()` retourne une liste vide.
- `data/annotation_report.json` : justification de chaque label d'événement.

## 3. Partage des fichiers

| Fichier | Propriété |
|---|---|
| `contract/models.py` | Lot A, figé au J1, validé par les trois lots |
| `interface/app.py` | Lot A (coquille et onglets Scénario/Retrieval) |
| `interface/tabs/draft.py` | Lot B |
| `interface/tabs/tests.py` | Lot C |
| `rag/deps.py` | Lot A (point de branchement B/C) |
| `data/scenarios/` | Lot A (extraction), labels vérifiés par le Lot C |
