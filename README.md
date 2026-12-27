# SigmaForge AI

**La détection qui se prouve.** Solution locale pour les équipes SOC :
générer, valider et exporter des règles Sigma avec leurs preuves, sans envoyer
les journaux dans le cloud. Projet EMSI 5CIRA G3, module IA pour la Cybersécurité.
Réalisé par Oussama Belhane.

## Ce que fait le système

1. **Recherche (F1)** : retrouve les règles SigmaHQ proches d'un scénario, avec un
   garde-fou qui exclut les cinq règles cibles de l'index.
2. **Génération structurée (F2)** : `qwen2.5-coder:3b` local via Ollama produit une
   spécification JSON (`selection` / `filter`), pas du YAML brut.
3. **Compilation déterministe** : `llm/sigma_compiler.py` vérifie les champs et les
   valeurs sur le split de développement puis construit le YAML Sigma.
4. **Validation (F3)** : YAML, schéma Pydantic, pySigma et sous-ensemble supporté.
5. **Tests (F4)** : matrice TP / FP / TN / FN et autopsie des faux positifs sur le
   split de développement.
6. **Réparation par contre-exemples (F5)** : les faux positifs et faux négatifs du
   développement sont renvoyés au modèle pour une nouvelle spécification.
7. **Test final et export (F6)** : la règle figée est évaluée une seule fois sur le
   split de test jamais vu ; les preuves et décisions sont exportées.

Le protocole complet est décrit dans `DATA.md` et dans le rapport fourni hors dépôt.

## Installer et lancer (Windows)

1. Installer Python 3.11.
2. Double-cliquer sur `RUN.bat`. La première fois, il installe les dépendances,
   Ollama et le modèle `qwen2.5-coder:3b`, puis construit l'index des règles. Il
   faut Internet et plusieurs minutes.
3. L'application s'ouvre sur http://localhost:8501. Le scénario de démonstration
   `SC04_etendu` est séparé du développement et du test.

L'antivirus peut bloquer `SC01.json` ou `SC02.json` dans `data/scenarios/` : ces
fichiers contiennent de vraies commandes d'attaque sous forme de texte.

## Vérifier et reproduire

```bash
# Tests automatiques (sans Ollama, sans réseau)
.venv\Scripts\python.exe -m pytest -q

# Vérification des données et du split
.venv\Scripts\python.exe scripts\build_dataset.py --check
.venv\Scripts\python.exe scripts\build_splits.py --check

# Évaluation complète sur le split de test séparé
.venv\Scripts\python.exe -m experiments.eval_v3 --evaluate-test

# Extensions IA : Best-of-N, benchmark modèles/représentation
.venv\Scripts\python.exe -m experiments.best_of_n_eval --evaluate-test
.venv\Scripts\python.exe -m experiments.model_benchmark --evaluate-test
```

Sous Linux/macOS, remplacer `.venv\Scripts\python.exe` par `python3`.

`EVALUER.bat` enchaîne la vérification des données, du split, l'évaluation v3 et
les tests. Les résultats sont écrits dans `experiments/out/eval_v3.json`,
`experiments/out/eval_v3_summary.csv` et `experiments/out/eval_v3_scenarios.csv`.

## Dossiers

| Dossier | Contenu |
|---|---|
| `interface/` | Application Streamlit à cinq onglets |
| `rag/` | Recherche hybride et garde-fou anti-fuite |
| `prompts/`, `llm/` | Prompt structuré v3, client Ollama, compilateur Sigma |
| `refinement/` | Boucle de réparation par contre-exemples |
| `validation/` | Quatre contrôles de validation |
| `testing/`, `metrics/` | Matcher pySigma, autopsie, métriques, runs |
| `export/` | Export YAML / JSON / rapport avec preuves |
| `experiments/` | Évaluation v3, ablations et retrieval |
| `scripts/` | Préparation, partition et vérification des données |
| `data/` | Scénarios, split v3, règles SigmaHQ, holdout |
| `tests/` | Tests automatiques |
| `runs/` | Exports et traces d'exécution |

Données, licences et schéma : `DATA.md` et `NOTICE`.
Répartition des contributions : `CONTRIBUTIONS.md`.
Résultats et limites : rapport fourni hors dépôt (`Rapport_SigmaForge_AI.pdf`).
Démonstration orale : `demo_script.md` et `defense_qa.md`.

## Résultats v3 (test séparé, 26 attaques, 3 617 normaux)

| Configuration | Règles valides | Attaques trouvées | Fausses alertes | F1 micro |
|---|---:|---:|---:|---:|
| Baseline copie retrieval | 4/5 | 0/26 | 0 | n/a |
| LLM sans RAG | 3/5 | 16/26 | 0 | 0,762 |
| RAG + LLM sans réparation | 5/5 | 25/26 | 7 | 0,862 |
| RAG + LLM + réparation | 5/5 | 25/26 | 7 | 0,862 |

Le détail par scénario, les erreurs et l'historique des révisions sont dans
`experiments/out/eval_v3.json` et dans le rapport hors dépôt. La boucle de réparation n'a accepté
aucune révision sur ce run ; les propositions étaient identiques ou moins bonnes
sur le développement.

Captures de vérification de l'interface, de la présentation et du rapport :
`docs/screenshots/` (voir `docs/screenshots/README.md`).

## Extensions IA

- **Best-of-N avec vérificateur** (`refinement/best_of_n.py`) : K=3 candidats,
  compilation et validation, sélection sur le développement par F1, erreurs,
  faux positifs et parcimonie, puis réparation. Sur le test : même F1 0,862 que
  le single-shot, 22 appels et 510 s contre 9 appels et 373 s ; auto-consistance
  élevée (désaccord 0 à 4,8 %).
- **Benchmark modèles** (`experiments/model_benchmark.py`) : `qwen2.5-coder:3b`
  structuré 5/5 règles valides, TP 25/26, FP 7, F1 0,862 ; `qwen2.5:3b`
  structuré 2/5 valides, TP 11/26, FP 0, F1 0,595. `llama3.2:3b` complète les
  cinq scénarios avec 3/5 règles valides (SC01, SC02, SC05), TP 10/26, FP 0,
  F1 0,556, 781 s ; SC03 et SC04 sont rejetés à la compilation. YAML brut sur
  SC04 rejeté par le schéma (`condition: 1`), alors que le JSON compilé est valide.
- **Explicabilité** (`testing/counterfactual.py`) : trace des clauses actives
  et contre-factuels minimaux avec des valeurs réelles (`EventID 4720 -> 4690`,
  `GrantedAccess 0x1fffff -> 0x40`). L'onglet Tests affiche ces explications
  (capture : `docs/screenshots/13_xai_counterfactuals.png`).

Résultats détaillés : `experiments/out/eval_v3.json`,
`experiments/out/best_of_n_eval.json`, `experiments/out/model_benchmark.json`,
`experiments/out/xai_v3.json`.
