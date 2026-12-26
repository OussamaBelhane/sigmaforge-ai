# SigmaForge AI

Outil qui écrit et teste des règles de détection Sigma avec une IA locale.
Projet EMSI 5CIRA G3, IA pour la Cybersécurité.
Équipe : Otman Saadouni, Salah-Eddine Kouhail, Oussama Belhane.

## Installer et lancer (Windows)

1. Installer Python 3.11.
2. Double-cliquer sur `RUN.bat`. La première fois, il installe tout (bibliothèques, Ollama, modèle qwen2.5-coder:3b) et construit la base de règles. Il faut Internet et de la patience : plusieurs minutes.
3. L'application s'ouvre sur http://localhost:8501

L'antivirus peut bloquer `SC01.json` ou `SC02.json` dans `data/scenarios/` : ces fichiers contiennent de vraies commandes d'attaque, sous forme de texte.

## Vérifier

- Tests automatiques : `.venv\Scripts\python.exe -m pytest -q`
- Évaluation complète de l'IA : `EVALUER.bat`

## Dossiers

| Dossier | Contenu |
|---|---|
| `interface/` | Application Streamlit, cinq onglets |
| `rag/` | Recherche de règles proches et garde-fou anti-fuite |
| `llm/`, `prompts/` | Génération avec Ollama |
| `validation/` | Les quatre contrôles de la règle |
| `testing/`, `metrics/` | Moteur de test et scores |
| `refinement/`, `export/` | Révision et export des preuves |
| `contract/` | Format de données commun |
| `experiments/` | Baseline, garde-fou, évaluation de l'IA |
| `scripts/` | Préparation et vérification des données |
| `data/` | Scénarios, règles SigmaHQ, requêtes d'évaluation |
| `runs/` | Exports et preuves |
| `tests/` | Tests automatiques |

Données, licences et schéma : `DATA.md` et `NOTICE`. Résultats : `report.md`.
