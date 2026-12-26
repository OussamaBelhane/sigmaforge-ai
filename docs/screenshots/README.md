# Captures de vérification (26 décembre 2026)

Captures prises sur l'application Streamlit réelle (`interface/app.py`), avec
Ollama local et `qwen2.5-coder:3b`, sur le scénario de démonstration `SC04_etendu`.

## Application

| Fichier | Écran vérifié |
|---|---|
| `01_scenario_initial.png` | Onglet Scénario, `SC04_etendu` sélectionné par défaut |
| `02_scenario_ready.png` | Scénario chargé : 2 positifs, 251 négatifs |
| `03_retrieval.png` | Retrieval hybride : 4 règles, garde-fou holdout actif |
| `04_brouillon_top.png` | Brouillon : génération Ollama locale |
| `05_brouillon_json.png` | Réponse JSON brute du LLM et statut de génération |
| `06_brouillon_validation.png` | YAML compilé et quatre contrôles OK |
| `07_tests_ok.png` | Tests du brouillon : TP 2, FP 0, TN 251, FN 0 |
| `08_tests_fp_demo.png` | Démo F5 : brouillon large, 251 faux positifs |
| `09_revision_success.png` | F5 : révision structurée acceptée par contre-exemples |
| `10_revision_diff.png` | Différentiel v1 vers v2 et métriques après révision |
| `11_export_success.png` | Export F6 vérifié : trois fichiers écrits puis relus |
| `12_export_rule.png` | Règle YAML finale exportée |
| `13_xai_counterfactuals.png` | Autopsie XAI : clauses actives, contre-factuel EventID 4720 vers 5158 et métriques |

La capture `08` montre le brouillon large avec TP 2, FP 251, TN 0, FN 0. Après
F5, la règle corrigée obtient TP 2, FP 0, TN 251, FN 0 (captures `09` et `10`).
L'export associé est dans `runs/export_SC04_etendu_20261226T114608/`.

## Documents

- `app_contact_sheet.png` : planche des 13 captures de l'application.
- `presentation_all_slides_contact_sheet.png` : les 20 slides de la présentation.
- `report_all_pages_contact_sheet.png` : les 15 pages du rapport PDF.
