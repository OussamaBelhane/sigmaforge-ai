# Démonstration SigmaForge AI (7 minutes)

Scénario de démonstration dédié : `SC04_etendu` (253 événements, 2 attaques,
251 normaux), séparé du développement et du test d'évaluation. Le modèle local
`qwen2.5-coder:3b` est déjà téléchargé (`ollama list`). Sur CPU, précharger le
modèle avec `ollama run qwen2.5-coder:3b "OK"` avant la soutenance et prévoir
1 à 3 minutes par génération ; sur GPU, les appels sont beaucoup plus rapides.

## Préparation (avant la soutenance)

1. Double-cliquer sur `RUN.bat`. La première fois, il installe les dépendances,
   Ollama et le modèle, puis construit l'index. L'application s'ouvre sur
   http://localhost:8501.
2. Vérifier que `ollama list` affiche `qwen2.5-coder:3b` (1,9 Go).
3. Vérifier que le scénario par défaut est `SC04_etendu` et que le bandeau
   Ollama est vert dans la barre latérale.
4. Optionnel : préparer `experiments/out/eval_v3_summary.csv` et
   `experiments/out/eval_v3_scenarios.csv` pour montrer les chiffres du test.
5. Vérifier `pytest -q` : 110 tests verts avant la démonstration.

## Déroulé (7 minutes)

### 0:00 - 0:45 · Problème et pipeline

« Écrire une règle Sigma demande de connaître la technique, les champs Windows
et la syntaxe. Un LLM local peut aider, mais un YAML plausible n'est pas une
règle fiable. SigmaForge AI génère une spécification JSON, la compile en Sigma,
la valide en quatre contrôles, la teste sur le développement, la répare par
contre-exemples, puis la teste une seule fois sur un test séparé. »

### 0:45 - 1:30 · Données et protocole

- 7 208 événements réels, 69 attaques, sources publiques épinglées et vérifiées.
- Partition stricte : 3 565 événements de développement (43 attaques) et 3 643 de
  test (26 attaques) ; hôtes positifs du test retirés du développement.
- Index SigmaHQ : 3 777 règles, les 5 règles cibles sont exclues avant l'index.

### 1:30 - 3:00 · Démonstration de l'interface

1. Onglet **Scénario** : sélectionner `SC04_etendu`, cliquer sur
   « Utiliser ce scénario ». Montrer 2 positifs et 251 négatifs.
2. Onglet **Retrieval** : cliquer sur « Rechercher ». Montrer les 4 règles
   proches et le rappel du garde-fou holdout.
3. Onglet **Brouillon** : cliquer sur « Brouillon Ollama local ».
   Montrer :
   - la réponse brute JSON du modèle ;
   - la spécification structurée `selection` / `filter` ;
   - le YAML compilé ;
   - les quatre drapeaux de validation (YAML, Schéma, pySigma, Sous-ensemble).
4. Onglet **Tests** : cliquer sur « Exécuter les tests ». Montrer TP / FP / TN /
   FN et l'autopsie. La section « Autopsie et contre-factuels (XAI) » trace la
   clause active et propose un contre-factuel réel (`EventID 4720` vers `5158`)
   qui fait basculer la décision. Le brouillon attendu détecte les deux créations
   de compte (`EventID: 4720`) sans fausse alerte.
5. Pour montrer la correction d'un faux positif : revenir dans **Brouillon** et
   cliquer sur **« Démo F5 large »**. Le brouillon large sélectionne
   `Channel: Security` et déclenche donc les 251 événements normaux. Relancer
   **Tests** : 2 attaques trouvées, 251 faux positifs. Cliquer sur
   **« F5 · Réviser (retirer le faux positif) »** : le modèle reçoit trois
   contre-exemples bénins, propose une spécification corrigée (`EventID: 4720`),
   le YAML est recompilé et revalidé, les tests sont relancés et le différentiel
   v1 vers v2 s'affiche. Les faux positifs passent de 251 à 0.
6. Onglet **Export** : cliquer sur « Exporter les preuves ». Montrer les trois
   fichiers écrits et relus : `rule.yml`, `rule.json`, `report.md`.

### 3:00 - 4:45 · Résultats sur le test séparé

Résultats mesurés sur le split de test séparé (26 attaques, 3 617 normaux),
modèle `qwen2.5-coder:3b`, CPU 4 cœurs sans GPU, 5 scénarios :

| Configuration | Règles valides | Attaques trouvées | Fausses alertes | F1 micro |
|---|---:|---:|---:|---:|
| Baseline, copie retrieval | 4/5 | 0/26 | 0 | n/a |
| LLM sans RAG | 3/5 | 16/26 | 0 | 0,762 |
| RAG + LLM sans réparation | 5/5 | 25/26 | 7 | 0,862 |
| RAG + LLM + réparation | 5/5 | 25/26 | 7 | 0,862 |

- 5 règles valides sur 5 avec le pipeline complet ; rappel 0,962, précision 0,781.
- SC01 : 5/5, 1 FP, F1 0,909. SC02 : 5/5, 6 FP, F1 0,625. SC03 : 4/5, 0 FP, F1 0,889.
- SC04 : 5/5, 0 FP, F1 1,000. SC05 : 6/6, 0 FP, F1 1,000.
- La réparation par contre-exemples n'a accepté aucune révision sur ce run : les
  propositions étaient identiques ou faisaient baisser le F1 de développement
  (SC01). L'ablation est donc honnête : sans réparation et avec réparation
  donnent les mêmes scores sur le test ; la boucle a surtout protégé contre une
  dégradation proposée par le modèle.
- Erreurs principales : SC02 a choisi `CommandLine contains "schtasks"` au lieu
  de `/create` (6 faux positifs) ; SC03 a mémorisé trois chemins de registre
  précis (1 faux négatif) ; SC05 a manqué un positif de développement à
  `0x1038` mais aucun positif du test.
- Détail complet et historique des décisions : `experiments/out/eval_v3.json`,
  `experiments/out/eval_v3_summary.csv`, `experiments/out/eval_v3_scenarios.csv`.

### 4:45 - 5:45 · Extensions IA mesurées

- **Best-of-N avec vérificateur** : K=3 candidats, 15/15 valides, même F1 test
  0,862, 22 appels et 510 s contre 9 et 373 s. Résultat négatif honnête sur le
  score ; auto-consistance élevée (désaccord 0 à 4,8 %).
- **Benchmark modèles et représentation** : `qwen2.5-coder:3b` structuré 5/5
  valides, TP 25/26, FP 7, F1 0,862, 201 s ; `qwen2.5:3b` structuré 2/5 valides,
  TP 11/26, FP 0, F1 0,595, 484 s. `llama3.2:3b` sur les cinq scénarios : 3/5
  règles valides (SC01, SC02, SC05), TP 10/26, FP 0, F1 0,556, 781 s ; SC03 et
  SC04 rejetés à la compilation. YAML brut sur SC04 rejeté par le schéma
  (`condition: 1`), JSON compilé valide et parfait sur SC04.
- **Contre-factuels** : `EventID 4720 -> 4690` (SC04), `GrantedAccess
  0x1fffff -> 0x40` (SC05) ; l'onglet Tests affiche la trace et le tableau XAI.
- 110 tests automatiques verts ; captures dans `docs/screenshots/`.

### 5:45 - 7:00 · Limites et conclusion

- 26 positifs au test seulement : métriques descriptives, pas inférentielles.
- Modèle 3B sur CPU : lent et imparfait ; une erreur de forme est bloquée par le
  compilateur, une règle trop large est signalée par les tests et la révision.
- Séparation par hôte, pas par campagne complète ; traces de laboratoire ;
  sous-ensemble Sigma limité (pas d'agrégation ni de corrélation).
- Conclusion : « L'IA propose, la mesure décide. Chaque chiffre est traçable
  dans `experiments/out/eval_v3.json` et chaque décision est journalisée. »

## Pièges à éviter pendant la démo

- Ne pas lancer deux générations en parallèle sur CPU.
- Si Ollama met trop de temps, expliquer que le modèle tourne en local sans GPU
  et montrer les résultats déjà enregistrés dans `experiments/out/eval_v3.json`.
- Ne jamais dire qu'une règle non validée est exécutée : le pipeline refuse le
  test si un des quatre drapeaux est faux.
- Ne pas confondre le scénario de démonstration `SC04_etendu` avec le scénario
  d'évaluation `SC04` : le premier n'entre ni dans le développement ni dans le test.
