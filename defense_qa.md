# SigmaForge AI - Questions de soutenance

Réponses courtes et vérifiables dans le dépôt, pour la soutenance de 7 minutes.

## 1. Données et protocole

**Pourquoi 7 208 événements et pas un jeu synthétique ?**
Les événements viennent de trois dépôts publics épinglés : OTRF
(`d9d40ef1...`, MIT), Splunk `attack_data` (`5950536c...`, Apache 2.0) et
EVTX-to-MITRE (`47485600...`, CC0). Chaque événement est retrouvé dans sa source
(`data/verification_sources.json`). Un jeu synthétique aurait été plus facile à
rendre parfait, mais n'aurait pas mesuré le bruit réel des journaux Windows.

**Comment les labels sont-ils attribués ?**
Un événement est `malicious` si et seulement si la règle SigmaHQ cible du scénario
le matche ; sinon il est `benign`. Les cinq règles cibles sont dans
`data/holdout_manifest.json`. `scripts/build_dataset.py --check` vérifie chaque
label et `data/annotation_report.json` conserve la justification.

**Pourquoi 8 événements écartés ?**
Lors de l'import v2, huit événements avaient un label automatique trompeur : un
compte `krbtgt` créé par Windows, des parents `cmd.exe` d'une création de tâche,
une charge Metasploit ouvrant LSASS. La liste et la raison sont dans
`data/evenements_ecartes.json`. Aucune exclusion n'a été faite après la partition
v3.

**Quelle est la différence entre développement et test ?**
Le manifeste `data/splits/v3.json` sépare 3 565 événements de développement
(43 positifs) et 3 643 événements de test (26 positifs). Les positifs du test sont
choisis par hôte et les hôtes positifs du test sont entièrement retirés du
développement. Les négatifs du test ne sont jamais utilisés pour le prompt ni
pour la réparation. `scripts/build_splits.py --check` vérifie l'absence de
recouvrement et l'empreinte du manifeste.

**Le test a-t-il servi à régler le prompt ?**
Non. Le prompt, le compilateur et la boucle de réparation sont réglés sur le
développement. `experiments/eval_v3.py` évalue le test après la règle figée ; il
vérifie aussi qu'aucune source d'événement de test n'apparaît dans les prompts
enregistrés.

## 2. Modèle et génération

**Pourquoi `qwen2.5-coder:3b` plutôt que `llama3.2:3b` ?**
Le modèle précédent produisait des erreurs YAML et des règles trop larges.
`qwen2.5-coder:3b` est spécialisé sur le code et les sorties structurées, pour
1,9 Go de disque et un fonctionnement local sur CPU sans GPU. Le modèle n'est pas
parfait, mais le schéma JSON et le compilateur suppriment les erreurs de forme.

**Pourquoi une sortie JSON et un compilateur Python ?**
Le LLM ne doit pas écrire directement le YAML final. Il produit une spécification
`selection` / `filter` validée par Pydantic. Le compilateur
`llm/sigma_compiler.py` vérifie les champs autorisés, l'existence des valeurs dans
le développement, la longueur des valeurs et les champs volatils, puis construit
un YAML propre avec un UUID et des métadonnées imposés.

**Quels sont les quatre contrôles avant tout test ?**
YAML (syntaxe, document unique), schéma (clés, logsource, types), pySigma
(parsing) et sous-ensemble (constructions supportées par notre matcher). Si le
dernier drapeau est faux, aucun score n'est calculé.

**Comment évitez-vous la fuite par le retrieval ?**
Les cinq règles cibles sont retirées avant la construction de l'index ChromaDB
(3 782 règles lues, 3 777 indexées). `scripts/build_index.py` refuse un index
sans exclusion ; l'index `chroma_leaky` n'est créé que sur demande explicite pour
l'ablation. Le manifeste `data/holdout_manifest.json` contient les cinq
identifiants, chemins et empreintes SHA-256.

## 3. Résultats et réparation

**Quelles configurations sont comparées ?**
`retrieval_copy` (copie de la règle la plus proche), `llm_no_rag` (LLM sans
retrieval), `rag_llm_no_repair` (LLM avec retrieval sans réparation) et
`rag_llm_repair` (pipeline complet avec contre-exemples). Toutes sont évaluées sur
le même test jamais vu.

Sur le test séparé (26 attaques, 3 617 normaux) :
- Baseline `retrieval_copy` : 4 règles valides sur 5, 0 attaque trouvée sur 26, 0 fausse alerte, F1 non défini.
- `llm_no_rag` : 3 règles valides sur 5, 16 attaques trouvées sur 26, 0 fausse alerte, F1 micro 0,762, macro-F1 0,600.
- `rag_llm_no_repair` : 5 règles valides sur 5, 25 attaques trouvées sur 26, 7 fausses alertes, précision 0,781, rappel 0,962, F1 micro 0,862, macro-F1 0,885.
- `rag_llm_repair` : mêmes chiffres sur le test que sans réparation (25/26, 7 FP, F1 0,862) ; aucune révision n'a été acceptée, les propositions étant identiques ou moins bonnes sur le développement.

Par scénario (pipeline complet) : SC01 5/5, 1 FP, F1 0,909 ; SC02 5/5, 6 FP, F1 0,625 ; SC03 4/5, 0 FP, F1 0,889 ; SC04 5/5, 0 FP, F1 1,000 ; SC05 6/6, 0 FP, F1 1,000.

**Comment fonctionne la révision F5 ?**
La boucle est dans `refinement/counterexample_loop.py`. Sur le développement, les
faux positifs et faux négatifs sont renvoyés au modèle avec la spécification
courante et les clauses déclenchées. Une révision n'est acceptée que si elle
améliore le F1 de développement, puis le nombre d'erreurs, puis les faux
positifs. Dans l'interface, le bouton F5 lance la même révision sur le scénario de
démonstration et affiche le différentiel v1 vers v2.

**Que se passe-t-il si le modèle propose une règle invalide ?**
La compilation ou la validation échoue, l'erreur est affichée, aucun test n'est
calculé et la règle précédente n'est pas remplacée. Le pipeline peut renvoyer
l'erreur au modèle pour une tentative de correction, mais ne substitue jamais un
gabarit silencieusement.

**Quelles sont les limites principales ?**
26 positifs au test seulement, petit modèle 3B sur CPU, séparation par hôte et
non par campagne complète, label « normal » défini par la règle cible, huit
exclusions d'annotation documentées, périmètre Sigma limité (pas d'agrégation ni
de corrélation) et latence CPU élevée.

## 4. Extensions IA

**Pourquoi Best-of-N ?**
Pour dépasser le prompt unique, le pipeline échantillonne K=3 spécifications
(températures 0,0, 0,5 et 0,8), les compile, les valide et les note sur le
développement. Le vérificateur choisit selon F1, erreurs, faux positifs et
parcimonie, puis la réparation par contre-exemples s'applique. Résultat mesuré :
même F1 test 0,862 que le single-shot, 22 appels et 510 s contre 9 appels et
373 s, aucune révision acceptée. L'auto-consistance montre un désaccord très
faible (0 à 4,8 %). Conclusion honnête : avec ce petit modèle, les candidats
convergent et Best-of-N n'améliore pas le score ; il sert de garde-fou et de
mesure d'incertitude.

**Que montre le benchmark des modèles et de la représentation ?**
Le benchmark compare deux modèles locaux avec la même sortie structurée :
- `qwen2.5-coder:3b` : 5/5 règles valides, 25/26 attaques, 7 faux positifs, F1 0,862, 201 s.
- `qwen2.5:3b` : 2/5 règles valides (SC04, SC05), 11/26 attaques, 0 faux positif, F1 0,595, 484 s ; sur les autres scénarios il invente des valeurs ou dépasse le schéma.
- YAML brut avec le même prompt sur SC04 : `condition: 1` produit par le modèle, règle rejetée par le schéma (`SCHEMA-DETECTION`) après 92 s, alors que le JSON compilé donne une règle valide à 5/5.
- `llama3.2:3b` : 3/5 règles valides (SC01, SC02, SC05), TP 10/26, FP 0, F1 0,556, 781 s ; SC03 et SC04 sont rejetés à la compilation ; détail dans `model_benchmark_llama_full.json`.

**Comment fonctionnent les contre-factuels ?**
`testing/counterfactual.py` identifie les clauses actives avec pySigma et cherche
la modification d'un seul champ, à partir d'une valeur réelle d'un événement de
label opposé, qui inverse la décision. Exemples : SC02 `Image schtasks.exe` vers
`sc.exe` (événement bénin 645), SC04 `EventID 4720` vers `4690` (événement bénin
7), SC05 `GrantedAccess 0x1fffff` vers `0x40` (événement bénin 88). L'onglet
Tests affiche la trace et le tableau des contre-factuels.

## 5. Vérification

```bash
python scripts/build_dataset.py --check
python scripts/build_splits.py --check
python -m pytest -q
python -m experiments.eval_v3 --evaluate-test
```

Résultats et historique complet : `experiments/out/eval_v3.json`,
`experiments/out/eval_v3_summary.csv`, `experiments/out/eval_v3_scenarios.csv`.
