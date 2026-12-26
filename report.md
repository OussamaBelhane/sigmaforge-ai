# SigmaForge AI - Rapport expérimental (v3)

**Projet 11 - Génération assistée de règles Sigma par LLM local**
Réalisé par Oussama Belhane - décembre 2026
Encadrant : Pr. Idriss MOUMEN

---

## 1. Introduction

### 1.1 Problème

Une règle Sigma décrit une condition de détection sur des journaux de sécurité.
L'écrire demande de connaître la technique d'attaque, les champs disponibles dans
les journaux et les modificateurs du format Sigma. Un LLM local peut accélérer la
rédaction, mais un YAML plausible n'est pas une règle utile : il peut être invalide,
trop large, trop étroit ou avoir été copié d'une règle de référence.

La question du projet est donc : **un LLM local, guidé par un retrieval de règles
SigmaHQ et par des événements réels, peut-il produire des règles Sigma valides et
mesurablement utiles sur un test jamais vu, sans API cloud ?**

### 1.2 Ce qui a changé en v3

La version précédente du projet évaluait le modèle sur les mêmes scénarios que ceux
montrés dans le prompt et souffrait de sorties YAML invalides. La v3 corrige le
protocole et le cœur technique :

1. **Partition stricte développement / test** : les positifs du test sont choisis
   par hôte, les hôtes positifs du test sont retirés du développement, les négatifs
   du test ne sont jamais utilisés pour le prompt ni pour la réparation.
2. **Sortie structurée** : `qwen2.5-coder:3b` produit une spécification JSON
   (`selection` / `filter`), compilée en YAML Sigma par un compilateur Python
   déterministe. Les champs volatils et les champs d'identité sont contrôlés.
3. **Réparation par contre-exemples** : après génération, la règle est testée sur
   le développement. Les faux positifs et faux négatifs du développement sont
   renvoyés au modèle pour une nouvelle spécification, jusqu'à trois itérations.
4. **Évaluation séparée** : la règle finale n'est testée qu'ensuite sur le split de
   test ; baseline, ablation sans RAG, ablation sans réparation et pipeline complet
   sont comparés sur exactement le même test.
5. **Interface et preuves** : l'application montre la spécification JSON, les quatre
   contrôles, les tests, la révision F5 et l'export.

### 1.3 Contributions

- Jeu de données réel de 7 208 événements (69 attaques, 7 139 normaux) issu de
  sources publiques épinglées (OTRF, Splunk `attack_data`, EVTX-to-MITRE) avec
  labels automatiques vérifiés contre les règles cibles SigmaHQ.
- Partition développement / test reproductible (`data/splits/v3.json`), sans
  recouvrement, avec hôtes positifs séparés.
- Pipeline de génération structurée, validation à quatre drapeaux et réparation
  par contre-exemples.
- Comparaison expérimentale sur test séparé et rapport d'erreurs et de limites.
- Application Streamlit à cinq onglets, export YAML/JSON/rapport, 110 tests
  automatiques et trois extensions IA : Best-of-N avec vérificateur, benchmark
  de modèles et de représentation, contre-factuels et auto-consistance.

---

## 2. Architecture et méthode

### 2.1 Vue d'ensemble

| Couche | Rôle | Modules |
|---|---|---|
| Interface | 5 onglets : Scénario, Retrieval, Brouillon, Tests, Export | `interface/` |
| Connaissance | Index SigmaHQ, retrieval hybride, holdout | `rag/` |
| Génération | JSON structuré Ollama, compilateur Sigma | `prompts/sigma_v3.py`, `llm/spec_generator.py`, `llm/sigma_compiler.py` |
| Validation | YAML, schéma, pySigma, sous-ensemble | `validation/` |
| Test et réparation | Matcher, métriques, contre-exemples | `testing/`, `metrics/`, `refinement/counterexample_loop.py` |
| Preuve | Export et traces | `export/`, `runs/`, `experiments/eval_v3.py` |

Le pipeline est : scénario de développement -> retrieval -> spécification JSON du
LLM -> compilation Sigma déterministe -> validation 4 drapeaux -> test développement
-> réparation éventuelle sur le développement -> test final unique sur le test.

### 2.2 Retrieval et garde-fou

L'index contient 3 777 des 3 782 règles SigmaHQ ingérées. Les cinq règles cibles
sont retirées avant la construction de l'index par `scripts/build_index.py` :
l'index sans garde-fou est refusé par défaut. La recherche combine un filtre de
logsource, une similarité vectorielle (`all-MiniLM-L6-v2`) et un bonus de jeton
ATT&CK exact. Le retrieval ne reçoit que les métadonnées du scénario (technique,
description, logsource), jamais les événements de test.

### 2.3 Génération structurée et compilateur

Le modèle local est `qwen2.5-coder:3b` (3,1 milliards de paramètres, quantification
Q4_K_M, 1,9 Go), servi par Ollama sur `127.0.0.1:11434` à température 0. Le prompt
v3 (`sigma-prompt-v3-structured`) ne demande pas de YAML. Il demande un objet JSON :

```json
{
  "selection": [
    {"field": "TargetImage", "modifier": "endswith", "values": ["lsass.exe"]}
  ],
  "filter": []
}
```

Chaque clause associe un champ, un modificateur (`exact`, `contains`, `startswith`,
`endswith`) et une liste de valeurs. Les clauses de `selection` sont combinées par
ET, les valeurs d'une même clause par OU ; un filtre éventuel est compilé en
`selection and not filter`.

Le prompt contient uniquement le split de développement : un résumé statistique des
champs, cinq exemples malveillants et quatre exemples bénins (dont des négatifs
difficiles), et les métadonnées des règles récupérées. Les champs volatils
(horodatages, GUID, PID, numéros d'enregistrement, hôtes, SID, hashes) et les champs
d'identité pendant la sélection (noms d'utilisateurs, domaines) sont masqués ou
refusés : ils ne généralisent pas d'un hôte à l'autre.

Le compilateur `llm/sigma_compiler.py` vérifie que chaque champ appartient à une
liste stable de champs comportementaux, que chaque valeur existe réellement dans un
événement de développement et que la valeur ne dépasse pas 100 caractères. Il impose
les métadonnées (identifiant UUID déterministe, statut, description, logsource,
tag ATT&CK, niveau). Toute erreur de compilation est renvoyée au modèle pour une
tentative de correction.

### 2.4 Validation à quatre drapeaux

`validation/chain.validate()` vérifie dans l'ordre :

1. **YAML** : syntaxe, document unique, taille, absence d'alias.
2. **Schéma** : clés obligatoires, logsource cohérente, types.
3. **pySigma** : la règle est parsée par pySigma 2.5.
4. **Sous-ensemble** : seules les constructions supportées par notre matcher sont
   acceptées ; les agrégations, corrélations et modificateurs non gérés sont
   refusés avec un code explicite (`SIGMA-AGG`, `SIGMA-CORR`, `SIGMA-B64`, etc.).

Aucun test n'est calculé si le drapeau « sous-ensemble » est faux. Le matcher est
construit sur l'arbre pySigma, pas sur une réimplémentation du parseur YAML.

### 2.5 Réparation par contre-exemples sur le développement

`refinement/counterexample_loop.py` fonctionne uniquement sur le scénario de
développement :

1. génération initiale et validation ;
2. test sur le développement ;
3. si `FP > 0` ou `FN > 0`, le prompt de révision reçoit la spécification courante,
   les métriques de développement, jusqu'à trois événements bénins mal classés avec
   la clause déclenchée, et jusqu'à deux événements malveillants manqués ;
4. le modèle produit une nouvelle spécification, compilée, validée et testée sur le
   développement ;
5. une révision n'est acceptée que si elle améliore l'objectif de développement
   (F1, puis nombre d'erreurs, puis nombre de faux positifs). Sinon la meilleure
   règle est conservée.

Toutes les étapes sont enregistrées dans l'historique (spécification, réponse brute,
YAML, validation, métriques de développement, décision d'acceptation).

### 2.6 Protocole expérimental

Quatre configurations sont comparées sur le même split de test :

- `retrieval_copy` : copie de la règle SigmaHQ la plus proche (baseline sans IA) ;
- `llm_no_rag` : LLM structuré sans règles récupérées, sans réparation ;
- `rag_llm_no_repair` : LLM structuré avec retrieval, sans réparation ;
- `rag_llm_repair` : pipeline complet avec réparation par contre-exemples.

Le test n'est évalué qu'après la production et la réparation de la règle. Une règle
non valide est comptée comme nulle en détection : 0 TP, 0 FP, tous les positifs en FN
et tous les négatifs en TN. Les métriques micro agrègent tous les événements des
cinq scénarios ; la macro-F1 moyenne les F1 par scénario (F1 non défini compté 0).

---

## 3. Données et partition

### 3.1 Sources et licences

| Source | Commit épinglé | Licence | Usage |
|---|---|---|---|
| SigmaHQ/sigma | `5ba74f214919cf937f1f1c37ea0044940913eca0` | DRL 1.1 | 3 782 règles lues, 3 777 indexées |
| OTRF/Security-Datasets | `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` | MIT | Traces réelles OTRF |
| splunk/attack_data | `5950536c6392deaf5332da997ce41c48f4ac4e05` | Apache 2.0 | Traces réelles SC02, SC03, SC04 |
| mdecrevoisier/EVTX-to-MITRE-Attack | `474856008f037ccd42753f02a631b42690195829` | CC0 1.0 | Traces réelles SC04 |

Les 7 208 événements ont été retrouvés dans leur source publique
(`data/verification_sources.json`). Le label est automatique : un événement est
`malicious` si et seulement si la règle SigmaHQ cible le détecte. Huit événements
au label trompeur ont été écartés avant le split, avec leur raison dans
`data/evenements_ecartes.json` (compte `krbtgt` créé par Windows, parents `cmd.exe`
d'une création de tâche, charge Metasploit ouvrant LSASS). Aucune suppression n'a
été faite après le split.

### 3.2 Scénarios et partition développement / test

| Scénario | Technique | Total | Dev (pos) | Test (pos) | Négatifs test |
|---|---|---:|---:|---:|---:|
| SC01 | T1059.001 PowerShell | 200 | 112 (11) | 88 (5) | 83 |
| SC02 | T1053.005 Tâche planifiée | 969 | 582 (8) | 387 (5) | 382 |
| SC03 | T1547.001 Registre Run | 2 013 | 1 208 (8) | 805 (5) | 800 |
| SC04 | T1136.001 Création de compte | 2 013 | 1 208 (8) | 805 (5) | 800 |
| SC05 | T1003.001 Accès LSASS | 2 013 | 455 (8) | 1 558 (6) | 1 552 |
| **Total** | | **7 208** | **3 565 (43)** | **3 643 (26)** | **3 617** |

La partition regroupe les positifs par hôte : les hôtes positifs du test sont
entièrement retirés du développement. Les négatifs du test sont tirés de façon
déterministe (SHA-256) sans recouvrement avec le développement. Le manifeste
`data/splits/v3.json` contient les index, les comptes, les hôtes et les empreintes ;
`scripts/build_splits.py --check` vérifie l'ensemble. `SC04_etendu` (253 événements,
2 attaques) est réservé à la démonstration et n'entre ni dans le développement ni
dans le test.

---

## 4. Résultats expérimentaux

### 4.1 Qualité du retrieval

Sur les 20 requêtes annotées à la main, le retrieval hybride atteint un Recall@4
de 0,80 (16 requêtes sur 20) et un MRR de 0,5167, contre 0,50 et 0,3583 pour le
filtre logsource avec le vecteur sans jeton exact, et 0,35 et 0,3125 pour le
vecteur seul. Les quatre échecs de l'hybride sont Q02, Q03, Q09 et Q18.

### 4.2 Résultats sur le test séparé

Le tableau ci-dessous donne les métriques micro sur les 26 attaques et les
3 617 événements normaux du test. Une règle non valide est comptée comme nulle
en détection (0 TP, 0 FP, tous les positifs en FN, tous les négatifs en TN).

| Configuration | Règles valides | TP | FP | FN | Précision | Rappel | F1 micro | Macro-F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `retrieval_copy` (baseline) | 4/5 | 0 | 0 | 26 | n/a | 0,000 | n/a | 0,000 |
| `llm_no_rag` | 3/5 | 16 | 0 | 10 | 1,000 | 0,615 | 0,762 | 0,600 |
| `rag_llm_no_repair` | 5/5 | 25 | 7 | 1 | 0,781 | 0,962 | 0,862 | 0,885 |
| `rag_llm_repair` | 5/5 | 25 | 7 | 1 | 0,781 | 0,962 | 0,862 | 0,885 |

Le pipeline complet valide les cinq règles et détecte 25 des 26 attaques du test
pour 7 faux positifs, soit une précision de 0,781, un rappel de 0,962 et un F1
micro de 0,862 (macro-F1 de 0,885). La baseline de copie de la règle la plus
proche ne détecte aucune attaque. Le LLM sans RAG valide trois règles sur cinq
(SC02 et SC03 sont rejetées à la compilation) et détecte 16 attaques sur 26 sans
faux positif.

### 4.3 Détail par scénario (pipeline complet)

| Scénario | Contrôles | TP / positifs test | FP | FN | Précision | Rappel | F1 | Temps |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| SC01 T1059.001 | 4/4 | 5/5 | 1 | 0 | 0,833 | 1,000 | 0,909 | 70 s |
| SC02 T1053.005 | 4/4 | 5/5 | 6 | 0 | 0,455 | 1,000 | 0,625 | 77 s |
| SC03 T1547.001 | 4/4 | 4/5 | 0 | 1 | 1,000 | 0,800 | 0,889 | 121 s |
| SC04 T1136.001 | 4/4 | 5/5 | 0 | 0 | 1,000 | 1,000 | 1,000 | 29 s |
| SC05 T1003.001 | 4/4 | 6/6 | 0 | 0 | 1,000 | 1,000 | 1,000 | 76 s |
| **Total** | **5/5** | **25/26** | **7** | **1** | **0,781** | **0,962** | **0,862** | **373 s** |

Les temps sont ceux du pipeline complet sur la machine de développement (CPU
4 cœurs, 16 Go, sans GPU, Python 3.14, Ollama avec qwen2.5-coder:3b), index
déjà construit. Les neuf appels LLM du pipeline complet totalisent 373 secondes ;
les huit appels de `llm_no_rag` totalisent 483 secondes ; l'évaluation complète
des quatre configurations prend environ 14 minutes sur cette machine.

### 4.4 Développement, réparation et ablation

| Scénario | Dev initial | Révision | Dev final | Test final |
|---|---|---|---|---:|
| SC01 | TP 11, FP 3, FN 0, F1 0,880 | rejetée (candidat 6 TP, 0 FP, 5 FN) | identique | F1 0,909 |
| SC02 | TP 8, FP 2, FN 0, F1 0,889 | rejetée (candidat identique) | identique | F1 0,625 |
| SC03 | TP 4, FP 0, FN 4, F1 0,667 | rejetée (candidat identique) | identique | F1 0,889 |
| SC04 | TP 8, FP 0, FN 0, F1 1,000 | non nécessaire | identique | F1 1,000 |
| SC05 | TP 7, FP 0, FN 1, F1 0,933 | rejetée (candidat identique) | identique | F1 1,000 |

Sur le développement, le pipeline complet atteint TP 38, FP 5, FN 5 et un F1
micro de 0,884 (même valeur sans réparation). Aucune révision n'a été acceptée :
SC02, SC03 et SC05 ont proposé une spécification identique ou équivalente, et
SC01 a proposé une règle plus stricte qui faisait chuter le rappel de 11 à 6
attaques sur le développement. Le garde-fou a donc conservé la meilleure règle,
ce qui explique l'égalité entre `rag_llm_no_repair` et `rag_llm_repair` sur le
test. L'ablation est honnête : sur ce jeu et avec ce modèle 3B, la boucle de
réparation n'améliore pas le test ; elle protège en revanche contre une
dégradation proposée par le modèle.

### 4.5 Analyse des erreurs

- **SC02, 6 faux positifs sur le test.** La règle a retenu
  `Image|endswith: schtasks.exe` et `CommandLine|contains: schtasks` au lieu du
  jeton discriminant `/create`. Le modèle a répété la même spécification lors de
  la révision ; le garde-fou l'a rejetée. C'est l'erreur principale du système.
- **SC01, 1 faux positif sur le test.** La règle est trop large sur les processus
  `cmd.exe` et `powershell.exe` ; le candidat de révision supprimait aussi des
  vrais positifs et a été rejeté. Le LLM sans RAG a obtenu un F1 de 1,00 sur ce
  scénario, ce qui montre que le retrieval n'aide pas toujours.
- **SC03, 1 faux négatif sur le test (et 4 sur le développement).** Le modèle a
  choisi des chemins de registre très précis et une condition sur `Image`, au lieu
  de retenir le motif général `CurrentVersion\Run`. La révision a proposé la même
  règle tronquée sans amélioration.
- **SC05, résultat parfait sur le test mais 1 faux négatif en développement.**
  La règle retient `TargetImage|endswith: lsass.exe` et deux valeurs de
  `GrantedAccess` (`0x1438`, `0x1fffff`) ; elle manque un positif de
  développement à `0x1038`. Le test ne contient pas ce cas et obtient 6/6. Ce
  résultat illustre la limite d'un test de 6 positifs : un succès sur le test ne
  garantit pas la couverture de toutes les variantes.
- **LLM sans RAG, échecs de compilation.** SC02 et SC03 sont rejetées par le
  compilateur parce que le modèle invente des valeurs non contiguës
  (`schtasks /create /tn`, `RunCurrentVersion`) absentes des événements de
  développement. Le compilateur joue son rôle de garde-fou ; le modèle sans
  contexte de retrieval produit davantage de valeurs inexactes.
- **Contraintes de schéma.** Le schéma JSON n'est pas toujours respecté par le
  petit modèle : sur SC01 sans RAG, une première réponse dépasse la limite de
  trois valeurs par clause et est rejetée par Pydantic, puis une seconde réponse
  valide est acceptée.


### 4.6 Extension IA : génération Best-of-N avec vérificateur

Pour dépasser la génération en un seul appel, `refinement/best_of_n.py` échantillonne
**K = 3 candidats** par scénario avec des températures `0.0, 0.5, 0.8`. Chaque
candidat est compilé et validé ; une erreur de schéma ou de compilation déclenche
un unique nouvel essai avec retour d'erreur. Les candidats valides sont notés
**uniquement sur le développement**, puis le vérificateur choisit le meilleur
selon F1, nombre d'erreurs, faux positifs et parcimonie (nombre de clauses et de
valeurs). La règle sélectionnée passe ensuite dans la boucle de réparation par
contre-exemples, puis le test final est évalué une seule fois.

| Scénario | F1 test single-shot | F1 test Best-of-N | Candidats valides | Règles distinctes | Désaccord | Appels |
|---|---:|---:|---:|---:|---:|---:|
| SC01 | 0,909 | 0,909 | 3 | 3 | 0,0476 | 4 |
| SC02 | 0,625 | 0,625 | 3 | 2 | 0,0000 | 6 |
| SC03 | 0,889 | 0,889 | 3 | 3 | 0,0006 | 5 |
| SC04 | 1,000 | 1,000 | 3 | 1 | 0,0000 | 3 |
| SC05 | 1,000 | 1,000 | 3 | 2 | 0,0000 | 4 |
| **Total** | **0,862** | **0,862** | **15/15** | | | **22** |

Sur le développement, Best-of-N atteint le même F1 micro que le single-shot
(0,884) et sélectionne un candidat équivalent sur le test (TP 25, FP 7, FN 1,
F1 0,862). Aucune révision n'a été acceptée. Le coût passe de 373 secondes et
9 appels à 510 secondes et 22 appels. Le résultat est honnête : sur ce petit
modèle et ce prompt, l'échantillonnage à température contrôlée produit peu de
diversité utile, et les candidats convergent vers les mêmes décisions. Best-of-N
sert ici de garde-fou et de mesure d'incertitude, pas d'amélioration de score.

### 4.7 Extension IA : benchmark des modèles et de la représentation

Le benchmark compare deux modèles locaux de 3 milliards de paramètres avec la même
sortie JSON structurée et le même compilateur, ainsi qu'une ablation de
représentation sur le cas SC04. Une exécution partielle de `llama3.2:3b` est
aussi reportée dans le tableau.

| Configuration | Modèle | Règles valides | TP | FP | Précision | Rappel | F1 micro | Macro-F1 | Temps |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| JSON structuré + compilateur | qwen2.5-coder:3b | 5/5 | 25/26 | 7 | 0,781 | 0,962 | 0,862 | 0,885 | 201 s |
| JSON structuré + compilateur | qwen2.5:3b | 2/5 | 11/26 | 0 | 1,000 | 0,423 | 0,595 | 0,400 | 484 s |
| JSON structuré + compilateur | llama3.2:3b (partiel)* | 2/2* | 4/10 | 0 | 1,000 | 0,400 | 0,571 | 0,444 | 358 s |

Le modèle spécialisé code `qwen2.5-coder:3b` respecte le schéma sur les cinq
scénarios et atteint le meilleur F1 (0,862). Le modèle général `qwen2.5:3b`
n'est valide que sur SC04 et SC05 (2/5) : sur SC01 et SC03 il invente des
valeurs absentes du développement (`base64`, chemins de registre tronqués), et
sur SC02 il produit plus de trois valeurs par clause, rejetées par le schéma.
Quand il est valide, il obtient une précision de 1,000 mais un rappel de 0,423,
pour un temps CPU plus long (484 s contre 201 s). La spécialisation code et le
respect du format comptent donc autant que la taille du modèle.

**Ablation de représentation (cas SC04).** Avec le même prompt, les mêmes
exemples de développement, le même retrieval et le même modèle
`qwen2.5-coder:3b`, le YAML brut sans compilateur a produit une règle dont la
condition était `condition: 1` au lieu de `condition: selection`. La validation
a rejeté la règle (`SCHEMA-DETECTION`) après 92 secondes. Le JSON structuré de
la même configuration produit une règle valide et parfaite sur SC04 (5/5,
0 faux positif). Le compilateur déterministe n'est donc pas cosmétique : il
transforme une sortie de modèle faillible en YAML exploitable.

**Note sur Llama 3.2 3B.** Une exécution structurée a été lancée sur
`llama3.2:3b` : SC01 et SC02 ont été terminés (2/2 valides, TP 4 sur 10,
0 faux positif, F1 partiel 0,571) avant arrêt pour latence CPU excessive
(358 s pour deux scénarios). La ligne étoilée est donc un résultat partiel sur
deux scénarios seulement, pas une comparaison complète sur les cinq ; le détail
est dans `experiments/out/model_benchmark_llama_partial.json`.

### 4.8 Extension IA : explication par contre-factuels et auto-consistance

`testing/counterfactual.py` produit deux niveaux d'explication pour une règle et
un événement :

1. **Trace de décision** : clauses exactes qui déclenchent (via pySigma) ;
2. **Contre-factuel minimal** : une modification d'un seul champ, utilisant une
   valeur réelle observée dans un événement de la classe opposée, qui inverse la
   décision de la règle.

Exemples produits sur les règles finales (`experiments/out/xai_v3.json`) :

| Scénario | Sens | Modification minimale | Source de la valeur |
|---|---|---|---|
| SC02 | détecté vers bénin | `Image` : `schtasks.exe` vers `sc.exe` | événement bénin 645 |
| SC04 | détecté vers bénin | `EventID` : `4720` vers `4690` | événement bénin 7 |
| SC05 | détecté vers bénin | `GrantedAccess` : `0x1fffff` vers `0x40` | événement bénin 88 |

L'onglet Tests de l'interface affiche la clause active et le tableau des
contre-factuels pour le premier événement détecté ou le premier faux positif.
La seconde mesure d'incertitude est l'**auto-consistance** entre les K candidats
Best-of-N : accord moyen par paires sur les décisions de développement. Le
désaccord reste faible (0 à 4,8 %), avec un écart de F1 de développement allant
jusqu'à 0,17 sur SC01 et 0,12 sur SC03. Les candidats sont donc globalement
stables, mais leur qualité varie encore selon l'échantillon.

---

## 5. Limites et menaces sur la validité

1. **Taille du test** : 26 attaques positives au test, réparties en 5, 5, 5, 5 et
   6 par scénario. Une variation d'une attaque déplace le rappel de 17 à 20 points
   sur un scénario. Les métriques restent descriptives, pas des estimations
   inférentielles.
2. **Petit modèle local** : `qwen2.5-coder:3b` sur CPU est lent et limité. Les
   réponses sont contraintes par un schéma JSON et un compilateur, mais le choix
   des champs et des valeurs reste celui du modèle.
3. **Partition par hôte, pas par campagne complète** : les hôtes positifs du test
   sont séparés du développement, mais les négatifs du test partagent parfois des
   hôtes avec le développement. Les négatifs ne servent jamais au prompt, mais une
   séparation par campagne serait plus forte.
4. **Label « normal »** : un événement est bénin s'il n'est pas détecté par la règle
   cible, ce qui ne garantit pas qu'il soit inoffensif dans une autre étape de la
   campagne. Les traces sont des traces de laboratoire.
5. **Huit exclusions avant split** : elles corrigent des labels manifestement
   trompeurs et sont documentées, mais elles constituent une décision d'annotation
   à expliciter au jury. Aucune exclusion n'a été ajoutée après l'évaluation.
6. **Sous-ensemble Sigma** : les agrégations, corrélations et modificateurs
   d'encodage ne sont pas supportés par le matcher ; une règle qui en aurait besoin
   est refusée, ce qui limite le périmètre.
7. **Latence CPU** : le modèle 3B sans GPU prend plusieurs minutes par appel ; la
   démonstration doit se limiter au scénario de démonstration préparé et à une
   génération à la fois.

---

## 6. Conclusion

La v3 transforme SigmaForge AI en système expérimental traçable : le LLM ne produit
plus du YAML libre mais une spécification JSON vérifiée, les exemples et la
réparation viennent exclusivement du développement, et le test final n'est touché
qu'après la règle figée. Trois extensions IA complètent le dispositif : Best-of-N
avec vérificateur, benchmark de modèles et de représentation, et explication par
contre-factuels avec mesure d'auto-consistance. Les résultats mesurés sont présentés ci-dessus avec leurs
limites ; la comparaison montre ce qu'apportent le retrieval et la réparation par
contre-exemples sur un test séparé. Les priorités suivantes sont un modèle local
plus grand sur GPU, davantage de positifs réels par scénario et une séparation par
campagne complète.

---

## Annexe A - Traçabilité des exigences

| ID | Exigence | Preuve dans le dépôt |
|---|---|---|
| REQ-01 | Cinq techniques ATT&CK justifiées | `data/scenarios/SC01.json` à `SC05.json`, section 3.2 |
| REQ-02 | Cinq scénarios annotés positifs/négatifs | `data/annotation_report.json`, 7 208 événements |
| REQ-03 | Baseline et approche IA comparées | `experiments/out/eval_v3.json`, section 4 |
| REQ-04 | Évaluation sur données tenues à l'écart | `data/splits/v3.json`, `scripts/build_splits.py --check` |
| REQ-05 | Six fonctionnalités obligatoires | interface 5 onglets, tests, section 2 |
| REQ-06 | Aucune sortie LLM exécutée sans validation | `validation/chain.py`, 4 drapeaux, section 2.4 |
| REQ-07 | L'IA générative cite ses preuves | `evidence[]` dans `export/writer.py` et l'enveloppe exportée |
| REQ-08 | Précision, rappel, faux positifs, taux de correction | `metrics/compute.py`, `experiments/out/eval_v3*.csv` |
| REQ-09 | Rapport expérimental 8 à 12 pages hors annexes | ce rapport |
| REQ-10 | Démonstration de 7 minutes | `demo_script.md`, scénario `SC04_etendu` |
| REQ-11 | Produit exécutable par le jury | `RUN.bat`, `LANCER.bat`, `EVALUER.bat`, README |
| REQ-12 | Preuves de test et décisions tracées | `runs/`, `experiments/out/eval_v3.json` (historique) |
| REQ-13 | Source, licence, schéma, partition, scripts | `DATA.md`, `NOTICE`, `config.yaml`, `scripts/` |
| REQ-14 | Répartition des contributions | `CONTRIBUTIONS.md` |
| REQ-15 | Questions individuelles | `defense_qa.md` |

## Annexe B - Commandes et artefacts

```bash
python scripts/build_dataset.py --check
python scripts/build_splits.py --check
python scripts/build_index.py
python -m experiments.eval_v3 --evaluate-test
python -m pytest -q
```

- Données et split : `data/scenarios/`, `data/splits/v3.json`, `DATA.md`.
- Résultats : `experiments/out/eval_v3.json`, `eval_v3_summary.csv`,
  `eval_v3_scenarios.csv`.
- Code : `rag/`, `llm/`, `prompts/`, `validation/`, `refinement/`, `testing/`,
  `metrics/`, `export/`, `interface/`, `scripts/`.
- Tests : 110 tests dans `tests/`, sans Ollama ni réseau.
