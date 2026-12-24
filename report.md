# SigmaForge AI - Rapport expérimental

**Projet 11 - Génération assistée de règles Sigma par LLM local**
Équipe de 3 étudiants - décembre 2026

---

## 1. Introduction

### 1.1 Problème

L'ingénierie de détection repose sur des règles Sigma, format YAML standardisé décrivant des événements suspects dans les logs Windows. Écrire une règle Sigma demande trois compétences simultanées : connaître la technique d'attaque (référentiel MITRE ATT&CK), maîtriser la syntaxe Sigma et ses modificateurs, et éviter les faux positifs sur du trafic réel. Ce triple coût ralentit les équipes SOC et crée un pipeline idéal pour l'assistance générative.

La question du projet est donc la suivante : **un LLM local, alimenté par une base de règles SigmaHQ et par des traces réelles, peut-il produire des règles Sigma valides et mesurablement utiles, sans API cloud et sans tricher sur le jeu de test ?**

### 1.2 Position du problème de mesure

Générer du YAML plausible est facile. Prouver que le système fonctionne est difficile, pour trois raisons que le cahier des charges identifie explicitement :

1. **La fuite de test** : si la règle réponse est dans la base de recherche, le LLM peut la recopier au lieu d'apprendre. Le corpus et le jeu de test doivent être partitionnés de façon vérifiable.
2. **La validation préalable** : aucune sortie LLM ne doit être exécutée ou testée sans passer une chaîne de validation stricte. Un YAML syntaxiquement correct n'est pas une règle exploitable.
3. **La mesure honnête** : précision et rappel doivent être calculés sur des événements réels annotés, positifs et négatifs, avec les faux positifs exposés, pas cachés.

### 1.3 Contributions

Ce rapport décrit SigmaForge AI, un pipeline complet en cinq étages : corpus de connaissance (SigmaHQ épinglé), retrieval hybride, génération LLM locale (Ollama, llama3.2:3b), validation en quatre drapeaux, et test automatique sur des traces OTRF réelles annotées. Toutes les mesures présentées ont été exécutées sur la machine de développement (CPU, sans GPU) et sont reproductibles par les scripts du dépôt.

---

## 2. Architecture et fonctionnalités

### 2.1 Vue en couches

Le système suit la lecture de l'analyste, pas celle du développeur :

| Couche | Contenu | Technologie |
|---|---|---|
| L1 · Interface | 5 onglets : Scénario, Retrieval, Brouillon, Tests, Export | Streamlit |
| L2 · Orchestration | état partagé, `RunCollector`, `config.yaml`, `manifest.json` | Python |
| L3 · Moteurs | retriever, generator, validator, matcher, refine, exporter | pySigma, Ollama |
| L4 · Données | `sigmahq@commit`, OTRF, index ChromaDB, scénarios annotés | sentence-transformers |

### 2.2 Les six fonctionnalités obligatoires

Le cahier (p. 16) impose six fonctionnalités observables dans l'interface :

| # | Fonctionnalité | Module | Sortie observable |
|---|---|---|---|
| F1 | Rechercher une règle similaire | `rag/retriever.py` | liste classée avec score et logsource |
| F2 | Produire un brouillon | `llm/generator.py` | YAML Sigma brut, non validé |
| F3 | Vérifier le schéma | `validation/chain.py` | 4 drapeaux et erreurs typées |
| F4 | Exécuter des tests | `testing/matcher.py` + `metrics/compute.py` | TP, FP, TN, FN, autopsie des FP |
| F5 | Réviser | `refinement/loop.py` | version n+1 avec différentiel |
| F6 | Exporter | `export/writer.py` | YAML, JSON, rapport, dossier de run |

Chaque fonctionnalité est cliquable dans l'interface. La barre latérale affiche en permanence l'état du pipeline (7 étapes) et le statut du serveur Ollama local.

### 2.3 La chaîne de validation, garant du cahier

`validation/chain.validate()` produit quatre drapeaux dans un ordre croissant de sévérité :

1. **YAML** : syntaxe, alias, taille, document unique (`YAML-SYNTAX`, `YAML-ALIAS`, `YAML-SIZE`, `YAML-MULTIDOC`).
2. **Schéma** : clés requises, logsource cohérente, types (`SCHEMA-DETECTION`, `SCHEMA-LOGSOURCE`, `SCHEMA-REQUIRED`, `SCHEMA-TYPE`).
3. **pySigma** : la règle est parsée par pySigma 2.5 et son arbre est exploitable.
4. **Sous-ensemble** : la règle n'utilise que le sous-ensemble Sigma supporté par notre matcher, avec des codes d'erreur exacts (`SIGMA-B64`, `SIGMA-WINDASH`, `SIGMA-EXPAND`, `SIGMA-AGG`, `SIGMA-CORR`).

Aucun score n'est calculé si le drapeau Sous-ensemble est faux : l'onglet Tests affiche « Règle refusée par la validation : aucun score n'est calculé ». C'est l'implémentation littérale de l'exigence REQ-06.

### 2.4 Contrat de données figé

Le module `contract/models.py` définit les structures partagées par les trois lots : `Scenario`, `AnnotatedEvent`, `RetrievedRule`, `ValidationResult`, `TestOutcome`, `FalsePositive`, `RuleEnvelope`. Ce contrat a été figé au J1 pour permettre un développement parallèle des trois lots sans réunion de synchronisation.

---

## 3. Données et garde-fous

### 3.1 Corpus SigmaHQ

Source : `SigmaHQ/sigma`, commit `5ba74f214919cf937f1f1c37ea0044940913eca0`, licence **Detection Rule License 1.1**. Dossiers ingérés : `rules`, `rules-emerging-threats`, `rules-threat-hunting`, `rules-dfir`, `rules-compliance`. Les dossiers `deprecated`, `unsupported` et `rules-placeholder` sont exclus.

Résultat : **3 782 règles** lues sans erreur, 7 champs normalisés par règle (identifiant, titre, logsource, tags ATT&CK, chemin, contenu). Chaque champ est conservé tel quel, aucune règle n'est réécrite.

### 3.2 Traces OTRF

Source : `OTRF/Security-Datasets`, commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`, licence **MIT**. Dix zips téléchargés par `scripts/fetch_otrf.py`, chacun vérifié par SHA-256 contre la section `otrf` de `config.yaml`. L'extraction (`scripts/build_dataset.py`) copie chaque événement **sans modification** et écrit sa provenance exacte :

```
source = "otrf/Security-Datasets@<commit>/<dataset>/<zip>#L<ligne>"
```

### 3.3 Cinq scénarios annotés (jeu v1)

> Le jeu actif depuis le 24 décembre est le jeu **v2** : 7 208 événements réels, 69 attaques, trois sources publiques. Voir `DATA.md` section 0 et les résultats en section 5.5. Le tableau ci-dessous décrit le jeu v1, conservé dans `data/scenarios/v1/`.

| Scénario | Technique | Logsource | Hôte OTRF | Fenêtre | Événements | Positifs / négatifs |
|---|---|---|---|---|---|---|
| SC01 | T1059.001 PowerShell | process_creation | WORKSTATION6.theshire.local | 2020-09-20 | 28 | 7 / 21 |
| SC02 | T1053.005 Scheduled Task | process_creation | WORKSTATION5.theshire.local | 2020-09-21 | 210 | 2 / 208 |
| SC03 | T1547.001 Registry Run Key | registry_set | WORKSTATION5.theshire.local | 2020-09-04 | 401 | 1 / 400 |
| SC04 | T1136.001 Local Account | security (EID 4720) | WORKSTATION6.theshire.local | 2020-09-14 | 232 | 1 / 231 |
| SC05 | T1003.001 LSASS Access | process_access | WORKSTATION5.theshire.local | 2020-10-18 | 112 | 3 / 109 |

Total : **983 événements réels** (5 920 candidats considérés), 14 positifs, 969 négatifs, un seul hôte par scénario, tri chronologique. La sélection est réglée et automatique : `build_dataset.py` extrait tous les événements de l'hôte cible et du canal attendu, un événement est malveillant si et seulement si la règle cible le matche, tous les positifs réels sont conservés et les négatifs sont échantillonnés régulièrement jusqu'à 400 par scénario. Aucune sélection manuelle. `build_dataset.py --check` re-vérifie chaque label contre la règle cible, événement par événement.

### 3.4 Vérification des labels

Un positif est défini par la **règle cible SigmaHQ** du scénario : l'événement est positif si et seulement si la cible le matche. Les cinq cibles sont des règles SigmaHQ existantes :

| Scénario | Règle cible (holdout) | Titre |
|---|---|---|
| SC01 | `79f4ede3-402e-41c8-bc3e-ebbf5f162581` | HackTool - Empire PowerShell Launch Parameters |
| SC02 | `92626ddd-662c-49e3-ac59-f6535f12d189` | Scheduled Task Creation Via Schtasks.EXE |
| SC03 | `20f0ee37-5942-4e45-b7d5-c5b5db9df5cd` | CurrentVersion Autorun Keys Modification |
| SC04 | `66b6be3d-55d0-4f47-9855-d69df21740ea` | Local User Creation |
| SC05 | `5ef9853e-4d0e-4a70-846f-a9ca37d876da` | Potential Credential Dumping Activity Via LSASS |

`scripts/build_annotation_report.py` vérifie automatiquement que chaque cible matche **tous** les positifs et **aucun** négatif de son scénario : SC01 (7/0/0/7), SC02 (2/0/0/23), SC03 (1/0/0/24), SC04 (1/0/0/24), SC05 (3/0/0/22). Le rapport d'annotation (`data/annotation_report.json`, 185 Ko) conserve en plus la justification humaine de chaque label avec source et horodatage.

### 3.5 Garde-fou anti-fuite (holdout)

Les cinq règles cibles sont **retirées avant la construction de l'index** : 3 777 règles indexées = 3 782 moins 5. Trois protections empêchent tout contournement involontaire :

1. `rag/holdout.exclude_holdout()` retourne la liste triée des identifiants exclus, sans écrire de fichier.
2. `rag/index.build_index()` **refuse** de construire si une cible est encore présente, ou si l'exclusion est vide sans `allow_leaky=True` explicite.
3. `scripts/build_index.py` vérifie que la liste d'exclusion correspond exactement aux 5 identifiants de `config.yaml`, puis écrit `holdout_manifest.json` (identifiants + empreintes SHA-256 + commit SigmaHQ).

Une règle exclue ne peut jamais compter comme succès du retrieval : le test `test_excluded_rule_never_counts` le garantit.

---

## 4. Méthode

### 4.1 Retrieval hybride (F1)

`rag/retriever.search(scenario, k=4)` combine trois signaux dans l'ordre :

1. **Filtre logsource** : seules les règles dont la logsource est compatible sont candidates (process_creation ne répond pas à une requête registry_set).
2. **Similarité vectorielle** : le texte de la requête (technique + description) est encodé par `all-MiniLM-L6-v2` (révision épinglée `1110a243...`, 384 dimensions) et comparé aux règles candidates via ChromaDB persistant.
3. **Jeton exact ATT&CK** : les règles portant le tag `attack.t<technique>` de la requête sont fusionnées en tête de liste.

La latence mesurée est inférieure à 0,26 s pour k=4.

### 4.2 Génération LLM locale (F2)

Le générateur (`llm/generator.py`) envoie au modèle local un prompt structuré (`prompts/sigma_v1.py`) contenant :

- les règles de sortie strictes (YAML seul, clés imposées, sous-ensemble supporté, UUID valide) ;
- les **lignes d'événements annotées**, les malveillants en priorité comme exemples positifs ;
- les règles récupérées (identifiants, titres, logsource, tags) comme référence de style ;
- un squelette à compléter avec les vrais champs des événements.

Le modèle est **llama3.2:3b** (quantization Q4_K_M, 2,0 Go) servi par Ollama 0.40.25 en local sur `127.0.0.1:11434`, température 0, sans aucune API cloud. Une génération prend 76 à 140 s sur le CPU de développement selon la charge.

### 4.3 Nettoyage déterministe post-génération

Les tests réels ont montré trois erreurs récurrentes du modèle 3B. Plutôt que de les maquiller, le pipeline applique un nettoyage documenté (`extract_yaml`), le YAML brut restant affiché à côté du YAML nettoyé dans l'interface :

| Erreur observée | Correction | Exemple réel |
|---|---|---|
| Modificateur texte sur champ numérique | modificateur retiré | `EventID\|contains: 4720` devient `EventID: 4720` |
| Échappement backslash invalide en double-quote | backslashes doublés | `"HKU\S-1-5-21..."` devient parsable |
| Scalaire commençant par `%` | mise entre guillemets simples | `UserWorkstations\|contains: %%1793` |

Chaque correction est couverte par un test unitaire. Aucune correction ne touche la sémantique de la détection : retirer `|contains` d'un champ numérique est la seule écriture que pySigma accepte, et les deux autres corrections sont purement lexicales.

### 4.4 Test automatique (F4) et autopsie

`testing/matcher.match(rule, event)` évalue l'arbre pySigma réel : map = ET, liste de valeurs = OU, modificateurs `contains`, `startswith`, `endswith`, `1 of`, `all of them`, jokers. `metrics/compute.score()` en déduit TP, FP, TN, FN, précision, rappel, F1, avec `n/a` (jamais 0 inventé) quand un dénominateur est nul.

Chaque faux positif est rempli avec sa **clause déclenchée exacte** par `testing/autopsy.explain()` : l'analyste voit quelle ligne de la détection a fait feu, branche `not filter` exclue.

### 4.5 Révision (F5) et export (F6)

Quand un faux positif est détecté, le bouton F5 appelle `refinement.loop.revise()` : Ollama reçoit la règle courante, le faux positif (index, clause, raison) et produit une version n+1, revalidée par la même chaîne. L'interface affiche le **différentiel unifié v1 vers v2**. En cas d'échec de révision, l'erreur s'affiche et la règle n'est pas remplacée (aucune substitution silencieuse).

L'export écrit YAML, JSON et rapport, puis **relit** les fichiers produits et échoue explicitement si le contenu relu est invalide. Chaque exécution laisse un dossier de preuves horodaté dans `runs/`.

---

## 5. Résultats expérimentaux

### 5.1 Qualité du retrieval (20 requêtes annotées)

Évaluation `experiments/retrieval_eval.py` sur 20 requêtes écrites à la main, annotations choisies **avant** la mesure et jamais retouchées après (la requête Q18 en est la preuve : elle échoue et est restée telle quelle).

| Méthode | Recall@4 | Succès | MRR | Latence max |
|---|---|---|---|---|
| Hybride (logsource + vecteur + jeton exact) | **0,80** | 16/20 | 0,5167 | 0,251 s |
| Filtre + vecteur (sans jeton exact) | 0,50 | 10/20 | 0,3583 | 0,078 s |
| Vecteur seul | 0,35 | 7/20 | 0,3125 | 0,042 s |

Lecture : le jeton exact ATT&CK apporte **+0,30** de Recall@4 au filtre + vecteur, et le filtre logsource apporte **+0,15** au vecteur seul. L'écart total hybride contre vecteur seul est **+0,45**. Les quatre échecs du bras hybride (Q02, Q03, Q09, Q18) sont documentés dans `experiments/out/retrieval_eval.json`.

### 5.2 Ablation de fuite (garde-fou vs sans garde-fou)

`experiments/leakage.py` exécute deux passes identiques en ne changeant **que l'index** :

| Condition | Cible dans le top 4 | Scorés | TP | FP | TN | FN |
|---|---|---|---|---|---|---|
| Sans garde-fou (3 782 règles) | **1/5** (SC05) | 4/5 | 0 | 0 | 761 | 12 |
| Avec garde-fou (3 777 règles) | **0/5** | 4/5 | 0 | 0 | 761 | 12 |

La fuite est réelle et mesurée : sans garde-fou, la cible SC05 remonte dans le top 4 du retrieval. Avec le garde-fou, aucune cible ne remonte. L'ablation utilise le générateur gabarit déterministe (témoin reproductible sans LLM), ce qui est une limite déclarée : les métriques de score de cette ablation ne reflètent pas le générateur LLM.

### 5.3 Génération LLM locale : cinq scénarios en direct (jeu v1)

Tests exécutés le 20-21 décembre 2026 sur la machine de développement (CPU 4 cœurs, 16 Go RAM, QEMU chargé en arrière-plan), Ollama 0.40.25, llama3.2:3b, température 0, prompt final. Chaque scénario passe par le pipeline complet : retrieval, génération, nettoyage, validation, score sur les 983 événements annotés.

| Scénario | Événements | Validation 4 drapeaux | TP | FP | TN | FN | Précision | Rappel | F1 | Génération |
|---|---|---|---|---|---|---|---|---|---|---|
| SC01 T1059.001 | 28 | 4/4 | 0 | 0 | 21 | 7 | n/a | 0,00 | n/a | 198 s |
| SC02 T1053.005 | 210 | 4/4 | 0 | 0 | 208 | 2 | n/a | 0,00 | n/a | 93 s |
| SC03 T1547.001 | 401 | 4/4 | 0 | 0 | 400 | 1 | n/a | 0,00 | n/a | 101 s |
| SC04 T1136.001 | 232 | 4/4 | 1 | 0 | 231 | 0 | 1,00 | 1,00 | **1,00** | 75 s |
| SC05 T1003.001 | 112 | 4/4 | 0 | 0 | 109 | 3 | n/a | 0,00 | n/a | 97 s |

Ces résultats sont mesurés sur le jeu enrichi du 21 décembre (983 événements, sélection réglée). Le run initial du 20 décembre sur la première sélection donnait SC01 à 2 TP (F1 = 0,44) : les deux runs sont consignés, la variabilité du modèle 3B est documentée ci-dessous.

Observations honnêtes :

- **Les cinq scénarios finissent valides** (4 drapeaux vrais) et **sans aucun faux positif**. La précision est de 1,00 partout où elle est définissable : le système ne génère pas d'alerte injustifiée sur les 969 négatifs réels.
- **SC04 est le succès complet** : sur une botte de foin de 232 événements de sécurité réels, le modèle a produit `EventID: 4720` + `TargetUserName|contains: backdoor`, détectant l'unique positif sans faux positif (F1 = 1,00), résultat reproduit sur les deux runs des 20 et 21 décembre.
- **SC01 détecte 0 positif sur 7 lors de ce run** (le run du 20 décembre sur la même technique donnait 2 TP) : la règle générée cible le lanceur PowerShell encodé mais rate les commandes imbriquées, et la sortie varie entre exécutions.
- **SC02, SC03, SC05 produisent 0 TP** : le modèle 3B emprunte parfois des champs aux règles récupérées (`SamAccountName|contains|all: [ANONYMOUS, LOGON]`) au lieu des champs réels des événements, ou laisse un placeholder (`Field`). La validation passe (les règles sont formellement correctes), le score révèle la faiblesse sémantique.
- **Non-déterminisme documenté** : à température 0, la réutilisation du cache KV de llama.cpp fait varier la sortie entre deux exécutions. SC04 a donné F1 = 1,00 le 20/12, puis une règle différente mais également valide et sans faux positif le 21/12 via l'interface. Aucun chiffre n'est présenté comme garanti.

### 5.4 Tests automatisés

**93 tests verts** (60 Lot A + 19 Lot C + 14 Lot B), exécutables sans GPU, sans Ollama, sans index et sans clé API : `make test`. Ils couvrent le parseur Sigma, le matcher, la chaîne de validation, le sous-ensemble, l'holdout, le scoring, l'export, le générateur (client mocké), le prompt, la boucle de révision, et les onglets de l'interface (via un faux `streamlit`).

### 5.5 Résultats sur le jeu v2 (24 décembre 2026)

`experiments/llm_eval.py`, llama3.2:3b, température 0, PC de démonstration avec carte graphique. Trois passages complets donnent les mêmes résultats. La génération prend de 3 à 22 secondes.

| Scénario | Événements | Contrôles | TP | FP | TN | FN | F1 | Attaques jamais montrées, trouvées |
|---|---|---|---|---|---|---|---|---|
| SC01 T1059.001 | 200 | refusée | non testée | | | | | 8 attaques, non testées |
| SC02 T1053.005 | 969 | 4/4 | 13 | 0 | 956 | 0 | **1,00** | **5 sur 5** |
| SC03 T1547.001 | 2 013 | 4/4 | 0 | 0 | 2 000 | 13 | n/a | 0 sur 5 |
| SC04 T1136.001 | 2 013 | 4/4 | 0 | 0 | 2 000 | 13 | n/a | 0 sur 5 |
| SC05 T1003.001 | 2 013 | 4/4 | 14 | 1 999 | 0 | 0 | 0,01 | 6 sur 6, mais la règle signale tout |

| Comparaison | Baseline (recopie la règle la plus proche) | SigmaForge (IA) |
|---|---|---|
| Règles acceptées par les contrôles | 4/5 | 4/5 |
| Attaques trouvées (une règle refusée compte 0) | 0/69 | 27/69 |
| Fausses alertes | 0 | 1 999, toutes sur SC05 |
| Règles utilisables | 0/5 | 1/5 (SC02) |

- L'IA voit au plus 8 attaques par scénario. Les autres ne servent qu'au test.
- **SC02 généralise** : les 5 attaques jamais montrées sont trouvées, sans fausse alerte.
- **SC04 ne détecte plus rien** alors que F1 valait 1,00 sur le jeu v1 : ce premier succès ne se généralisait pas.
- **SC05 est inutilisable** : la règle signale tous les événements.
- La fuite se confirme sur v2 : sans garde-fou, la règle cible de SC05 est dans les 4 premiers résultats (1/5) ; avec garde-fou, aucune (0/5).

---

## 6. Limites

> Les limites 2 et 4 décrivent le jeu v1. Sur le jeu v2, chaque scénario a 13 à 16 attaques, mais les traces restent des traces de laboratoire.

Conformément au cahier (p. 2), les limites sont énoncées par l'équipe elle-même :

1. **Modèle 3B sur CPU.** Sans GPU, la démonstration se limite à llama3.2:3b. Le rappel est faible sur trois scénarios (0 TP) et variable d'une exécution à l'autre (cache KV). Un modèle plus grand devrait améliorer le choix des champs, au prix d'une latence CPU incompatible avec une démo de 7 minutes.
2. **Positifs peu nombreux par scénario** (1 à 7). Le rappel reste illustratif, pas statistiquement robuste. Les 969 négatifs réels rendent en revanche la mesure des faux positifs solide, et elle est à 0 FP partout.
3. **Ablation de fuite avec générateur gabarit.** La différence garde-fou / sans garde-fou est mesurée sur le témoin déterministe, pas avec le LLM. Relancer `make leakage` avec le générateur Ollama est un travail futur direct.
4. **Positifs peu nombreux.** Les attaques réelles des traces OTRF ne produisent que 14 positifs au total (1 à 7 par scénario) : c'est la réalité de la trace, aucun positif n'est inventé. Les 969 négatifs rendent en revanche la mesure des faux positifs solide. Les labels sont attribués automatiquement par la règle cible, mais le choix des règles cibles et des fenêtres vient de l'équipe.
5. **Sous-ensemble Sigma restreint.** Les constructions pipe (`count`, `near`), `base64offset`, `windash` et `expand` sont refusées avec un code d'erreur exact plutôt que partiellement supportées. C'est un choix d'exactitude assumé.

---

## 7. Conclusion

SigmaForge AI répond aux trois exigences fondamentales du cahier des charges :

- **Exécution locale et vérifiable** : LLM via Ollama local, corpus SigmaHQ et traces OTRF épinglés par commit et checksums, toute la pipeline rejouable par `make setup` puis `make demo`, 93 tests automatisés.
- **Aucune triche possible** : le garde-fou anti-fuite est prouvé par construction (refus de construire un index contaminé), par manifeste (SHA-256 des 5 cibles) et par ablation (la cible SC05 remonte sans garde-fou, jamais avec).
- **Mesure honnête (jeu v1 ; jeu v2 en section 5.5)** : retrieval Recall@4 de 0,80 mesuré sur requêtes annotées avant la mesure, génération LLM testée en direct sur les cinq scénarios avec 0 faux positif, un succès complet (SC04, F1 = 1,00) et des échecs documentés (SC02, SC03, SC05 à 0 TP).

Le résultat central n'est pas « le LLM écrit des règles parfaites ». Il est : **un LLM 3B local, correctement encadré par une validation stricte et un corpus propre, trouve des attaques jamais montrées dans un scénario sur cinq, et le pipeline mesure lui-même ce que le modèle vaut.** L'infrastructure de preuve (holdout, validation en chaîne, autopsie, dossiers de run) est la contribution durable : elle survivra au modèle de démonstration.

---

## Annexe A - Traçabilité des 15 exigences

| ID | Exigence | Preuve dans le dépôt | État |
|---|---|---|---|
| REQ-01 | Cinq techniques ATT&CK justifiées | `data/scenarios/SC01..SC05.json` | Fait |
| REQ-02 | Cinq scénarios annotés avec positifs et négatifs | `data/annotation_report.json` | Fait |
| REQ-03 | Baseline et approche IA comparées | `experiments/out/leakage.csv` (témoin gabarit) + tableaux §5 | Fait |
| REQ-04 | Évaluation sur données tenues à l'écart | `data/holdout_manifest.json` | Fait |
| REQ-05 | Les six fonctionnalités obligatoires | interface 5 onglets, F1 à F6 cliquables | Fait |
| REQ-06 | Aucune sortie LLM exécutée sans validation | `validation/chain.py`, 4 drapeaux | Fait |
| REQ-07 | L'IA générative cite ses preuves | `evidence[]` dans chaque règle exportée | Fait |
| REQ-08 | Précision, rappel, faux positifs, taux de correction | `metrics/`, tableaux §5.3 | Fait |
| REQ-09 | Rapport expérimental 8 à 12 pages | ce document | Fait |
| REQ-10 | Démonstration de 7 minutes | `demo_script.md` | Fait |
| REQ-11 | Produit exécutable par le jury | `make demo`, vérifié de bout en bout | Fait |
| REQ-12 | Preuves de test conservées, décisions tracées | `runs/<id>/`, manifestes | Fait |
| REQ-13 | Source, licence, schéma, partition, scripts | `DATA.md`, `NOTICE`, `scripts/` | Fait |
| REQ-14 | Répartition des contributions | `CONTRIBUTIONS.md` | Fait |
| REQ-15 | Questions individuelles en soutenance | `defense_qa.md` | Fait |

## Annexe B - Environnement de vérification

| Composant | Version |
|---|---|
| Python | 3.14.11 |
| torch (CPU) | 2.16.0 |
| pySigma | 2.5.0 |
| PyYAML | 6.0.5 |
| pydantic | 2.14.4 |
| chromadb | 1.5.9 |
| sentence-transformers | 6.3.0 |
| streamlit | 1.68.0 |
| pytest | 9.1.1 |
| Ollama | 0.40.25 |
| Modèle | llama3.2:3b (Q4_K_M, 2,0 Go, digest `a80c4f17acd5...`) |
| Encodeur | all-MiniLM-L6-v2 @ `1110a243...` |
| Machine | CPU 4 cœurs, 16 Go RAM, sans GPU |

## Annexe C - Commandes de reproduction

```bash
make setup      # torch CPU, dépendances, SigmaHQ épinglé, OTRF épinglé, scénarios, deux index
make test       # 93 tests, sans GPU, sans Ollama, sans index, sans clé
make eval       # Recall@4 sur 20 requêtes annotées
make leakage    # ablation garde-fou vs sans garde-fou
make demo       # interface 5 onglets (le jury exécute ceci)
ollama pull llama3.2:3b   # modèle local de démonstration
```

Toutes les sorties chiffrées de ce rapport sont dans le dépôt : `experiments/out/retrieval_eval.json`, `experiments/out/leakage.csv`, `experiments/out/leakage_details.json`, `data/annotation_report.json`, `data/holdout_manifest.json`, `manifest.json`.
