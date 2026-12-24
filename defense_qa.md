# SigmaForge AI — Préparation à la soutenance (questions individuelles)

> [!IMPORTANT] Règle du cahier
> Le cahier des charges (p. 1) prévoit des questions individuelles en soutenance. Chaque réponse ci-dessous est ancrée dans un fait vérifiable du dépôt : fichier, mesure ou test. Ne répondez jamais avec un chiffre que vous ne pouvez pas retracer.

## 1. Données et intégrité

**Q : D'où viennent vos données et comment savez-vous qu'elles sont réelles ?**
R : Deux sources épinglées. SigmaHQ au commit `5ba74f214919...` (3 782 règles, licence DRL 1.1) et OTRF/Security-Datasets au commit `d9d40ef123d2...` (licence MIT). Chaque zip OTRF est vérifié par SHA-256 dans `scripts/fetch_otrf.py`. Chaque événement porte sa provenance exacte dans son champ `source` : dépôt, dataset, zip, numéro de ligne. Aucun événement n'est synthétique.

**Q : Quelles données utilisez-vous maintenant ?**
R : Le jeu v2 : 7 208 événements réels, dont 69 attaques. Il vient de trois dépôts publics : OTRF (MIT), Splunk attack_data (Apache 2.0) et EVTX-to-MITRE (CC0). `scripts/verify_sources.py` a retrouvé chaque événement dans sa source.

**Q : Votre test est-il séparé des exemples donnés à l'IA ?**
R : Oui, en partie. L'IA voit au plus 8 attaques par scénario, et nous comptons les autres à part. Sur SC02, elle trouve les 5 attaques jamais montrées.

**Q : Quels sont vos résultats actuels ?**
R : Une règle sur cinq est utilisable : SC02, 13 attaques sur 13, 0 fausse alerte. SC01 est refusée, SC03 et SC04 ne trouvent rien, SC05 signale tout. La baseline ne trouve aucune attaque. Détail dans `report.md`, section 5.5.

**Q : Pourquoi SC04 ne marche plus ?**
R : Dans le premier jeu, il y avait une seule attaque, déjà montrée à l'IA. Avec 13 attaques différentes, la règle ne généralise pas.

**Q : Comment avez-vous annoté les 983 événements du premier jeu ?**
R : Les labels sont attribués automatiquement, sans sélection manuelle : `scripts/build_dataset.py` extrait tous les événements de l'hôte cible et du canal attendu, puis un événement est malveillant si et seulement si la règle SigmaHQ cible le matche (7, 2, 1, 1 et 3 positifs réels selon le scénario). Tous les positifs sont conservés, les négatifs (969 au total) sont échantillonnés régulièrement dans la trace jusqu'à 400 par scénario. `data/annotation_report.json` vérifie que chaque règle cible matche tous les positifs et aucun négatif, événement par événement.

**Q : Comment empêchez-vous la fuite de test (la règle réponse dans l'index) ?**
R : Le garde-fou holdout. Les 5 règles cibles sont retirées avant la construction de l'index ChromaDB : 3 777 = 3 782 moins 5. `build_index()` refuse de construire si une cible est encore présente (testé dans `test_build_index_refuses_leak`). Le manifeste `holdout_manifest.json` conserve les 5 identifiants avec leurs empreintes SHA-256. Une règle exclue ne peut jamais compter comme succès du retrieval (également testé).

**Q : Et vous avez mesuré cette fuite ?**
R : Oui, `experiments/leakage.py` compare un index sans garde-fou (3 782 règles) et l'index officiel (3 777). Sans garde-fou, la cible SC05 remonte dans le top 4. Avec garde-fou, aucune cible n'y remonte. La fuite existe donc et le garde-fou la bloque. L'ablation utilise le générateur gabarit déterministe, c'est déclaré comme limite.

## 2. Retrieval (F1)

**Q : Pourquoi un retrieval hybride plutôt que vectoriel seul ?**
R : Mesuré sur 20 requêtes annotées à la main. Recall@4 : hybride 0,80, filtre logsource + vecteur 0,50, vecteur seul 0,35. Le jeton exact ATT&CK apporte +0,30 et le filtre logsource +0,15. Les annotations n'ont jamais été retouchées après la mesure. Source : `experiments/out/retrieval_eval.json`.

**Q : Quels sont les échecs de votre retrieval ?**
R : Quatre échecs documentés sur les vingt requêtes : Q02, Q03, Q09 et Q18. Le retrieval ne comprend pas la sémantique d'une condition Sigma, il classe des textes. C'est une limite assumée.

## 3. Génération et validation (F2, F3)

**Q : Pourquoi un LLM local et lequel ?**
R : Le cahier impose un LLM local sans API cloud. Nous utilisons Ollama 0.40.25 avec llama3.2:3b (quantization Q4_K_M, 2,0 Go). La machine de démonstration n'a pas de GPU : le choix d'un modèle 3 milliards est une contrainte matérielle documentée, pas une préférence.

**Q : Que se passe-t-il si le LLM produit du YAML invalide ?**
R : Rien n'est exécuté sans validation. La chaîne `validation.chain.validate` produit 4 drapeaux : YAML, schéma, pySigma, sous-ensemble. Le testeur refuse toute règle non validée. Un nettoyage déterministe corrige trois erreurs connues du modèle 3B : modificateurs sur champs numériques (`EventID|contains: 4720` devient `EventID: 4720`), échappements backslash invalides, scalaires commençant par `%`. Le YAML brut reste affiché à côté du YAML nettoyé : aucune correction n'est invisible.

**Q : Pourquoi le score du LLM varie-t-il entre deux exécutions ?**
R : À température 0, la réutilisation du cache KV de llama.cpp peut changer le chemin de calcul. Le 20 décembre SC04 a donné F1 = 1,00, le 21 décembre la même entrée a donné une règle différente mais également valide (0 faux positif). Les deux résultats sont consignés. Nous ne présentons jamais un chiffre unique comme garanti.

**Q : Il n'y a pas de fallback si Ollama tombe en panne ?**
R : Non, et c'est volontaire. Si Ollama échoue, l'interface affiche l'erreur réelle. Le bouton gabarit existe mais est étiqueté « tests uniquement » et affiche un avertissement. Un fallback silencieux serait une tricherie : le jury croirait voir du LLM.

## 4. Tests et métriques (F4)

**Q : Comment calculez-vous TP, FP, TN, FN ?**
R : `testing/matcher.py` évalue l'arbre pySigma de la règle contre chaque événement : map = ET, liste = OU, modificateurs `contains`/`startswith`/`endswith` respectés. `metrics/compute.py` en déduit les comptages et les ratios, avec `n/a` quand un dénominateur est nul, jamais 0 inventé.

**Q : Vos scores du premier jeu étaient faibles sur trois scénarios, pourquoi ?**
R : Parce que nous mesurons un vrai modèle 3B sur CPU, sans post-traitement qui maquillerait les résultats. SC04 : F1 = 1,00. SC01 : 2 TP, 0 FP, F1 = 0,44. SC02, SC03, SC05 : 0 TP mais 0 FP et validation 4/4. Un système qui n'afficherait que ses succès serait suspect. Le cahier (p. 2) demande précisément d'énoncer les limites.

## 5. Révision et export (F5, F6)

**Q : Que fait le bouton F5 Réviser ?**
R : Quand un faux positif est détecté, il appelle `refinement.loop.revise()` avec Ollama : le modèle reçoit le faux positif (index, clause déclenchée) et produit une version n+1. L'interface affiche le différentiel unifié v1 vers v2 et revalide. En cas d'échec, l'erreur s'affiche et la règle n'est pas remplacée. Deux tests unitaires couvrent le succès et l'échec.

**Q : Où sont conservées les preuves ?**
R : Chaque action écrit dans un dossier horodaté `runs/<id>/` via `metrics/runs.py` (14 fichiers de run gérés, suffixe automatique si deux runs tombent dans la même minute). L'export `export/writer.py` relit le YAML et le JSON produits et échoue explicitement s'ils sont invalides.

## 6. Ingénierie

**Q : Comment savez-vous que vous n'avez rien cassé en intégrant les trois lots ?**
R : 93 tests automatisés passent : 60 Lot A + 19 Lot C + 14 Lot B. Ils s'exécutent sans GPU, sans Ollama, sans index et sans clé API. Le point unique de branchement `rag/deps.py` charge les vrais modules B/C, `using_stubs()` retourne une liste vide. Les bouchons historiques ont été supprimés.

**Q : Pourquoi Streamlit ?**
R : Le cahier des charges le nomme dans la pile technique. L'exigence réelle (p. 2) est que le jury puisse exécuter le produit : `make demo` lance l'interface à 5 onglets en une commande, hors ligne. Le thème visuel est une couche CSS pure, aucune logique n'y est attachée.

**Q : Quelles licences et obligations ?**
R : SigmaHQ est sous Detection Rule License 1.1 : les règles dérivées citent leurs sources dans `evidence[]`. OTRF est sous MIT. Le fichier `NOTICE` détaille les deux, `DATA.md` documente provenance et schéma de chaque jeu.
