# Lot A - Connaissance & Intégrité : livraison

## 1. Ce qui est livré (périmètre strict du lot A)

| # | Fichier | Signature | État |
|---|---|---|---|
| 1-2 | `rag/ingest.py` | `load_sigmahq(repo_path) -> list[SigmaDocument]`, `normalize(doc, path) -> SigmaDocument` | 3 782 règles, 0 erreur, 7 champs |
| 3 | `rag/embed.py` | `encode(texts) -> list[list[float]]` (384 dim) | MiniLM épinglé (`config.yaml`), ou encodeur de repli consigné |
| 4 | `rag/index.py` | `build_index(docs, *, persist_dir, excluded_ids, total_before_holdout, allow_leaky=False)` | refuse de construire si une cible est présente, ou si l'exclusion est vide sans `allow_leaky=True` |
| 5 | `rag/retriever.py` | **`search(scenario: Scenario, k: int = 4) -> list[RetrievedRule]`** (figée J1) | filtre logsource → vecteur → fusion avec jeton exact, < 0,2 s |
| 6 | `validation/yaml_validator.py` | `validate_yaml(text) -> list[ValidationIssue]` | YAML-SYNTAX / ALIAS / SIZE / MULTIDOC / ROOT / EMPTY |
| 7 | `validation/schema_validator.py` | `validate_schema(data) -> list[ValidationIssue]` | SCHEMA-DETECTION / LOGSOURCE / REQUIRED / TYPE |
| 8 | `validation/chain.py` | **`validate(rule_yaml: str) -> ValidationResult`** (figée J1) | 4 drapeaux, ne lève jamais d'exception |
| 9 | `experiments/retrieval_eval.py` | `evaluate()` → `experiments/out/retrieval_eval.json` | Recall@4 hybride ET vecteur seul |
| 10 | `experiments/leakage.py` | `run_with_and_without_holdout()` → `experiments/out/leakage.csv` | deux passes identiques, seul l'index change |
| 11 | `interface/app.py` | coquille Streamlit à 5 onglets + état partagé | testé : aucun onglet vide, parcours complet sans erreur |
| 12 | `scripts/` · `DATA.md` · `NOTICE` | `fetch_data.sh`, `fetch_otrf.py`, `build_dataset.py`, `build_index.py` | testés depuis zéro ; SigmaHQ + OTRF épinglés |

Fichiers annexes : `rag/config.py` (lecture de `config.yaml`), `rag/deps.py` (**point unique de branchement** vers les fonctions de B et de C), `tests/` (93 tests avec les lots B et C), `data/eval/retrieval_queries.json` (les 20 requêtes annotées).

## 2. Intégration des lots B et C

Les fichiers réels des lots B et C sont maintenant livrés dans le dépôt :

- Lot B : `llm/ollama_client.py`, `llm/generator.py`, `llm/template_gen.py`, `prompts/sigma_v1.py`, `refinement/loop.py`, `interface/tabs/draft.py`, `experiments/ablation.py`, `tests/test_lot_b.py`.
- Lot C : `testing/`, `metrics/`, `export/`, `validation/subset_check.py`, `rag/holdout.py`, `interface/tabs/tests.py`, `tests/test_lot_c.py`. L'onglet Tests expose aussi le bouton **F5 Réviser** : quand un faux positif est détecté, `refinement.loop.revise()` est appelé avec Ollama local et le différentiel v1 -> v2 est affiché.

`rag/deps.py` charge automatiquement les vrais modules ; les dossiers `stubs_lot_b/` et `stubs_lot_c/` ont été supprimés. Le générateur par gabarit reste réservé aux tests et à l'ablation de fuite ; la démonstration LLM utilise **Ollama local** via `llm/ollama_client.py` (variables `OLLAMA_HOST` défaut `http://127.0.0.1:11434`, `SIGMAFORGE_OLLAMA_MODEL` défaut `qwen2.5-coder:3b`, `SIGMAFORGE_OLLAMA_TIMEOUT` défaut 600 s).

✅ Contrat figé pour `exclude_holdout(rule_paths) -> list[str]` : la fonction retourne la liste **triée et dédoublonnée des `rule_id` exclus** (pas les chemins conservés) et n'écrit aucun fichier. `scripts/build_index.py` (A) vérifie que cette liste correspond exactement aux 5 identifiants de `config.yaml`, puis écrit lui-même `holdout_manifest.json` (identifiants + empreintes SHA-256). Sinon, il s'arrête avant ChromaDB.

## 3. Commandes

```bash
make setup     # une fois : torch CPU épinglé, dépendances, SigmaHQ épinglé, traces OTRF épinglées, scénarios, deux index
make test      # 93 tests (60 Lot A + 19 Lot C + 14 Lot B), sans GPU, sans Ollama, sans index
make dataset   # régénère les scénarios depuis les traces OTRF (--force)
make index     # index officiel (garde-fou L1) + index sans garde-fou
make eval      # Recall@4
make leakage   # ablation de fuite
make demo      # Streamlit, 5 onglets
```

`scripts/fetch_otrf.py` télécharge les 10 zips OTRF épinglés dans `data/otrf/` (ignoré par Git) et vérifie chaque SHA-256. `scripts/build_dataset.py` extrait les événements OTRF sans les modifier : `source = "otrf/Security-Datasets@<commit>/<dataset>/<zip>#L<ligne>"`. Il n'écrase jamais un scénario existant sans `--force` (ou `make dataset`) et `--check` vérifie contrat, effectifs, labels, unicité d'hôte et provenance OTRF.

### 3.1 Démonstration LLM local (Ollama)

- Ollama **0.40.25** est installé dans `/usr/local` (`/usr/local/bin/ollama`, bibliothèques `/usr/local/lib/ollama`).
- Service utilisateur systemd `~/.config/systemd/user/ollama.service` activé et actif, écoute sur `127.0.0.1:11434` : `systemctl --user status ollama`.
- Modèle local téléchargé : `qwen2.5-coder:3b` (environ 1,9 Go) : `ollama list` doit l'afficher.
- Vérification rapide : `curl -s http://127.0.0.1:11434/api/tags`.
- Sur ce PC sans GPU, une génération prend environ 90 à 150 s quand la machine est chargée (mesuré : 140,65 s sur `SC01`). Le client attend 600 s par défaut (`SIGMAFORGE_OLLAMA_TIMEOUT` pour ajuster).
- Prompt `prompts/sigma_v1.py` durci pour le modèle 3B : syntaxe des modificateurs, UUID valide, priorité aux lignes `malicious`, match exact pour les champs numériques (`EventID: 4720`, jamais `EventID|contains`).
- `llm/generator.py` retire les modificateurs appliqués à un nombre (`EventID|contains: 4720` ou `EventID|exact: 10` deviennent `EventID: 4720` / `EventID: 10`), répare les échappements backslash invalides dans les chaînes YAML entre guillemets et quote les scalaires commençant par `%` : le YAML brut reste affiché dans l'interface, le YAML nettoyé est celui validé par pySigma.
- Aucune API cloud, aucune clé, aucun fallback silencieux : si Ollama échoue, l'onglet Brouillon affiche l'erreur réelle.

## 4. Résultats avec MiniLM (vérifiés le 20 décembre 2026)

Environnement de vérification : Python 3.14.11, torch 2.16.0+cpu, PyYAML 6.0.5, pySigma 2.5.0, pydantic 2.14.4, chromadb 1.5.9, sentence-transformers 6.3.0, streamlit 1.68.0, pytest 9.1.1. **93 tests passent** (60 Lot A + 19 Lot C + 14 Lot B) ; `make test` reste exécutable sans GPU, sans Ollama, sans clé API et sans index.

**Corpus et index** - `manifest.json` : 3 782 règles SigmaHQ lues, 5 règles cibles exclues (dont la nouvelle cible SC01 `79f4ede3-402e-41c8-bc3e-ebbf5f162581`, HackTool - Empire PowerShell Launch Parameters), **3 777 indexées**, encodeur `all-MiniLM-L6-v2@1110a243fdf4706b3f48f1d95db1a4f5529b4d41`. Construction de l'index officiel : **189,5 s** sur ce CPU sans GPU (2 threads). Index sans garde-fou : 3 782 règles (ablation uniquement).

**Données** : les 5 scénarios sont des extraits réels OTRF (`data/scenarios/`, `DATA.md`), pas des brouillons synthétiques : 28, 210, 401, 232 et 112 événements (983 au total, 14 positifs, 969 négatifs), chacun sur un seul hôte et trié chronologiquement. Les labels sont attribués automatiquement : un événement est malveillant si et seulement si la règle Sigma cible le matche (`scripts/build_dataset.py`, sélection réglée sur la trace complète de l'hôte).

**Recall@4 (20 requêtes, index avec garde-fou)** - `experiments/out/retrieval_eval.json` :

| Méthode | Recall@4 | Succès | MRR | Latence max |
|---|---|---|---|---|
| Hybride (filtre logsource + vecteur + jeton exact) | **0,80** | 16/20 | 0,5167 | 0,251 s |
| Filtre logsource + vecteur (sans jeton exact) | 0,50 | 10/20 | 0,3583 | 0,078 s |
| Vecteur seul | 0,35 | 7/20 | 0,3125 | 0,042 s |

Lecture : le jeton exact ATT&CK apporte **+0,30** point de Recall@4 au filtre + vecteur (0,80 contre 0,50) ; le filtre logsource apporte **+0,15** au vecteur seul (0,50 contre 0,35) ; l'écart total hybride contre vecteur seul est **+0,45**. Quatre échecs du bras hybride : Q02, Q03, Q09, Q18 (détail dans le JSON). Aucune annotation n'a été retouchée après la mesure (règle L4).

**Ablation de fuite** - `experiments/out/leakage.csv`, `leakage_details.json` (générateur `template-stub` et bouchons C, donc chiffres provisoires tant que Lot B n'a pas livré le générateur Ollama et Lot C ses vrais modules) :

| Condition | Cible dans le top 4 | Scorés | TP | FP | TN | FN | P | R | F1 |
|---|---|---|---|---|---|---|---|---|
| Sans garde-fou (index 3 782 règles) | 1/5 (SC05) | 4/5 | 0 | 0 | 761 | 12 | n/a | 0,00 | n/a |
| Avec garde-fou (index 3 777 règles) | 0/5 | 4/5 | 0 | 0 | 761 | 12 | n/a | 0,00 | n/a |
| **Écart** | **−1 cible dans le top 4** | | | | | | | | |

Explication honnête : avec le garde-fou, la cible SC05 sort du top 4 ; sans garde-fou elle y revient (fuite mesurée). En revanche, le générateur à gabarit ne restitue pas correctement la règle cible dans les autres scénarios : SC02 échoue la validation (`SIGMA-WINDASH` hérité de la règle top-1 récupérée) et les autres ne produisent aucun TP. Les métriques F1 de cette ablation ne sont donc pas représentatives d'un vrai LLM local ; relancer `make leakage` après intégration du générateur Ollama de B et des vrais modules C. C'est une limite déclarée, pas un résultat final.

## 5. Préparation de ta soutenance (test des 4 éléments)

- **Affirmation :** « J'ai construit la base de connaissance et prouvé que nous ne trichions pas. »
- **Arbitrage :** filtre logsource, puis vecteur, puis fusion avec le jeton exact ATT&CK, plutôt que le vecteur seul. T1059.001 est un jeton exact que les embeddings diluent. **Mesuré :** +0,30 point de Recall@4 face au filtre + vecteur (0,80 contre 0,50), et +0,45 face au vecteur seul (0,35).
- **Chiffre :** Recall@4 = **0,80** sur 20 requêtes annotées à la main, dans `retrieval_eval.json` (MiniLM `@1110a243...`), latence max 0,251 s.
- **Échec :** le retrieval ne comprend pas la sémantique d'une condition Sigma. Q02, Q03, Q09 et Q18 sont les échecs documentés dans le JSON.

**Les 3 pièges probables du jury :**
1. *« Comment savez-vous que le garde-fou a vraiment tourné ? »* → `holdout_manifest.json` : 5 identifiants avec leur empreinte SHA-256, 3 777 indexées = 3 782 − 5, y compris la cible SC01 `79f4ede3-402e-41c8-bc3e-ebbf5f162581`. `build_index()` **refuse** de construire si une cible est encore présente (testé dans `test_build_index_refuses_leak`).
2. *« La validation garantit-elle que la règle est bonne ? »* → Non. « La validité syntaxique est garantie par construction, la qualité sémantique est mesurée par la précision et le rappel sur le jeu de test. »
3. *« Vos requêtes d'évaluation ne sont-elles pas biaisées vers votre méthode ? »* → Les règles pertinentes ont été choisies avant la mesure, et jamais retouchées après (Q18 en est la preuve). Une règle exclue du holdout ne peut jamais compter comme succès (testé). L'annotation est faite par une seule personne, c'est une limite déclarée.

## 6. À faire de ton côté

- [x] Rejouer `make index eval leakage` avec MiniLM le 20-12-2026 : index 3 777 règles, Recall@4 0,80, sorties dans `experiments/out/`.
- [x] Révision exacte de MiniLM notée dans `config.yaml` (`embedding.revision`).
- [ ] Faire valider `Scenario` / `AnnotatedEvent` et les codes d'erreur par B et C.
- [ ] Valider l'annotation des événements OTRF (labels `malicious`/`benign`) avant la passe unique du J10 (annotation commune).
- [x] Après livraison B/C : supprimer `stubs_lot_b/` et `stubs_lot_c/`, intégrer les vrais modules et vérifier 93 tests verts.
- [ ] Relancer `make leakage` avec le générateur Ollama local réel si l'ablation doit être présentée avec le LLM (l'ablation actuelle reste le témoin gabarit).
- [x] Installer Ollama local et exécuter le smoke test réel sur `SC01` (détail dans la note 08).
- [ ] Faire un commit Git par fichier de ton périmètre.
