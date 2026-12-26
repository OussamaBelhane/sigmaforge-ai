# DATA.md - Données et partition de SigmaForge AI (v3)

## 1. Jeu actif et partition développement / test

Le jeu actif est la version **v3** du 26 décembre 2026. Les fichiers canoniques
`data/scenarios/SC01.json` à `SC05.json` contiennent **7 208 événements réels** :
**69 attaques** et **7 139 événements normaux**. Le manifeste `data/splits/v3.json`
fixe la partition développement / test utilisée par tous les scripts et par
`experiments/eval_v3.py`.

| Scénario | Technique | Total | Dev (pos) | Test (pos) | Hôtes positifs du test |
|---|---|---:|---:|---:|---|
| `SC01` | T1059.001 PowerShell | 200 | 112 (11) | 88 (5) | DC01.pandalab.com, WORKSTATION5.mordor.local, WORKSTATION5.theshire.local |
| `SC02` | T1053.005 Tâche planifiée | 969 | 582 (8) | 387 (5) | WORKSTATION5.theshire.local, win-dc-128.attackrange.local |
| `SC03` | T1547.001 Clé de registre Run | 2 013 | 1 208 (8) | 805 (5) | win-dc-cloudarrod-133.attackrange.local |
| `SC04` | T1136.001 Création de compte | 2 013 | 1 208 (8) | 805 (5) | fs01.offsec.lan, win-dc-7216619.attackrange.local |
| `SC05` | T1003.001 Accès à LSASS | 2 013 | 455 (8) | 1 558 (6) | ACCT01.pandalab.com, MKT01.pandalab.com |
| **Total** | | **7 208** | **3 565 (43)** | **3 643 (26)** | |

Empreinte SHA-256 du manifeste (hors date de création) :
`e75489c72fb28834ce23be36981ebc5d2e1f4bee3b9ad7e075838bdf948707fc`.

### Ce que garantit la partition v3

- **Aucun événement commun** : `dev_indices` et `test_indices` sont disjoints et
  couvrent tous les événements de chaque scénario.
- **Positifs séparés par hôte** : les hôtes positifs du test sont entièrement retirés
  du développement (tous leurs événements, positifs comme négatifs). Aucun hôte
  positif n'apparaît des deux côtés.
- **Négatifs du test jamais vus** : les négatifs du test sont tirés de façon
  déterministe (SHA-256, graine `20261224`) parmi les événements restants ; ils ne
  servent ni au prompt, ni à la révision, ni au choix de la règle.
- **Génération uniquement sur le développement** : `prompts/sigma_v3.py` et
  `refinement/counterexample_loop.py` reçoivent le sous-scénario de développement.
  Le jeu de test n'est utilisé qu'après production de la règle finale.
- **Aucune suppression après le split** : le script `scripts/build_splits.py --check`
  vérifie l'empreinte du manifeste et des fichiers source.

### Annotation, exclusions et limites

- **Label automatique** : un événement est `malicious` si et seulement si la règle
  SigmaHQ cible du scénario le détecte ; sinon il est `benign`. Les règles cibles
  sont listées dans `data/holdout_manifest.json` et retirées de l'index de retrieval.
- **8 événements écartés lors de l'import v2** : leur label automatique était
  trompeur (compte `krbtgt` créé par Windows, parent `cmd.exe` d'une création de
  tâche, charge Metasploit ouvrant LSASS). La liste et la raison sont dans
  `data/evenements_ecartes.json`. Ce protocole est gelé avant la partition v3 et
  aucune autre exclusion n'a été faite depuis.
- **Limite du label « normal »** : il signifie « non détecté par la règle cible ».
  Les traces proviennent de laboratoires d'attaque ; un événement normal peut donc
  appartenir à une autre étape de la campagne.
- **`SC04_etendu.json`** : scénario de démonstration séparé (253 événements,
  2 attaques dont le compte `toby`), jamais utilisé dans le développement ni dans
  le test.

Le jeu historique **v1** (983 événements) reste dans `data/scenarios/v1/` pour
l'archive uniquement. Il n'est utilisé par aucune évaluation active.

## 2. Sources, versions et licences

| Source | Version épinglée | Licence | Usage |
|---|---|---|---|
| `SigmaHQ/sigma` | commit `5ba74f214919cf937f1f1c37ea0044940913eca0` | Detection Rule License 1.1 | Corpus de règles indexées (F1) |
| `OTRF/Security-Datasets` | commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` | MIT | Traces réelles OTRF (SC01 à SC05) |
| `splunk/attack_data` | commit `5950536c6392deaf5332da997ce41c48f4ac4e05` | Apache 2.0 | Traces réelles (SC02, SC03, SC04) |
| `mdecrevoisier/EVTX-to-MITRE-Attack` | commit `474856008f037ccd42753f02a631b42690195829` | CC0 1.0 | Traces réelles (SC04) |

Chaque événement des scénarios v2/v3 a été retrouvé dans sa source publique par
`scripts/verify_sources.py` ; le résultat est dans `data/verification_sources.json`.
Les champs des événements sont copiés tels quels, sans champ inventé. Les mentions
de licences sont dans `NOTICE`.

## 3. Schéma des données

Un scénario est un objet conforme au modèle `Scenario` de `contract/models.py` :

```json
{
  "scenario_id": "SC04",
  "technique": "T1136.001",
  "description": "Creation de compte local Windows (T1136.001)",
  "logsource": {"product": "windows", "service": "security"},
  "events": [
    {
      "index": 0,
      "label": "malicious",
      "source": "evtx_mitre/mdecrevoisier@474856.../ID4720-Local user created.evtx#R2775247",
      "event": {"EventID": 4720, "Channel": "Security", "...": "..."}
    }
  ]
}
```

- `label` vaut uniquement `malicious` ou `benign`.
- `source` identifie le dépôt, le commit, le fichier et la ligne ou
  l'enregistrement d'origine.
- `event` contient les champs bruts de la trace (Sysmon, Security, etc.).
- Les index sont attribués après tri chronologique ; la partition référence ces
  index d'origine et ne les renumérote pas.

## 4. Préparation et vérification

```bash
# 1. Récupérer les sources publiques épinglées
bash scripts/fetch_data.sh

# 2. Vérifier l'intégrité et les labels du jeu canonique
python scripts/build_dataset.py --check

# 3. Construire ou vérifier le manifeste de partition v3
python scripts/build_splits.py
python scripts/build_splits.py --check

# 4. Construire l'index de règles (garde-fou L1 avant ChromaDB)
python scripts/build_index.py

# 5. Évaluer le pipeline sur la partition stricte
python -m experiments.eval_v3 --evaluate-test
```

- `scripts/build_splits.py` calcule et vérifie les empreintes SHA-256 des fichiers
  source, l'absence de recouvrement et la reproductibilité du manifeste.
- `scripts/data_splits.py` contient la stratégie de partition et la fonction de
  matérialisation `split_scenario_by_manifest`.
- `scripts/build_index.py` retire les cinq règles cibles (`exclude_holdout`) avant
  d'écrire ChromaDB. L'index sans garde-fou (`data/chroma_leaky/`) ne sert qu'à
  l'ablation de fuite.

## 5. Corpus de règles et index

| Mesure | Valeur |
|---|---|
| Fichiers lus | 3 782 |
| Règles normalisées | 3 782 |
| Règles cibles exclues (holdout) | 5 |
| Règles indexées | 3 777 |
| Politique de découpage | une règle par document |
| Index | ChromaDB persistant, distance cosinus |

Règles cibles retirées :

| Scénario | rule_id | Titre |
|---|---|---|
| SC01 | `79f4ede3-402e-41c8-bc3e-ebbf5f162581` | HackTool - Empire PowerShell Launch Parameters |
| SC02 | `92626ddd-662c-49e3-ac59-f6535f12d189` | Scheduled Task Creation Via Schtasks.EXE |
| SC03 | `20f0ee37-5942-4e45-b7d5-c5b5db9df5cd` | CurrentVersion Autorun Keys Modification |
| SC04 | `66b6be3d-55d0-4f47-9855-d69df21740ea` | Local User Creation |
| SC05 | `5ef9853e-4d0e-4a70-846f-a9ca37d876da` | Potential Credential Dumping Activity Via LSASS |

## 6. Modèle d'embedding

`sentence-transformers/all-MiniLM-L6-v2` (384 dimensions, CPU), révision
`1110a243fdf4706b3f48f1d95db1a4f5529b4d41` épinglée dans `config.yaml`. En cas
d'absence hors ligne, l'encodeur de repli à hachage `hashing-384-fallback@v1` est
utilisé ; son nom est toujours consigné dans `manifest.json` et dans les résultats.
