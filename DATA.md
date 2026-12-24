# DATA.md — Données de SigmaForge AI (lot A, REQ-13 · REQ-04)

## 0. Jeu de données actif : v2 (24 décembre 2026)

| Fichier | Technique | Événements | Attaques | Normaux | Machines |
|---|---|---|---|---|---|
| `SC01.json` | T1059.001 PowerShell | 200 | 16 | 184 | 4 |
| `SC02.json` | T1053.005 Tâche planifiée | 969 | 13 | 956 | 9 |
| `SC03.json` | T1547.001 Clé de registre Run | 2 013 | 13 | 2 000 | 11 |
| `SC04.json` | T1136.001 Création de compte | 2 013 | 13 | 2 000 | 18 |
| `SC05.json` | T1003.001 Accès à LSASS | 2 013 | 14 | 1 999 | 6 |
| **Total** | | **7 208** | **69** | **7 139** | |

- **Origine :** les 7 208 événements ont été retrouvés dans leur source publique (`scripts/verify_sources.py`, résultat dans `data/verification_sources.json`).
- **Label :** un événement est une attaque si et seulement si la règle SigmaHQ cible le détecte.
- **Écartés :** 8 événements dont le label aurait été trompeur, avec la raison de chacun dans `data/evenements_ecartes.json`.
- **Exemples et test :** l'IA voit au plus 8 attaques par scénario. Les autres ne lui sont jamais montrées ; `experiments/llm_eval.py` les compte à part.
- **Limite :** « normal » veut dire « non détecté par la règle cible ». Les traces viennent de laboratoires d'attaque, donc certains de ces événements peuvent appartenir à une autre étape d'une attaque.
- **`SC04_etendu.json` :** scénario de démonstration (253 événements, 2 attaques). Le compte `toby` n'est pas dans SC04.

Les sections 3 à 5 ci-dessous décrivent aussi le jeu **v1** (983 événements, 14 attaques), conservé dans `data/scenarios/v1/` et utilisé par les résultats du 21 décembre.

## 1. Sources

| Source | Version | Licence | Usage | Récupération |
|---|---|---|---|---|
| `SigmaHQ/sigma` | commit `5ba74f214919cf937f1f1c37ea0044940913eca0` (épinglé dans `config.yaml`, consigné dans `manifest.json`) | **Detection Rule License 1.1** | Corpus indexé pour la recherche (F1) | `scripts/fetch_data.sh` |
| `OTRF/Security-Datasets` | commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` (épinglé dans `config.yaml` section `otrf`, zips vérifiés par SHA-256) | **MIT** | Traces réelles, jeux v1 et v2 | `scripts/fetch_data.sh` → `scripts/fetch_otrf.py` |
| `splunk/attack_data` | commit `5950536c6392deaf5332da997ce41c48f4ac4e05` | **Apache 2.0** | Traces réelles, jeu v2 (SC02, SC03, SC04) | `scripts/verify_sources.py` |
| `mdecrevoisier/EVTX-to-MITRE-Attack` | commit `474856008f037ccd42753f02a631b42690195829` | **CC0 1.0** | Traces réelles, jeu v2 (SC04) | `scripts/verify_sources.py` |

Les zips OTRF sont téléchargés dans `data/otrf/` (ignoré par Git) puis lus par `scripts/build_dataset.py`. Chaque événement est copié tel quel : aucune modification, aucun champ inventé. Les labels `malicious` et `benign` sont ajoutés par le script d'extraction.

| Dataset OTRF | Zip source | Scénarios |
|---|---|---|
| `SDWIN-190518210652` | `empire_psexec_dcerpc_tcp_svcctl.zip` | SC01 |
| `SDWIN-190518211456` | `empire_psremoting_stager.zip` | SC01 |
| `SDWIN-190518210125` | `empire_smbexec_dcerpc_smb_svcctl.zip` | SC01 |
| `SDWIN-190518213907` | `empire_msbuild_dcerpc_wmi_smb.zip` | SC01 |
| `SDWIN-190319024742` | `empire_schtasks_creation_standard_user.zip` | SC02 |
| `SDWIN-200921175806` | `empire_schtasks_creation_execution_elevated_user.zip` | SC02 |
| `SDWIN-190319023812` | `empire_persistence_registry_modification_run_keys_standard_user.zip` | SC03 |
| `SDWIN-200914080546` | `empire_wmic_add_user_backdoor.zip` | SC04 |
| `SDWIN-201018225619` | `cmd_lsass_memory_dumpert_syscalls.zip` | SC05 |
| `SDWIN-201018195009` | `psh_lsass_memory_dump_comsvcs.zip` | SC05 |

La licence DRL 1.1 de SigmaHQ et la licence MIT d'OTRF sont citées dans `NOTICE`.

Dossiers SigmaHQ ingérés : `rules`, `rules-emerging-threats`, `rules-threat-hunting`, `rules-dfir`, `rules-compliance`. Les dossiers `deprecated`, `unsupported` et `rules-placeholder` sont exclus, car ils ne contiennent pas de règles exploitables telles quelles.

## 2. Corpus de règles (index)

| Mesure | Valeur |
|---|---|
| Fichiers lus | 3 782 |
| Règles normalisées (`SigmaDocument`, 7 champs) | 3 782 |
| Erreurs d'analyse | 0 |
| Règles cibles exclues (L1) | 5 |
| **Règles indexées** | **3 777 = 3 782 − 5** |
| Politique de découpage | `one_rule_per_document` |
| Index | ChromaDB persistant, `data/chroma/`, distance cosinus |

## 3. Partition

| Partie | Contenu | Où |
|---|---|---|
| Index de recherche | Toutes les règles SigmaHQ **sauf** les cinq règles cibles | `data/chroma/` |
| Tenu à l'écart (holdout) | Une règle de référence par scénario, retirée **avant** la construction de l'index | `data/holdout_manifest.json` (identifiant, chemin, empreinte SHA-256) |
| Jeu de test | Les événements annotés SC01 à SC05 (traces publiques réelles) | `data/scenarios/` |
| Évaluation du retrieval | Vingt requêtes annotées à la main | `data/eval/retrieval_queries.json` |
| Rapport d'annotation | Justification de chaque label, source, horodatage et vérification de la règle cible | `data/annotation_report.json` (généré par `scripts/build_annotation_report.py`) |
| Index **sans** garde-fou | Les 3 782 règles, cibles comprises. Utilisé **uniquement** par `experiments/leakage.py` | `data/chroma_leaky/` |

Règles cibles (holdout) :

| Scénario | rule_id | Titre |
|---|---|---|
| SC01 | `79f4ede3-402e-41c8-bc3e-ebbf5f162581` | HackTool - Empire PowerShell Launch Parameters |
| SC02 | `92626ddd-662c-49e3-ac59-f6535f12d189` | Scheduled Task Creation Via Schtasks.EXE |
| SC03 | `20f0ee37-5942-4e45-b7d5-c5b5db9df5cd` | CurrentVersion Autorun Keys Modification |
| SC04 | `66b6be3d-55d0-4f47-9855-d69df21740ea` | Local User Creation |
| SC05 | `5ef9853e-4d0e-4a70-846f-a9ca37d876da` | Potential Credential Dumping Activity Via LSASS |

SC01 utilise `HackTool - Empire PowerShell Launch Parameters` (règle SigmaHQ `attack.t1059.001`) : c'est la règle cible qui correspond aux événements PowerShell encodés réels des traces OTRF `empire_launcher_vbs.zip`.

## 4. Schéma des scénarios

*Tableau du jeu v1.* Un fichier par scénario, conforme au modèle `Scenario` du contrat (`scenario_id`, `technique`, `description`, `logsource`, `events[{index, label, source, event}]`). Le champ `source` de chaque événement suit le format `otrf/Security-Datasets@<commit>/<dataset_id>/<zip>#L<ligne>`.

| Fichier | Technique | Logsource | Hôte | Fenêtre temporelle | Événements | Positifs / négatifs |
|---|---|---|---|---|---|---|
| `SC01.json` | T1059.001 PowerShell | process_creation / windows | WORKSTATION6.theshire.local | 2020-09-20 | 28 | 7 / 21 |
| `SC02.json` | T1053.005 Scheduled Task | process_creation / windows | WORKSTATION5.theshire.local | 2020-09-21 | 210 | 2 / 208 |
| `SC03.json` | T1547.001 Registry Run Key | registry_set / windows | WORKSTATION5.theshire.local | 2020-09-04 | 401 | 1 / 400 |
| `SC04.json` | T1136.001 Local Account | windows / security (EID 4720) | WORKSTATION6.theshire.local | 2020-09-14 | 232 | 1 / 231 |
| `SC05.json` | T1003.001 LSASS Access | process_access / windows | WORKSTATION5 | 2020-10-18 | 112 | 3 / 109 |

**L2 :** chaque scénario garde un seul logsource, un seul hôte et une chronologie triée. Les négatifs sont des événements réels OTRF normaux du même hôte : processus de services Windows et d'Office (`OfficeC2RClient`, `WmiPrvSE`, `wsmprovhost`, `svchost`, `SearchIndexer`, `logman` de l'agent Azure, `smss`, `MpCmdRun`, `sppsvc`, `taskhostw`, `TrustedInstaller`, `NGenTask`), écritures de registre système (`W32Time`, `VFUProvider`, `Explorer`, `WindowsAzureGuestAgent`), événements Security de comptes de service (`LOCAL SERVICE`, `WORKSTATION6$`), accès mémoire hors LSASS (masques `0x1000`, `0x1410`, `0x2000`). Les positifs sont les événements OTRF réels de la technique visée : cinq lancements PowerShell encodés par Empire via PsExec/PSRemoting/SMBExec/MSBuild, deux créations de tâches `schtasks.exe /Create`, la clé `Run\Updater`, la création du compte local `backdoor` (EID 4720) et trois accès LSASS `0x1fffff` avec `dbgcore.dll`. Le nombre de positifs reste faible (1 à 7) car un scénario OTRF réel contient une ou quelques actions malveillantes : aucune duplication ni événement synthétique n'est utilisé pour gonfler les comptes.

> ℹ️ **Statut : traces OTRF réelles.** Tous les événements sont extraits sans modification des zips OTRF épinglés (`source = "otrf/Security-Datasets@..."`). L'annotation commune A+B+C doit valider les labels avant la passe unique du J10. `python scripts/build_dataset.py --check` vérifie le contrat, les effectifs, les labels, l'unicité de l'hôte et la provenance OTRF.

## 5. Reconstruction depuis zéro

```bash
bash scripts/fetch_data.sh              # SigmaHQ au commit épinglé + zips OTRF vérifiés SHA-256
python scripts/import_dataset.py DOSSIER # intègre le jeu v2 dans data/scenarios/
python scripts/verify_sources.py         # prouve l'origine de chaque événement v2
python scripts/build_dataset.py --check  # vérifie les jeux v2 et v1
python scripts/build_dataset.py --force # régénère le jeu v1 depuis les traces OTRF
python scripts/build_index.py           # garde-fou (exclude_holdout de C) PUIS ChromaDB + holdout_manifest.json
python scripts/build_index.py --leaky   # index sans garde-fou, pour l'ablation de fuite seulement
```

`scripts/fetch_otrf.py` lit la section `otrf` de `config.yaml` (commit, chemins, SHA-256) et télécharge les 10 zips dans `data/otrf/`. `scripts/build_dataset.py` refuse de reconstruire si un zip manque ou si son empreinte est incorrecte.

`build_index.py` vérifie que `exclude_holdout()` retourne exactement les cinq `rule_id` triés de `config.yaml`, et refuse de construire si un identifiant exclu est encore présent. L'index sans garde-fou exige explicitement `allow_leaky=True`.

## 6. Modèle d'embedding

`sentence-transformers/all-MiniLM-L6-v2` (384 dimensions, CPU), révision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41` épinglée dans `config.yaml` (`embedding.revision`). Il est choisi plutôt qu'un modèle multilingue plus lourd, à cause de la contrainte de disque et de l'absence de GPU.

Si le modèle n'est pas disponible hors ligne, un encodeur de repli à hachage (`hashing-384-fallback@v1`, 384 dimensions) est utilisé, et son nom est écrit dans `manifest.json`. **Aucun chiffre ne doit être publié sans le nom de l'encodeur.**
