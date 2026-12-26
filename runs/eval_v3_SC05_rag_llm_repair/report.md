# Rapport d'export - SC05 (v1)

- Origine : `rag_llm`
- Modele : `qwen2.5-coder:3b`
- Prompt : `sigma-prompt-v3-structured`
- Cree le : `2026-12-26T11:30:34.610752+00:00`

## Validation

- YAML : OK
- Schema : OK
- pySigma : OK
- Sous-ensemble : OK

## Tests

| TP | FP | TN | FN | Precision | Rappel | F1 |
|---|---|---|---|---|---|---|
| 6 | 0 | 1552 | 0 | 1.00 | 1.00 | 1.00 |

## Preuves (evidence)

- type=retrieved_rule, rule_id=aa35a627-33fb-4d04-a165-d33b4afca3e8, titre=Remote LSASS Process Access Through Windows Remote Management, similarite=0.8085
- type=retrieved_rule, rule_id=472159c5-31b9-4f56-b794-b766faa8b0a7, titre=Suspicious LSASS Access Via MalSecLogon, similarite=0.8079
- type=retrieved_rule, rule_id=e5b33f7d-eb93-48b6-9851-09e1e610b6d7, titre=Credential Dumping Attempt Via WerFault, similarite=0.7976
- type=retrieved_rule, rule_id=fa34b441-961a-42fa-a100-ecc28c886725, titre=LSASS Access From Program In Potentially Suspicious Folder, similarite=0.7973

## YAML final

```yaml
title: SigmaForge AI - T1003.001 - SC05
id: 502ab549-14f8-570f-8e73-e391686ce51b
status: experimental
description: Acces memoire au processus LSASS (credential dumping)
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: lsass.exe
    GrantedAccess:
    - '0x1438'
    - '0x1fffff'
  condition: selection
tags:
- attack.t1003.001
level: medium
```
