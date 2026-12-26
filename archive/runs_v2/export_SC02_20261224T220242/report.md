# Rapport d'export - SC02 (v1)

- Origine : `rag_llm`
- Modele : `llama3.2:3b`
- Prompt : `sigma-prompt-v1`
- Cree le : `2026-12-24T22:02:42.396703+00:00`

## Validation

- YAML : OK
- Schema : OK
- pySigma : OK
- Sous-ensemble : OK

## Tests

| TP | FP | TN | FN | Precision | Rappel | F1 |
|---|---|---|---|---|---|---|
| 13 | 0 | 956 | 0 | 1.00 | 1.00 | 1.00 |

## Preuves (evidence)

- type=retrieved_rule, rule_id=89ca78fd-b37c-4310-b3d3-81a023f83936, titre=Schtasks Creation Or Modification With SYSTEM Privileges, similarite=0.8024
- type=retrieved_rule, rule_id=81325ce1-be01-4250-944f-b4789644556f, titre=Schedule Task Creation From Env Variable Or Potentially Suspicious Path Via Schtasks.EXE, similarite=0.7988
- type=retrieved_rule, rule_id=f91e51c9-f344-4b32-969b-0b6f6b8537d4, titre=Renamed Schtasks Execution, similarite=0.7927
- type=retrieved_rule, rule_id=7a02e22e-b885-4404-b38b-1ddc7e65258a, titre=Suspicious Schtasks Schedule Type With High Privileges, similarite=0.7923

## YAML final

```yaml
title: SigmaForge draft - T1053.005
id: 5f2d4d23-1234-4567-8901-0123456789ab
status: experimental
description: Creation de tache planifiee de persistance via schtasks.exe
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: /Create
    Image|contains: schtasks.exe
  condition: selection
tags:
- attack.t1053.005
level: medium
```
