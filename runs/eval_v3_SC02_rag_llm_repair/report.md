# Rapport d'export - SC02 (v1)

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
| 5 | 6 | 376 | 0 | 0.45 | 1.00 | 0.62 |

### Faux positifs
- evenement 464 : selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*" (evenement benin detecte par selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*")
- evenement 466 : selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*" (evenement benin detecte par selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*")
- evenement 662 : selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*" (evenement benin detecte par selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*")
- evenement 663 : selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*" (evenement benin detecte par selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*")
- evenement 742 : selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*" (evenement benin detecte par selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*")
- evenement 743 : selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*" (evenement benin detecte par selection.Image|endswith = "*schtasks.exe"; selection.CommandLine|contains = "*schtasks*")

## Preuves (evidence)

- type=retrieved_rule, rule_id=89ca78fd-b37c-4310-b3d3-81a023f83936, titre=Schtasks Creation Or Modification With SYSTEM Privileges, similarite=0.8024
- type=retrieved_rule, rule_id=81325ce1-be01-4250-944f-b4789644556f, titre=Schedule Task Creation From Env Variable Or Potentially Suspicious Path Via Schtasks.EXE, similarite=0.7988
- type=retrieved_rule, rule_id=f91e51c9-f344-4b32-969b-0b6f6b8537d4, titre=Renamed Schtasks Execution, similarite=0.7927
- type=retrieved_rule, rule_id=7a02e22e-b885-4404-b38b-1ddc7e65258a, titre=Suspicious Schtasks Schedule Type With High Privileges, similarite=0.7923

## YAML final

```yaml
title: SigmaForge AI - T1053.005 - SC02
id: 0f14e655-b364-5754-967a-77e09893cc15
status: experimental
description: Creation de tache planifiee de persistance via schtasks.exe
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: schtasks.exe
    CommandLine|contains: schtasks
  condition: selection
tags:
- attack.t1053.005
level: medium
```
