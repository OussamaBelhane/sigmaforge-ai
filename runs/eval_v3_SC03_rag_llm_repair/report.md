# Rapport d'export - SC03 (v1)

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
| 4 | 0 | 800 | 1 | 1.00 | 0.80 | 0.89 |

## Preuves (evidence)

- type=retrieved_rule, rule_id=480421f9-417f-4d3b-9552-fd2728443ec8, titre=Wow6432Node Windows NT CurrentVersion Autorun Keys Modification, similarite=0.7325
- type=retrieved_rule, rule_id=b7916c2a-fa2f-4795-9477-32b731f70f11, titre=Registry Persistence via Explorer Run Key, similarite=0.7318
- type=retrieved_rule, rule_id=02ee49e2-e294-4d0f-9278-f5b3212fc588, titre=New RUN Key Pointing to Suspicious Folder, similarite=0.7317
- type=retrieved_rule, rule_id=b29aed60-ebd1-442b-9cb5-16a1d0324adb, titre=Wow6432Node CurrentVersion Autorun Keys Modification, similarite=0.7269

## YAML final

```yaml
title: SigmaForge AI - T1547.001 - SC03
id: 7829da61-87ba-5483-935b-c280554c06b2
status: experimental
description: Persistance par cle de registre Run CurrentVersion
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|contains:
    - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
    - HKU\S-1-5-21-3125456671-949036322-3048627137-1104\Software\Microsoft\Windows\CurrentVersion\Run
    - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
    Image|startswith:
    - C:\Windows\System32\reg.exe
    - C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
  condition: selection
tags:
- attack.t1547.001
level: medium
```
