# Rapport d'export - SC01 (v1)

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
| 5 | 1 | 82 | 0 | 0.83 | 1.00 | 0.91 |

### Faux positifs
- evenement 117 : selection.Image|endswith = "*cmd.exe"; selection.CommandLine|contains = "*cmd*" (evenement benin detecte par selection.Image|endswith = "*cmd.exe"; selection.CommandLine|contains = "*cmd*")

## Preuves (evidence)

- type=retrieved_rule, rule_id=e32d4572-9826-4738-b651-95fa63747e8a, titre=Base64 Encoded PowerShell Command Detected, similarite=0.8087
- type=retrieved_rule, rule_id=fdb62a13-9a81-4e5c-a38f-ea93a16f6d7c, titre=PowerShell Base64 Encoded FromBase64String Cmdlet, similarite=0.8028
- type=retrieved_rule, rule_id=fb843269-508c-4b76-8b8d-88679db22ce7, titre=Suspicious Execution of Powershell with Base64, similarite=0.7953
- type=retrieved_rule, rule_id=ca2092a1-c273-4878-9b4b-0d60115bf5ea, titre=Suspicious Encoded PowerShell Command Line, similarite=0.7923

## YAML final

```yaml
title: SigmaForge AI - T1059.001 - SC01
id: dff0de93-041a-5995-885a-8581ef1d4e25
status: experimental
description: Empire PowerShell launcher avec commande encodee base64
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
    - powershell.exe
    - cmd.exe
    CommandLine|contains:
    - powershell
    - cmd
  condition: selection
tags:
- attack.t1059.001
level: medium
```
