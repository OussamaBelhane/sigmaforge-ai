# Rapport d'export - SC04 (v1)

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
| 5 | 0 | 800 | 0 | 1.00 | 1.00 | 1.00 |

## Preuves (evidence)

- type=retrieved_rule, rule_id=1bbf25b9-8038-4154-a50b-118f2a32be27, titre=Suspicious Windows ANONYMOUS LOGON Local Account Created, similarite=0.7326
- type=retrieved_rule, rule_id=7b449a5e-1db5-4dd0-a2dc-4e3a67282538, titre=Hidden Local User Creation, similarite=0.6776
- type=retrieved_rule, rule_id=c8b00925-926c-47e3-beea-298fd563728e, titre=Remote Access Tool Services Have Been Installed - Security, similarite=0.4395
- type=retrieved_rule, rule_id=8e5c03fa-b7f0-11ea-b242-07e0576828d9, titre=Denied Access To Remote Desktop, similarite=0.4368

## YAML final

```yaml
title: SigmaForge AI - T1136.001 - SC04
id: 21dc1d26-f681-557c-800f-01c6c5e2401c
status: experimental
description: Creation de compte local Windows (T1136.001)
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4720
    Channel: Security
  condition: selection
tags:
- attack.t1136.001
level: medium
```
