# Rapport d'export - SC04_etendu (v2)

- Origine : `rag_llm`
- Modele : `qwen2.5-coder:3b`
- Prompt : `sigma-prompt-v3-structured`
- Cree le : `2026-12-26T11:46:08.259449+00:00`

## Validation

- YAML : OK
- Schema : OK
- pySigma : OK
- Sous-ensemble : OK

## Tests

| TP | FP | TN | FN | Precision | Rappel | F1 |
|---|---|---|---|---|---|---|
| 2 | 0 | 251 | 0 | 1.00 | 1.00 | 1.00 |

## Preuves (evidence)

- type=retrieved_rule, rule_id=1bbf25b9-8038-4154-a50b-118f2a32be27, titre=Suspicious Windows ANONYMOUS LOGON Local Account Created, similarite=0.6957
- type=retrieved_rule, rule_id=7b449a5e-1db5-4dd0-a2dc-4e3a67282538, titre=Hidden Local User Creation, similarite=0.6789
- type=retrieved_rule, rule_id=5af54681-df95-4c26-854f-2565e13cfab0, titre=Successful Account Login Via WMI, similarite=0.5051
- type=retrieved_rule, rule_id=f6c68d5f-e101-4b86-8c84-7d96851fd65c, titre=T1047 Wmiprvse Wbemcomn DLL Hijack, similarite=0.4963

## YAML final

```yaml
title: SigmaForge AI - T1136.001 - SC04_etendu
id: 421dbab1-1ddf-586d-a416-8d5f46c46d8f
status: experimental
description: Creation d'un compte local via WMI (compte backdoor)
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
