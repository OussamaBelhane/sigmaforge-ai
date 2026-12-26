# Rapport d'export - SC04 (v1)

- Origine : `rag_llm`
- Modele : `llama3.2:3b`
- Prompt : `sigma-prompt-v1`
- Cree le : `2026-12-22T23:27:59.488761+00:00`

## Validation

- YAML : OK
- Schema : OK
- pySigma : OK
- Sous-ensemble : OK

## Tests

| TP | FP | TN | FN | Precision | Rappel | F1 |
|---|---|---|---|---|---|---|
| 1 | 0 | 231 | 0 | 1.00 | 1.00 | 1.00 |

## Preuves (evidence)

- type=retrieved_rule, rule_id=1bbf25b9-8038-4154-a50b-118f2a32be27, titre=Suspicious Windows ANONYMOUS LOGON Local Account Created, similarite=0.6957
- type=retrieved_rule, rule_id=7b449a5e-1db5-4dd0-a2dc-4e3a67282538, titre=Hidden Local User Creation, similarite=0.6789
- type=retrieved_rule, rule_id=5af54681-df95-4c26-854f-2565e13cfab0, titre=Successful Account Login Via WMI, similarite=0.5051
- type=retrieved_rule, rule_id=f6c68d5f-e101-4b86-8c84-7d96851fd65c, titre=T1047 Wmiprvse Wbemcomn DLL Hijack, similarite=0.4963

## YAML final

```yaml
title: SigmaForge draft - T1136.001
id: 5f2d4d23-1234-4567-8901-0123456789ab
status: experimental
description: Creation d'un compte local via WMI (compte backdoor)
logsource:
  product: windows
  service: security
detection:
  selection:
    TargetUserName|contains: backdoor
    UserWorkstations|contains: '%%1793'
  condition: selection
tags:
- attack.t1136.001
level: medium
```
