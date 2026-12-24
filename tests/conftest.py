"""Fixtures communes : aucun GPU, aucun Ollama, aucun index pre-construit, aucun reseau."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import rag.embed as embed  # noqa: E402

RULES = {
    "rules/windows/process_creation/ps_enc.yml": """
title: Encoded PowerShell
id: 11111111-1111-4111-8111-111111111111
description: Detects powershell launched with an encoded command
tags: [attack.execution, attack.t1059.001]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\\\powershell.exe'
    CommandLine|contains: ' -enc '
  condition: selection
level: high
""",
    "rules/windows/process_creation/ps_iex.yml": """
title: PowerShell IEX Download Cradle
id: 22222222-2222-4222-8222-222222222222
description: Detects Invoke-Expression download cradles in PowerShell
tags: [attack.execution, attack.t1059.001]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|contains: 'IEX('
  condition: selection
""",
    "rules/windows/process_creation/schtasks.yml": """
title: Schtasks Creation
id: 33333333-3333-4333-8333-333333333333
description: Scheduled task created via schtasks
tags: [attack.persistence, attack.t1053.005]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\\\schtasks.exe'
    CommandLine|contains: '/create'
  condition: selection
""",
    "rules/windows/registry/run_key.yml": """
title: Run Key Modification
id: 44444444-4444-4444-8444-444444444444
description: Autorun key written
tags: [attack.persistence, attack.t1547.001]
logsource: {category: registry_set, product: windows}
detection:
  selection:
    TargetObject|contains: '\\\\CurrentVersion\\\\Run\\\\'
  condition: selection
""",
    "rules/linux/sudo.yml": """
title: Sudo Shell
id: 55555555-5555-4555-8555-555555555555
description: sudo spawning a shell
tags: [attack.t1548.003]
logsource: {product: linux, category: process_creation}
detection:
  selection:
    Image|endswith: /sudo
  condition: selection
""",
    "rules/windows/process_creation/collection.yml": """
title: Not a rule (no detection)
id: 66666666-6666-4666-8666-666666666666
logsource: {product: windows}
""",
}


@pytest.fixture(autouse=True)
def offline_encoder(monkeypatch):
    enc = embed.HashingEncoder()
    monkeypatch.setattr(embed, "get_encoder", lambda: enc)
    return enc


@pytest.fixture
def mini_repo(tmp_path) -> Path:
    for rel, body in RULES.items():
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body.strip() + "\n", encoding="utf-8")
    return tmp_path


VALID_RULE = """
title: Test rule
id: 77777777-7777-4777-8777-777777777777
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\powershell.exe'
  condition: selection
level: medium
""".strip()
