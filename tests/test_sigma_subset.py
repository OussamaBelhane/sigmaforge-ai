"""Suite de conformite du sous-ensemble Sigma (tableau §05 de l'architecture).

Amorcee par le lot A pour verrouiller les codes attendus du contrat A+C ; le lot C
reprendra ce fichier (tests/test_sigma_subset.py) avec son matcher et son
validation/subset_check.py officiels. Un test par ligne du tableau, sans reseau,
sans modele, sans index, sans donnees OTRF.
"""
from __future__ import annotations

import yaml

from contract.models import AnnotatedEvent
from rag import deps
from tests.conftest import VALID_RULE
from validation.chain import validate
from validation.schema_validator import validate_schema


def _rule(detection: dict) -> str:
    data = yaml.safe_load(VALID_RULE)
    data["detection"] = detection
    return yaml.safe_dump(data, sort_keys=False)


def _matches(rule_yaml: str, event: dict) -> bool:
    res = validate(rule_yaml)
    assert res.yaml_ok and res.schema_ok and res.pysigma_ok and res.subset_ok, res.issues
    rule = deps.parse_sigma(rule_yaml)
    out = deps.score(rule, [AnnotatedEvent(index=0, label="malicious", source="test", event=event)])
    return out.tp == 1


def _refusal(rule_yaml: str, code: str) -> None:
    res = validate(rule_yaml)
    assert res.yaml_ok and res.schema_ok and res.pysigma_ok and not res.subset_ok
    assert [i.code for i in res.issues] == [code], res.issues
    assert res.issues[0].stage == "subset"


# ------------------------------------------------- constructions supportees
def test_supported_detection_map_is_and():
    rule = _rule({"selection": {"Image|endswith": "\\powershell.exe",
                                "CommandLine|contains": " -enc "},
                  "condition": "selection"})
    assert _matches(rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                           "CommandLine": "powershell.exe -enc AAAA"})
    assert not _matches(rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                               "CommandLine": "powershell.exe -Command Get-Date"})


def test_supported_value_list_is_or():
    rule = _rule({"selection": {"Image|endswith": ["\\powershell.exe", "\\pwsh.exe"]},
                  "condition": "selection"})
    assert _matches(rule, {"Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe"})
    assert not _matches(rule, {"Image": "C:\\Windows\\System32\\cmd.exe"})


def test_supported_selection_list_is_or():
    rule = _rule({"selection": [{"Image|endswith": "\\powershell.exe"},
                                {"CommandLine|contains": " -enc "}],
                  "condition": "selection"})
    assert _matches(rule, {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "tools -enc AAAA"})
    assert not _matches(rule, {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "tools -query"})


def test_supported_boolean_and_or_not_parentheses():
    rule = _rule({
        "selection": {"Image|endswith": "\\powershell.exe"},
        "filter": {"CommandLine|contains": " -enc "},
        "other": {"CommandLine|contains": " -file "},
        "condition": "selection and not (filter or other)",
    })
    base = {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}
    assert _matches(rule, {**base, "CommandLine": "powershell.exe -Command Get-Date"})
    assert not _matches(rule, {**base, "CommandLine": "powershell.exe -enc AAAA"})
    assert not _matches(rule, {**base, "CommandLine": "powershell.exe -file x.ps1"})


def test_supported_one_of_selection_wildcard():
    rule = _rule({
        "selection_a": {"Image|endswith": "\\powershell.exe"},
        "selection_b": {"CommandLine|contains": " -enc "},
        "condition": "1 of selection*",
    })
    assert _matches(rule, {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "tool -enc AAAA"})
    assert not _matches(rule, {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "tool /c dir"})


def test_supported_all_of_them():
    rule = _rule({
        "selection_a": {"Image|endswith": "\\powershell.exe"},
        "selection_b": {"CommandLine|contains": " -enc "},
        "condition": "all of them",
    })
    assert _matches(rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                           "CommandLine": "powershell.exe -enc AAAA"})
    assert not _matches(rule, {"Image": "C:\\Windows\\System32\\cmd.exe",
                               "CommandLine": "tool -enc AAAA"})


def test_supported_string_operators():
    rule = _rule({"selection": {"CommandLine|startswith": "powershell.exe",
                                "Image|endswith": "\\powershell.exe",
                                "CommandLine|contains": " -enc "},
                  "condition": "selection"})
    assert _matches(rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                           "CommandLine": "powershell.exe -enc AAAA"})
    assert not _matches(rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                               "CommandLine": "cmd /c powershell.exe -enc AAAA"})


def test_supported_all_and_cased_modifiers():
    rule = _rule({"selection": {"CommandLine|contains|all": ["Invoke-Expression", "DownloadString"],
                                "Image|endswith|cased": "\\PowerShell.EXE"},
                  "condition": "selection"})
    assert _matches(rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE",
                           "CommandLine": "Invoke-Expression (DownloadString 'http://x')"})
    assert not _matches(rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                               "CommandLine": "Invoke-Expression (DownloadString 'http://x')"})


# ------------------------------------------------- constructions refusees
def test_refused_base64offset_code():
    _refusal(_rule({"selection": {"CommandLine|base64offset|contains": "SQBFAFgA"},
                    "condition": "selection"}), "SIGMA-B64")


def test_refused_base64_code():
    _refusal(_rule({"selection": {"CommandLine|base64|contains": "SQBFAFgA"},
                    "condition": "selection"}), "SIGMA-B64")


def test_refused_windash_code():
    _refusal(_rule({"selection": {"CommandLine|windash|contains": "-enc"},
                    "condition": "selection"}), "SIGMA-WINDASH")


def test_refused_expand_code():
    _refusal(_rule({"selection": {"CommandLine|expand|contains": "%TEMP%\\x.exe"},
                    "condition": "selection"}), "SIGMA-EXPAND")


def test_refused_fieldref_code():
    _refusal(_rule({"selection": {"CommandLine|fieldref|contains": "Image"},
                    "condition": "selection"}), "SIGMA-EXPAND")


def test_refused_aggregation_code():
    _refusal(_rule({"selection": {"TargetUserName|contains": "adm"},
                    "condition": "selection | count() by TargetUserName > 5"}), "SIGMA-AGG")


def test_aggregation_passes_schema_stage():
    rule = _rule({"selection": {"TargetUserName|contains": "adm"},
                  "condition": "selection | count() by TargetUserName > 5"})
    assert validate_schema(yaml.safe_load(rule)) == []


def test_refused_near_correlation_code():
    _refusal(_rule({"selection": {"TargetUserName|contains": "adm"},
                    "condition": "selection | near TargetUserName"}), "SIGMA-CORR")


def test_near_correlation_passes_schema_stage():
    rule = _rule({"selection": {"TargetUserName|contains": "adm"},
                  "condition": "selection | near TargetUserName"})
    assert validate_schema(yaml.safe_load(rule)) == []


def test_refused_timeframe_code():
    _refusal(_rule({"selection": {"EventID": 4720},
                    "timeframe": "5m",
                    "condition": "selection"}), "SIGMA-CORR")


def test_timeframe_passes_schema_stage():
    rule = _rule({"selection": {"EventID": 4720},
                  "timeframe": "5m",
                  "condition": "selection"})
    assert validate_schema(yaml.safe_load(rule)) == []
