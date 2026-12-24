import yaml

from contract.models import ValidationResult
from tests.conftest import VALID_RULE
from validation.chain import validate
from validation.schema_validator import validate_schema
from validation.yaml_validator import validate_yaml


def codes(issues):
    return [i.code for i in issues]


# ---------------------------------------------------------------- etage YAML
def test_yaml_ok():
    assert validate_yaml(VALID_RULE) == []


def test_yaml_syntax_with_line():
    issues = validate_yaml("title: x\ndetection: [a, b\n")
    assert codes(issues) == ["YAML-SYNTAX"] and issues[0].line is not None


def test_yaml_alias_refused():
    bomb = "a: &a [x, x]\nb: *a\n"
    assert "YAML-ALIAS" in codes(validate_yaml(bomb))


def test_yaml_size_refused():
    assert codes(validate_yaml("title: " + "x" * 70000)) == ["YAML-SIZE"]


def test_yaml_empty_and_root():
    assert codes(validate_yaml("   ")) == ["YAML-EMPTY"]
    assert codes(validate_yaml("- a\n- b\n")) == ["YAML-ROOT"]


def test_yaml_multidoc():
    assert codes(validate_yaml("a: 1\n---\nb: 2\n")) == ["YAML-MULTIDOC"]


def test_yaml_stage_label():
    assert all(i.stage == "yaml" for i in validate_yaml("a: &x 1"))


# ---------------------------------------------------------------- etage schema
def test_schema_ok():
    assert validate_schema(yaml.safe_load(VALID_RULE)) == []


def test_schema_detection_missing():
    d = yaml.safe_load(VALID_RULE)
    del d["detection"]
    assert "SCHEMA-DETECTION" in codes(validate_schema(d))


def test_schema_condition_missing():
    d = yaml.safe_load(VALID_RULE)
    del d["detection"]["condition"]
    assert "SCHEMA-DETECTION" in codes(validate_schema(d))


def test_schema_condition_unknown_selection():
    d = yaml.safe_load(VALID_RULE)
    d["detection"]["condition"] = "selection and not filter"
    assert "SCHEMA-DETECTION" in codes(validate_schema(d))


def test_schema_logsource_empty():
    d = yaml.safe_load(VALID_RULE)
    d["logsource"] = {}
    assert "SCHEMA-LOGSOURCE" in codes(validate_schema(d))


def test_schema_logsource_incoherent():
    d = yaml.safe_load(VALID_RULE)
    d["logsource"] = {"category": "registry_set", "product": "linux"}
    assert "SCHEMA-LOGSOURCE" in codes(validate_schema(d))
    d["logsource"] = {"product": "linux", "service": "security"}
    assert "SCHEMA-LOGSOURCE" in codes(validate_schema(d))


def test_schema_required_title_and_types():
    d = yaml.safe_load(VALID_RULE)
    del d["title"]
    d["level"] = "urgent"
    c = codes(validate_schema(d))
    assert "SCHEMA-REQUIRED" in c and "SCHEMA-TYPE" in c


def test_schema_bad_uuid():
    d = yaml.safe_load(VALID_RULE)
    d["id"] = "pas-un-uuid"
    assert "SCHEMA-TYPE" in codes(validate_schema(d))


# ---------------------------------------------------------------- orchestrateur
def test_chain_all_flags_on_valid_rule():
    r = validate(VALID_RULE)
    assert isinstance(r, ValidationResult)
    assert (r.yaml_ok, r.schema_ok, r.pysigma_ok, r.subset_ok) == (True, True, True, True)


def test_chain_stops_at_yaml():
    r = validate("a: &x 1\nb: *x\n")
    assert not r.yaml_ok and not r.schema_ok and r.issues[0].stage == "yaml"


def test_chain_stops_at_schema():
    r = validate("title: x\nlogsource: {product: windows}\n")
    assert r.yaml_ok and not r.schema_ok and not r.pysigma_ok


def test_chain_subset_refusal_from_lot_c():
    rule = VALID_RULE.replace("Image|endswith", "CommandLine|windash|contains")
    r = validate(rule)
    assert r.pysigma_ok and not r.subset_ok and r.issues[-1].stage == "subset"


def test_chain_never_raises_on_garbage():
    for junk in ["", "\x00\x01", "{{{{", "title: 1\ndetection: 3\nlogsource: 4", "- 1"]:
        assert isinstance(validate(junk), ValidationResult)


def test_chain_calls_lot_c_check_subset(monkeypatch):
    import rag.deps as deps
    called = []
    monkeypatch.setattr(deps, "check_subset", lambda rule: called.append(rule) or [])
    assert validate(VALID_RULE).subset_ok and len(called) == 1
