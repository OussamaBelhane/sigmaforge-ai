import time

import pytest

from contract.models import LogSource, RetrievedRule, Scenario
from rag.embed import DIM, HashingEncoder, encode
from rag.index import build_index
from rag.ingest import ingest, load_sigmahq, normalize
from rag.retriever import Retriever, exact_score, scenario_query_text


def scen(tech="T1059.001", cat="process_creation", prod="windows", desc="encoded powershell"):
    return Scenario(scenario_id="T", technique=tech, description=desc,
                    logsource=LogSource(category=cat, product=prod))


# ---------------------------------------------------------------- ingest
def test_load_sigmahq_seven_fields(mini_repo):
    docs = load_sigmahq(mini_repo)
    assert len(docs) == 5                                  # la collection sans detection est ignoree
    for d in docs:
        assert d.id and d.title and d.path and isinstance(d.detection, dict)
        assert isinstance(d.logsource, LogSource) and isinstance(d.tags, list)
        assert d.description is not None


def test_ingest_reports_zero_errors(mini_repo):
    rep = ingest(mini_repo)
    assert rep.errors == [] and rep.files_seen == 6 and len(rep.skipped_non_rules) == 1


def test_ingest_reports_broken_yaml(mini_repo):
    (mini_repo / "rules" / "broken.yml").write_text("title: [unclosed\n", encoding="utf-8")
    assert len(ingest(mini_repo).errors) == 1


def test_normalize_requires_detection():
    with pytest.raises(ValueError):
        normalize({"title": "x", "logsource": {}})


def test_attack_techniques(mini_repo):
    d = next(x for x in load_sigmahq(mini_repo) if x.id.startswith("1111"))
    assert d.attack_techniques == ["t1059.001"]


# ---------------------------------------------------------------- embed
def test_encode_dimension_and_norm():
    v = encode(["powershell -enc", "schtasks /create"])
    assert len(v) == 2 and all(len(x) == DIM for x in v)
    assert abs(sum(a * a for a in v[0]) - 1.0) < 1e-6


def test_hashing_encoder_deterministic():
    e = HashingEncoder()
    assert e.encode_one("T1059.001 powershell") == e.encode_one("T1059.001 powershell")


# ---------------------------------------------------------------- index + garde-fou
def test_build_index_excludes_holdout(mini_repo, tmp_path):
    docs = load_sigmahq(mini_repo)
    held = ["11111111-1111-4111-8111-111111111111"]
    kept = [d for d in docs if d.id not in held]
    rep = build_index(kept, persist_dir=tmp_path / "chroma", excluded_ids=held,
                      total_before_holdout=len(docs))
    assert rep.indexed == len(docs) - 1


def test_build_index_refuses_leak(mini_repo, tmp_path):
    docs = load_sigmahq(mini_repo)
    with pytest.raises(ValueError, match="garde-fou"):
        build_index(docs, persist_dir=tmp_path / "c", excluded_ids=[docs[0].id],
                    total_before_holdout=len(docs))


def test_build_index_refuses_bad_partition(mini_repo, tmp_path):
    docs = load_sigmahq(mini_repo)
    with pytest.raises(ValueError, match="partition"):
        build_index(docs[1:], persist_dir=tmp_path / "c", excluded_ids=[],
                    total_before_holdout=len(docs))


def test_build_index_requires_explicit_leaky(mini_repo, tmp_path):
    docs = load_sigmahq(mini_repo)
    with pytest.raises(ValueError, match="allow_leaky"):
        build_index(docs, persist_dir=tmp_path / "c", excluded_ids=[],
                    total_before_holdout=len(docs))


# ---------------------------------------------------------------- retriever
@pytest.fixture
def retriever(mini_repo, tmp_path):
    docs = load_sigmahq(mini_repo)
    build_index(docs, persist_dir=tmp_path / "idx", excluded_ids=[],
                total_before_holdout=len(docs), allow_leaky=True)
    return Retriever(tmp_path / "idx")


def test_search_types_and_k(retriever):
    out = retriever.search(scen(), 4)
    assert len(out) == 4 and all(isinstance(r, RetrievedRule) for r in out)
    assert [r.similarity for r in out] == sorted((r.similarity for r in out), reverse=True)


def test_search_logsource_filter(retriever):
    out = retriever.search(scen(), 3)
    assert all(r.logsource.category == "process_creation" and r.logsource.product == "windows"
               for r in out)
    assert out[0].rule_id.startswith(("1111", "2222"))       # jeton exact T1059.001


def test_search_relaxes_filter_when_too_few(retriever):
    out = retriever.search(scen(tech="T1547.001", cat="registry_set", desc="run key"), 4)
    assert len(out) == 4 and out[0].rule_id.startswith("4444")


def test_search_under_one_second(retriever):
    t0 = time.perf_counter()
    retriever.search(scen(), 4)
    assert time.perf_counter() - t0 < 1.0


def test_exact_score():
    assert exact_score("T1059.001", ["attack.t1059.001"]) == 1.0
    assert exact_score("T1059.001", ["attack.t1059.003"]) == 0.5
    assert exact_score("T1059.001", ["attack.t1003.001"]) == 0.0


def test_query_text_contains_technique():
    assert "T1059.001" in scenario_query_text(scen())
