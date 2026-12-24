from contract.models import Scenario
from experiments.leakage import _fmt, _ratios
from experiments.retrieval_eval import _run
from rag.config import path
from rag.index import build_index
from rag.ingest import load_sigmahq
from rag.retriever import Retriever


def test_ratios_na_convention():
    assert _ratios(0, 0, 5) == (None, 0.0, None)      # aucun positif produit -> precision n/a
    assert _ratios(0, 0, 0) == (None, None, None)
    p, r, f1 = _ratios(3, 1, 1)
    assert (p, r) == (0.75, 0.75) and abs(f1 - 0.75) < 1e-9
    assert _fmt(None) == "n/a" and _fmt(0.867) == "0.87"


def test_recall_at_k_and_holdout_cannot_count(mini_repo, tmp_path):
    docs = load_sigmahq(mini_repo)
    build_index(docs, persist_dir=tmp_path / "i", excluded_ids=[], total_before_holdout=len(docs),
                allow_leaky=True)
    r = Retriever(tmp_path / "i")
    q = [{"query_id": "Q1", "technique": "T1059.001", "description": "encoded powershell",
          "logsource": {"category": "process_creation", "product": "windows"},
          "relevant": ["11111111-1111-4111-8111-111111111111"]}]
    assert _run(r, q, set(), 4, True)["recall_at_k"] == 1.0
    held = {"11111111-1111-4111-8111-111111111111"}
    assert _run(r, q, held, 4, True)["recall_at_k"] == 0.0   # une regle exclue ne compte jamais


def test_scenarios_match_contract_and_counts():
    v2 = {"SC01": (200, 16), "SC02": (969, 13), "SC03": (2013, 13), "SC04": (2013, 13),
          "SC05": (2013, 14)}
    for sid, (n, attaques) in v2.items():
        s = Scenario.model_validate_json((path("scenarios") / f"{sid}.json").read_text("utf-8"))
        assert len(s.events) == n
        assert sum(e.label == "malicious" for e in s.events) == attaques

    v1 = {"SC01": 28, "SC02": 210, "SC03": 401, "SC04": 232, "SC05": 112}
    for sid, n in v1.items():
        s = Scenario.model_validate_json((path("scenarios") / "v1" / f"{sid}.json").read_text("utf-8"))
        assert len(s.events) == n
        hosts = {e.event.get("Hostname") or e.event.get("Computer") for e in s.events}
        assert len(hosts) == 1    # L2 : meme hote (champ Hostname des traces OTRF)
