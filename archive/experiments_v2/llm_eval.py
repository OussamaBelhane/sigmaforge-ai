"""Evaluation de l'IA locale sur les cinq scenarios (retrieval -> LLM -> validation -> test).

Les attaques sont separees en deux groupes : celles montrees au modele dans le prompt
(8 au maximum) et celles qu'il n'a jamais vues. Seul le second groupe mesure la
generalisation. Toutes les passes sont ecrites, bonnes ou mauvaises.

    python -m experiments.llm_eval [NOMBRE_DE_PASSES]
Sortie : experiments/out/llm_eval.json
"""
from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone

from experiments.leakage import _fmt, _ratios, load_scenarios
from llm import ollama_client
from llm.generator import LlmGenerator
from prompts.sigma_v1 import PROMPT_VERSION, select_examples
from rag import deps
from rag.config import load_config, path
from rag.embed import encoder_id
from rag.retriever import Retriever
from testing.matcher import match
from validation.chain import validate


def evaluate(scenario, retriever, generator, k: int) -> dict:
    row = {"scenario_id": scenario.scenario_id, "erreur": None, "scored": False}
    start = time.perf_counter()
    try:
        retrieved = retriever.search(scenario, k)
        row["retrieved"] = [r.rule_id for r in retrieved]
        row["rule_yaml"] = generator.generate(scenario, retrieved, [])
        row["secondes"] = round(time.perf_counter() - start, 1)
        val = validate(row["rule_yaml"])
        row["validation"] = val.model_dump(mode="json")
        if val.subset_ok:
            rule = deps.parse_sigma(row["rule_yaml"])
            out = deps.score(rule, scenario.events)
            vues = {e.index for e in select_examples(scenario) if e.label == "malicious"}
            attaques = [e for e in scenario.events if e.label == "malicious"]
            trouvees = {e.index for e in attaques if match(rule, e.event)}
            p, r, f1 = _ratios(out.tp, out.fp, out.fn)
            row.update(scored=True, tp=out.tp, fp=out.fp, tn=out.tn, fn=out.fn,
                       precision=p, recall=r, f1=f1,
                       vues=len(vues), vues_trouvees=len(vues & trouvees),
                       jamais_vues=len(attaques) - len(vues), jamais_vues_trouvees=len(trouvees - vues))
    except Exception as exc:  # noqa: BLE001 - l'echec est un resultat, il est ecrit tel quel
        row["secondes"] = round(time.perf_counter() - start, 1)
        row["erreur"] = f"{type(exc).__name__}: {exc}"
        row["reponse_brute"] = generator.last_raw
    return row


def main(passes: int) -> int:
    k = int(load_config()["retrieval"]["k"])
    retriever, scenarios = Retriever(path("chroma")), load_scenarios()
    result = {"created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "model": ollama_client._model(), "prompt_version": PROMPT_VERSION, "k": k, "passes": []}
    dest = path("leakage").with_name("llm_eval.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    for n in range(passes):
        rows = []
        result["passes"].append(rows)
        for sc in scenarios:
            row = evaluate(sc, retriever, LlmGenerator(), k)
            rows.append(row)
            print(f"passe {n + 1} {sc.scenario_id} {row['secondes']}s " + (
                f"TP={row['tp']} FP={row['fp']} TN={row['tn']} FN={row['fn']} F1={_fmt(row['f1'])} "
                f"jamais vues {row['jamais_vues_trouvees']}/{row['jamais_vues']}" if row["scored"]
                else f"non note : {row['erreur'] or 'regle refusee par la validation'}"), flush=True)
            result.update(encoder=encoder_id(), processeur=ollama_client.processor_label())
            dest.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 3))
