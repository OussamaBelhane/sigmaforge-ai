"""Partition stricte developpement / test du jeu actif (v3).

Objectif : le jeu de developpement sert au prompt, aux exemples et a la boucle de
reparation ; le jeu de test n'est jamais transmis au LLM ni utilise pour choisir une
regle. Aucun evenement n'appartient aux deux ensembles.

Strategie de partition (figee avant l'evaluation) :
- les positifs sont groupes par hote ; les hotes positifs choisis pour le test sont
  totalement retires du developpement (tous leurs evenements, positifs et negatifs) ;
- les negatifs supplementaires du test sont tires de facon deterministe (SHA-256)
  parmi les negatifs restants du developpement, sans recouvrement ;
- l'objectif est d'environ 40 % des positifs et des negatifs au test, avec au moins
  un positif de chaque cote.

Le manifeste produit contient les listes d'index, les comptes, les hotes et les
empreintes SHA-256. Il ne contient aucun contenu d'evenement supplementaire.
"""
from __future__ import annotations

import hashlib
import json
import random
from itertools import combinations
from typing import Any

from contract.models import Scenario

SCENARIO_IDS = ("SC01", "SC02", "SC03", "SC04", "SC05")
SEED = 20261224
MAX_NEG_TEST = 800


def host_of(event: dict[str, Any]) -> str:
    return str(event.get("Hostname") or event.get("Computer") or "unknown")


def sha256_indices(indices: list[int]) -> str:
    payload = ",".join(str(i) for i in sorted(indices)).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def _target_pos(n_pos: int) -> int:
    # Environ 40 % des positifs au test, au moins 3 (si possible), et jamais tout.
    return max(1, min(n_pos - 1, round(0.40 * n_pos))) if n_pos > 1 else 0


def choose_test_hosts(host_counts: dict[str, int]) -> set[str]:
    """Choisit un sous-ensemble d'hotes positifs proche de la cible de 40 %."""
    total = sum(host_counts.values())
    target = _target_pos(total)
    hosts = sorted(host_counts)
    if len(hosts) < 2 or target <= 0:
        return set()
    best: tuple[int, int, tuple[str, ...]] | None = None
    best_combo: tuple[str, ...] = ()
    for r in range(1, len(hosts)):
        for combo in combinations(hosts, r):
            s = sum(host_counts[h] for h in combo)
            if s >= total:
                continue
            score = (abs(s - target), r)
            if best is None or score < best[:2]:
                best = (score[0], score[1], combo)
                best_combo = combo
    return set(best_combo)


def split_scenario(scenario: Scenario, seed: int = SEED) -> dict[str, Any]:
    """Retourne une entree de manifeste deterministe pour un scenario."""
    pos = [ev for ev in scenario.events if ev.label == "malicious"]
    neg = [ev for ev in scenario.events if ev.label != "malicious"]
    counts_pos: dict[str, int] = {}
    for ev in pos:
        h = host_of(ev.event)
        counts_pos[h] = counts_pos.get(h, 0) + 1

    test_hosts = choose_test_hosts(counts_pos)
    dev_indices: set[int] = set()
    test_indices: set[int] = set()

    # Regle 1 : tout evenement d'un hote positif du test reste dans le test.
    for ev in scenario.events:
        if host_of(ev.event) in test_hosts:
            test_indices.add(ev.index)
        else:
            dev_indices.add(ev.index)

    # Regle 2 : completer les negatifs du test sans jamais toucher aux positifs du dev.
    target_neg_test = min(MAX_NEG_TEST, max(50, round(0.40 * len(neg))))
    current_neg_test = sum(
        1 for ev in neg if ev.index in test_indices
    )
    if current_neg_test < target_neg_test:
        pool = [ev for ev in neg if ev.index in dev_indices]
        key = hashlib.sha256(f"{scenario.scenario_id}:{seed}:neg".encode("utf-8")).digest()
        rng = random.Random(int.from_bytes(key[:8], "big"))
        rng.shuffle(pool)
        need = target_neg_test - current_neg_test
        for ev in pool[:need]:
            dev_indices.discard(ev.index)
            test_indices.add(ev.index)

    all_indices = {ev.index for ev in scenario.events}
    if dev_indices & test_indices:
        raise AssertionError("recouvrement dev/test interdit")
    if dev_indices | test_indices != all_indices:
        raise AssertionError("la partition doit couvrir tous les evenements")

    dev_pos = sum(1 for ev in pos if ev.index in dev_indices)
    test_pos = sum(1 for ev in pos if ev.index in test_indices)
    if dev_pos < 1 or test_pos < 1:
        raise ValueError(
            f"{scenario.scenario_id} : split positifs invalide dev={dev_pos} test={test_pos}"
        )

    # Verification forte : aucun hote positif du test n'apparait dans le dev.
    dev_pos_hosts = sorted({host_of(ev.event) for ev in pos if ev.index in dev_indices})
    test_pos_hosts = sorted({host_of(ev.event) for ev in pos if ev.index in test_indices})
    if set(dev_pos_hosts) & set(test_pos_hosts):
        raise AssertionError("un hote positif ne peut etre a la fois en dev et en test")

    return {
        "scenario_id": scenario.scenario_id,
        "seed": seed,
        "test_positive_hosts": test_pos_hosts,
        "dev_positive_hosts": dev_pos_hosts,
        "dev_indices": sorted(dev_indices),
        "test_indices": sorted(test_indices),
        "dev_indices_sha256": sha256_indices(sorted(dev_indices)),
        "test_indices_sha256": sha256_indices(sorted(test_indices)),
        "all_positive_hosts": sorted(counts_pos),
        "counts": {
            "total": len(scenario.events),
            "dev": len(dev_indices),
            "test": len(test_indices),
            "dev_positive": dev_pos,
            "test_positive": test_pos,
            "dev_benign": len(dev_indices) - dev_pos,
            "test_benign": len(test_indices) - test_pos,
        },
    }


def split_scenario_by_manifest(scenario: Scenario, entry: dict[str, Any]) -> tuple[Scenario, Scenario]:
    """Materialise les deux sous-scenarios a partir d'une entree de manifeste."""
    dev_ids = [int(i) for i in entry["dev_indices"]]
    test_ids = [int(i) for i in entry["test_indices"]]
    if set(dev_ids) & set(test_ids):
        raise ValueError(f"{scenario.scenario_id} : index presents en dev et en test")
    if len(dev_ids) != len(set(dev_ids)) or len(test_ids) != len(set(test_ids)):
        raise ValueError(f"{scenario.scenario_id} : index dupliques dans le manifeste")
    by_index = {ev.index: ev for ev in scenario.events}
    if set(dev_ids) | set(test_ids) != set(by_index):
        raise ValueError(f"{scenario.scenario_id} : le manifeste ne couvre pas tous les evenements")

    def build(indices: list[int]) -> Scenario:
        return Scenario(
            scenario_id=scenario.scenario_id,
            technique=scenario.technique,
            description=scenario.description,
            logsource=scenario.logsource,
            events=[by_index[i] for i in sorted(indices)],
        )

    return build(dev_ids), build(test_ids)


def split_manifest_summary(manifest: dict[str, Any]) -> dict[str, Any]:
    """Vue compacte pour les rapports et les tests."""
    total = {"total": 0, "dev": 0, "test": 0, "dev_positive": 0, "test_positive": 0,
             "dev_benign": 0, "test_benign": 0}
    per = {}
    for sid, entry in sorted(manifest.get("scenarios", {}).items()):
        c = entry["counts"]
        per[sid] = c
        for k in total:
            total[k] += int(c[k])
    return {"per_scenario": per, "total": total}


def manifest_digest(manifest: dict[str, Any]) -> str:
    """Empreinte stable du contenu du manifeste (hors date de creation)."""
    payload = {k: v for k, v in manifest.items() if k not in ("created_at", "digest")}
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
