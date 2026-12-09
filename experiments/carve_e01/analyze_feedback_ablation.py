#!/usr/bin/env python3
"""Summarize the typed-vs-generic feedback ablation (feedback_ablation.py output).

Writes feedback_ablation.csv (one row per trajectory, with grader fidelity of the repaired
program) and summary.json (per arm, and paired by candidate x repeat). Candidates and repeats
are reported as paired units; repeats of one candidate are not independent samples, so the
candidate-level view (does the arm verify the candidate in a majority of its repeats?) is
given alongside.

Usage (from intelligence-layer/): .venv/bin/python ../experiments/carve_e01/analyze_feedback_ablation.py RUN_DIR
"""
from __future__ import annotations

import csv
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

IL = Path(__file__).resolve().parents[2] / "intelligence-layer"
sys.path.insert(0, str(IL))
sys.path.insert(0, str(IL.parent / "experiments" / "compiled_policy"))
from src.compiler.dsl import Program  # noqa: E402
from src.compiler.kb import KBSnapshot  # noqa: E402
from src.compiler.verifier import verify  # noqa: E402
from evaluate import score  # noqa: E402

KBS = {"V0": IL / "knowledge_v2", "V4": IL.parent / "experiments" / "compiled_policy" / "kb_variants" / "v4_all"}


def exact_mcnemar(b: int, c: int) -> float | None:
    n = b + c
    if not n:
        return None
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return round(min(1.0, 2 * p), 4)


def main(run_dir: str):
    d = Path(run_dir)
    meta = json.loads((d / "run_meta.json").read_text()) if (d / "run_meta.json").exists() else {}
    pin, pout = meta.get("price_per_M", [0.35, 0.75])
    kbs = {k: KBSnapshot.load(p) for k, p in KBS.items()}
    recs = [json.loads(l) for l in open(d / "trajectories.jsonl")]
    rows = []
    for r in recs:
        row = {"kb": r["kb"], "candidate": f"{r['kb']}#{r['run']:02d}", "repeat": r.get("repeat"), "arm": r["arm"],
               "verified": r["verified"], "calls": r["n_calls"], "parse_failures": sum("parse_error" in x for x in r["rounds"]),
               "prompt_tokens": r["prompt_tokens"], "completion_tokens": r["completion_tokens"],
               "dollars": round(r["prompt_tokens"] / 1e6 * pin + r["completion_tokens"] / 1e6 * pout, 5),
               "seconds": r["seconds"], "aborted": r.get("aborted", "")}
        if r["verified"]:
            kb = kbs[r["kb"]]
            prog = Program.from_json(r["final"], kb.zone_names())
            rep = verify(kb, prog)
            sc = score(kb, lambda f: prog.evaluate(f).action)
            row.update(coverage_realizable=rep.summary()["coverage"], grader_coverage=sc["coverage"],
                       grader_agreement=sc["accuracy_decided"], wrong_drop=sc["FP"], missed_drop=sc["FN"])
        rows.append(row)
    with open(d / "feedback_ablation.csv", "w", newline="") as fh:
        keys = list(dict.fromkeys(k for r in rows for k in r))
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    complete = [r for r in rows if not r["aborted"] or r["calls"]]
    arms = {}
    for arm in ("typed", "generic"):
        rs = [r for r in rows if r["arm"] == arm and not r["aborted"].startswith("cap")]
        ver = [r for r in rs if r["verified"]]
        mean = lambda xs: round(sum(xs) / len(xs), 4) if xs else None
        arms[arm] = {"trajectories": len(rs), "verified_within_budget": len(ver),
                     "rate": mean([r["verified"] for r in rs]), "mean_calls": mean([r["calls"] for r in rs]),
                     "mean_calls_when_verified": mean([r["calls"] for r in ver]),
                     "tokens": sum(r["prompt_tokens"] + r["completion_tokens"] for r in rs),
                     "dollars": round(sum(r["dollars"] for r in rs), 4), "mean_seconds": mean([r["seconds"] for r in rs]),
                     "parse_failures": sum(r["parse_failures"] for r in rs),
                     "discarded_after_budget": len(rs) - len(ver),
                     "mean_grader_agreement_verified": mean([r["grader_agreement"] for r in ver]),
                     "mean_grader_coverage_verified": mean([r["grader_coverage"] for r in ver]),
                     "wrong_drop_total_verified": sum(r.get("wrong_drop", 0) for r in ver)}
    pairs = defaultdict(dict)
    for r in rows:
        if not r["aborted"].startswith("cap"):
            pairs[(r["candidate"], r["repeat"])][r["arm"]] = r
    both = [p for p in pairs.values() if len(p) == 2]
    b = sum(p["typed"]["verified"] and not p["generic"]["verified"] for p in both)
    c = sum(p["generic"]["verified"] and not p["typed"]["verified"] for p in both)
    per_cand = defaultdict(lambda: {"typed": [], "generic": []})
    for (cand, _), p in pairs.items():
        if len(p) == 2:
            for arm in ("typed", "generic"):
                per_cand[cand][arm].append(p[arm]["verified"])
    cand_view = {cand: {arm: f"{sum(v)}/{len(v)}" for arm, v in a.items()} for cand, a in sorted(per_cand.items())}
    summary = {"meta": meta, "arms": arms,
               "paired_units": len(both), "typed_only_verified": b, "generic_only_verified": c,
               "both_verified": sum(p["typed"]["verified"] and p["generic"]["verified"] for p in both),
               "neither_verified": sum(not p["typed"]["verified"] and not p["generic"]["verified"] for p in both),
               "exact_mcnemar_p_descriptive": exact_mcnemar(b, c),
               "note": "repeats of one candidate are not independent; p-value is descriptive only",
               "per_candidate": cand_view}
    (d / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main(sys.argv[1])
