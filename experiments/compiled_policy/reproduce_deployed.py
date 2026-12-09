#!/usr/bin/env python3
"""Re-evaluate a stored, snapshot-matched artifact without calling an LLM.

Usage: python reproduce_deployed.py KB_DIR ARTIFACT.json
"""
import argparse
import hashlib
import json
from pathlib import Path

from evaluate import score
from src.compiler.dsl import Ensemble, Program
from src.compiler.kb import KBSnapshot
from src.compiler.verifier import SEMANTICS_VERSION, verify


def evaluate_artifact(kb_dir: str, artifact: str) -> dict:
    kb = KBSnapshot.load(kb_dir)
    raw = Path(artifact).read_bytes()
    art = json.loads(raw)
    if art.get("verified") is not True:
        raise ValueError("Artifact was not marked verified")
    if art.get("kb_digest") != kb.digest:
        raise ValueError("Artifact and KB snapshot digest do not match")
    if art.get("semantics_version") not in (None, SEMANTICS_VERSION):
        raise ValueError("Artifact semantics fingerprint differs from current verifier")
    if art.get("ensemble"):
        prog = Ensemble([Program.from_json(p, kb.zone_names()) for p in art["ensemble"]])
    elif art.get("program"):
        prog = Program.from_json(art["program"], kb.zone_names())
    else:
        raise ValueError("Artifact contains no response program")
    report = verify(kb, prog)
    if not report.ok:
        raise ValueError("Artifact failed exhaustive re-verification")
    result = score(kb, lambda f: prog.evaluate(f).action)
    n = result["known_points"]
    d = n - result["abstain"]
    b = result["TP"] + result["TN"]
    if d != sum(result[k] for k in ("TP", "TN", "FP", "FN")):
        raise ValueError("Inconsistent grader counts")
    # Keep the graded denominator separate from the nominal evaluation domain.
    ambiguous = result["ambiguous_actions"]
    nominal = report.n_realizable
    unknown = result["unknown_points"]
    unresolved = result["ambiguous_points"]
    if nominal != n + unresolved + unknown:
        raise ValueError("Inconsistent nominal-domain strata")
    summary = report.summary()
    nominal_decided = summary["realizable_decided"]
    nominal_drop = summary["realizable_drop"]
    unknown_drop = result["unknown_auto_drop"]
    unknown_abstain = nominal - nominal_decided - result["abstain"] - ambiguous["abstain"]
    unknown_log = unknown - unknown_drop - unknown_abstain
    strata = {
        "graded": {"total": n, "DROP": result["TP"] + result["FP"],
                   "log_only": result["TN"] + result["FN"], "abstain": result["abstain"]},
        "unresolved": {"total": unresolved, **ambiguous},
        "unknown_signature": {"total": unknown, "DROP": unknown_drop,
                              "log_only": unknown_log, "abstain": unknown_abstain},
    }
    for counts in strata.values():
        if min(counts.values()) < 0 or counts["total"] != sum(counts[k] for k in ("DROP", "log_only", "abstain")):
            raise ValueError("Inconsistent outcome stratum")
    if nominal_drop != sum(x["DROP"] for x in strata.values()):
        raise ValueError("Inconsistent nominal DROP count")
    return {
        "nominal_inputs": nominal,
        "nominal_decided": nominal_decided,
        "nominal_coverage": nominal_decided / nominal if nominal else None,
        "nominal_outcomes": strata,
        "artifact": str(artifact),
        "artifact_sha256": hashlib.sha256(raw).hexdigest(),
        "kb_digest": kb.digest,
        "semantics_version": SEMANTICS_VERSION,
        "verified": True,
        "abstract_inputs": report.n_points,
        "graded": n,
        "decided": d,
        "correct": b,
        "agreement": b / d if d else None,
        "coverage": d / n if n else None,
        "correct_decision_fraction": b / n if n else None,
        "grader": result,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kb_dir")
    parser.add_argument("artifact")
    args = parser.parse_args()
    print(json.dumps(evaluate_artifact(args.kb_dir, args.artifact), indent=2))
