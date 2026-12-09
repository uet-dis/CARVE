#!/usr/bin/env python3
"""Offline held-out E02 evaluation against frozen, independently adjudicated cases.

No LLM calls, label inference, network writes, or substitution of another artifact.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

IL = Path(__file__).resolve().parents[2] / "intelligence-layer"
sys.path.insert(0, str(IL))
from check_e02 import LABELS, verify_freeze
from src.compiler.dsl import Ensemble, Features, Program
from src.compiler.kb import KBSnapshot
from src.compiler.verifier import SEMANTICS_VERSION, verify
from src.models.alert import resolve_effective_severity


def features(kb, c):
    sid = c["sid"] if c["sid"] in kb.sids else 0
    sz, dz = kb.zone_of(c["src_ip"]), kb.zone_of(c["dst_ip"])
    return Features(sid, resolve_effective_severity(c["severity"], kb.sids[sid].severity if sid else None),
                    sz, dz, kb.verdict(sz, dz), kb.is_protected(c["src_ip"]),
                    int(c["prior_alerts_10min"] > 0), min(c["other_targets"], 2),
                    c["other_ports_same_dst"])


def summarize(rows):
    n = len(rows)
    decisive = [r for r in rows if r["reference"] != "abstain"]
    decided = [r for r in decisive if r["predicted"] != "abstain"]
    correct = sum(r["reference"] == r["predicted"] for r in decided)
    ambiguous = [r for r in rows if r["reference"] == "abstain"]
    matched_drop = [r for r in rows if r["reference"] == r["predicted"] == "DROP"]
    def ratio(a, b):
        return a / b if b else None
    result = {"cases": n, "three_way_correct": sum(r["reference"] == r["predicted"] for r in rows),
              "three_way_accuracy": ratio(sum(r["reference"] == r["predicted"] for r in rows), n),
              "graded_decisive": len(decisive), "decided": len(decided), "correct": correct,
              "agreement": ratio(correct, len(decided)), "coverage": ratio(len(decided), len(decisive)),
              "reference_abstain": len(ambiguous),
              "correct_abstain": sum(r["predicted"] == "abstain" for r in ambiguous),
              "drop_on_reference_abstain": sum(r["predicted"] == "DROP" for r in ambiguous),
              "confusion": {a: {b: sum(r["reference"] == a and r["predicted"] == b for r in rows)
                                for b in sorted(LABELS)} for a in sorted(LABELS)}}
    for param in ("scope", "ttl"):
        eligible = [r for r in matched_drop if r[f"reference_{param}"] is not None]
        exact = sum(r[f"reference_{param}"] == r[f"predicted_{param}"] for r in eligible)
        result[f"{param}_exact"] = {"correct": exact, "eligible": len(eligible), "fraction": ratio(exact, len(eligible))}
    return result


def evaluate(kb_dir, freeze, artifact):
    frozen = verify_freeze(freeze, kb_dir)
    kb = KBSnapshot.load(kb_dir)
    raw = Path(artifact).read_bytes()
    art = json.loads(raw)
    if art.get("verified") is not True or art.get("kb_digest") != kb.digest:
        raise ValueError("Artifact is unverified or belongs to another KB")
    if art.get("semantics_version") not in (None, SEMANTICS_VERSION):
        raise ValueError("Artifact semantics fingerprint mismatch")
    if art.get("ensemble"):
        program = Ensemble([Program.from_json(p, kb.zone_names()) for p in art["ensemble"]])
    elif art.get("program"):
        program = Program.from_json(art["program"], kb.zone_names())
    else:
        raise ValueError("Missing response program")
    report = verify(kb, program)
    if not report.ok:
        raise ValueError("Artifact failed exhaustive verification")
    rows = []
    for c in frozen["cases"]:
        f = features(kb, c)
        o = program.evaluate(f)
        rows.append({"case_id": c["case_id"], "case_type": c["case_type"],
                     "reference": c["label_adjudicated"], "predicted": o.action,
                     "reference_scope": c["scope_adjudicated"], "reference_ttl": c["ttl_adjudicated"],
                     "predicted_scope": o.scope if o.action == "DROP" else None,
                     "predicted_ttl": o.ttl_seconds if o.action == "DROP" else None,
                     "rule_id": o.rule_id})
    return {"kb_digest": kb.digest, "semantics_version": SEMANTICS_VERSION,
            "artifact_sha256": hashlib.sha256(raw).hexdigest(),
            "freeze_sha256": hashlib.sha256(Path(freeze).read_bytes()).hexdigest(),
            "verified": True, "abstract_inputs": report.n_points,
            "annotation_report": frozen["annotation_report"], "metrics": summarize(rows),
            "by_case_type": {t: summarize([r for r in rows if r["case_type"] == t])
                             for t in sorted({r["case_type"] for r in rows})},
            "predictions": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kb", required=True)
    parser.add_argument("--freeze", required=True)
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate(args.kb, args.freeze, args.artifact)
    with args.out.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False, allow_nan=False)
    print(json.dumps(result["metrics"], indent=2, allow_nan=False))
