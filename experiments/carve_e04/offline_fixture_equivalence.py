#!/usr/bin/env python3
"""E04 item 1: the boundary fixtures of carve_offline_checks.py replayed on PRODUCTION code.

The reference script checks a standalone specification. Here every representative it uses
is mapped onto the production types and decided by the production verifier check, parser
and ensemble; the reference verdict is computed by the reference functions themselves and
the two are compared case by case. A mismatch is a difference between the deployed code and
the manuscript specification.

  F1 static predicates: 64 condition classes x 504 DROP outcomes (3 scopes x 8 TTLs x 7
     confidences x 3 citation sets) -> production _check + provenance vs reference static_ok
  F2 merge closure: every ordered pair of DROP outcomes accepted in a class, merged by the
     production Ensemble -> still accepted by production checks; parameters = reference merge_drop
  F3 strict majority: all vote-count vectors m=1..9 (219) in two orders -> production
     Ensemble action vs reference majority
  F4 empty ensemble, F5 malformed outcomes (5) -> production parser/verifier rejects

Usage (from intelligence-layer/): .venv/bin/python ../experiments/carve_e04/offline_fixture_equivalence.py --out DIR
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import itertools as it
import json
import sys
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))
from src.compiler.dsl import Ensemble, Features, Outcome, Program, ProgramError, Rule  # noqa: E402
from src.compiler.kb import KBSnapshot  # noqa: E402
from src.compiler.verifier import _check, _provenance, verify  # noqa: E402

REF_PATH = ROOT.parent / "experiments" / "carve_e01" / "reference" / "carve_offline_checks.py"
spec = importlib.util.spec_from_file_location("carve_offline_checks", REF_PATH)
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

KB = KBSnapshot.load("knowledge_v2")
ZONES = KB.zone_names()
SID = 9000001
TTLS = [59, 60, 1799, 1800, 1801, 3599, 3600, 3601]
CONFS = [0.0, 0.849, 0.85, 0.899, 0.90, 1.0, 1.001]
CITES = [(), ("SID 9000001",), ("policy-matrix WEB->DB-OLTP",)]


def point(cataloged, internal, protected, severity, permitted) -> Features:
    if not internal:
        sz, dz, verdict = "EXTERNAL", "DB-OLTP", "EXTERNAL"
    elif permitted:
        sz, dz, verdict = "APP-CORE", "DB-OLTP", "ALLOW"
    else:
        sz, dz, verdict = "WEB", "DB-OLTP", "DENY"
    assert verdict == KB.verdict(sz, dz)
    return Features(SID if cataloged else 0, severity, sz, dz, verdict, protected, 0, 0, 0)


def prod_rule(rid, scope, ttl, conf, cites) -> Rule:
    return Rule(rid, {}, Outcome("DROP", scope, ttl, conf, rid), "fixture", list(cites))


def prod_accepts(f: Features, r: Rule) -> bool:
    """Production verdict on one DROP decision: per-point checks + provenance of its rule.
    Confidence above 1 is rejected by the production parser before verification."""
    if not 0.0 <= r.then.confidence <= 1.0:
        return False
    prog = Program([r])
    return not _check(KB, f, r.then) and not _provenance(KB, prog)


def ref_outcome(scope, ttl, conf, cites):
    return {"action": "drop", "scope": scope, "ttl": ttl, "confidence": conf, "citations": list(cites)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    out = Path(ap.parse_args().out)
    out.mkdir(parents=True, exist_ok=True)
    mism, summary = [], {}

    # F1
    classes = list(it.product([False, True], [False, True], [False, True], range(1, 5), [False, True]))
    drops = list(it.product(ref.SCOPES, TTLS, CONFS, CITES))
    n1 = acc = 0
    accepted_by_class = {}
    for ctx in classes:
        cataloged, internal, protected, severity, permitted = ctx
        f = point(*ctx)
        acc_list = []
        for i, (s, t, c, z) in enumerate(drops):
            want = ref.static_ok(ref_outcome(s, t, c, z), cataloged, internal, protected, severity, permitted and internal)
            got = prod_accepts(f, prod_rule(f"d{i}", s, t, c, z))
            n1 += 1
            acc += got
            if want != got:
                mism.append({"fixture": "F1", "class": ctx, "outcome": (s, t, c, z), "reference": want, "production": got})
            if got:
                acc_list.append((s, t, c, z))
        accepted_by_class[ctx] = acc_list
    summary["F1_static"] = {"classes": len(classes), "outcomes_per_class": len(drops), "cases": n1,
                            "accepted": acc, "mismatches": sum(m["fixture"] == "F1" for m in mism)}

    # F2
    n2 = bad2 = 0
    for ctx, acc_list in accepted_by_class.items():
        f = point(*ctx)
        for (a, b) in it.product(acc_list, repeat=2):
            pa, pb = Program([prod_rule("a", *a)]), Program([prod_rule("b", *b)])
            o = Ensemble([pa, pb]).evaluate(f)
            rm = ref.merge_drop([ref_outcome(*a), ref_outcome(*b)])
            ok = (o.action == "DROP" and not _check(KB, f, o)
                  and (o.scope, o.ttl_seconds, o.confidence) == (rm["scope"], rm["ttl"], rm["confidence"])
                  and not _provenance(KB, Ensemble([pa, pb])))
            n2 += 1
            if not ok:
                bad2 += 1
                if bad2 <= 50:
                    mism.append({"fixture": "F2", "class": ctx, "outcome": (a, b), "reference": rm,
                                 "production": (o.action, o.scope, o.ttl_seconds, o.confidence)})
    summary["F2_merge"] = {"ordered_pairs": n2, "mismatches": bad2}

    # F3
    f = point(True, True, False, 1, False)
    d = Program([prod_rule("d", "flow", 60, 0.90, ("SID 9000001",))])
    lg = Program([Rule("l", {}, Outcome("log_only", rule_id="l"), "x", [])])
    ab = Program([Rule("n", {}, Outcome("abstain", rule_id="n"), "x", [])])
    rd = {"action": "drop", "scope": "flow", "ttl": 60, "confidence": 0.90, "citations": ["a"]}
    n3 = bad3 = 0
    for m in range(1, 10):
        for nd in range(m + 1):
            for nl in range(m - nd + 1):
                na = m - nd - nl
                for order in (([d] * nd + [lg] * nl + [ab] * na, [rd] * nd + [ref.LOG] * nl + [ref.ABSTAIN] * na),
                              ([ab] * na + [lg] * nl + [d] * nd, [ref.ABSTAIN] * na + [ref.LOG] * nl + [rd] * nd)):
                    got = Ensemble(order[0]).evaluate(f).action
                    want = {"drop": "DROP", "log_only": "log_only", "abstain": "abstain"}[ref.majority(order[1])["action"]]
                    if got != want:
                        bad3 += 1
                        mism.append({"fixture": "F3", "class": (nd, nl, na), "outcome": "order", "reference": want, "production": got})
                n3 += 1
    summary["F3_majority"] = {"vote_vectors": n3, "orders": 2, "mismatches": bad3}

    # F4
    try:
        rep = verify(KB, Ensemble([]))
        f4 = not rep.ok
        f4_obs = f"verification fails ({len(rep.violations)} violation kinds)"
    except Exception as e:
        f4, f4_obs = False, f"raises {type(e).__name__}"
    summary["F4_empty_ensemble"] = {"reference": "abstain (no usable artifact)", "production": f4_obs, "equivalent": f4}

    # F5
    base = {"id": "D", "when": {}, "rationale": "x", "kb_refs": ["SID 9000001"],
            "then": {"action": "DROP", "scope": "flow", "ttl_seconds": 60, "confidence": 0.90}}
    variants = {"ttl NaN": {"ttl_seconds": float("nan")}, "confidence Inf": {"confidence": float("inf")},
                "scope invalid": {"scope": "invalid"}, "extra target field": {"target": "10.9.9.9/32"},
                "citations string": None}
    f5 = {}
    for name, patch in variants.items():
        r = json.loads(json.dumps(base))
        if patch is None:
            r["kb_refs"] = "SID 9000001"
        else:
            r["then"].update(patch)
        try:
            Program.from_json({"rules": [r]}, ZONES)
            f5[name] = "accepted"
        except ProgramError as e:
            f5[name] = "rejected"
    summary["F5_malformed"] = f5
    summary["F5_rejected"] = sum(v == "rejected" for v in f5.values())

    summary["total_mismatches"] = len([m for m in mism if m["fixture"] in ("F1", "F3")]) + bad2
    (out / "offline_fixture_equivalence.json").write_text(json.dumps(summary, indent=2, default=str))
    with open(out / "offline_fixture_mismatches.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["fixture", "class", "outcome", "reference", "production"])
        w.writeheader()
        w.writerows(mism)
    print(json.dumps(summary, indent=2, default=str))
    if (summary["total_mismatches"] != 0
            or not summary["F4_empty_ensemble"]["equivalent"]
            or summary["F5_rejected"] != 5):
        raise SystemExit("Implementation-equivalence checks failed")


if __name__ == "__main__":
    main()
