#!/usr/bin/env python3
"""E01 adapter: a human-normalized response table, evaluated by consensus, checked by the
production CARVE verifier and scored by the same grader as the synthesized programs.

The deterministic baseline of E01 is NOT a first-match program. Each normalized entry
declares membership conditions and an outcome; on an input the evaluator collects every
entry whose conditions hold and
  - no entry matches            -> abstain
  - matching entries disagree   -> abstain (conflict)
  - all agree on log_only       -> log_only
  - all agree on DROP           -> DROP only if they also agree on scope, TTL and confidence;
                                   otherwise abstain (paper Section 5.3); evidence is the union
This decision function is then handed to src.compiler.verifier.verify, which evaluates it
on every point of D(K) exactly as it does for CARVE programs, and to the E1 grader
(experiments/compiled_policy/evaluate.py: score), so both sides use the same domain,
thresholds, grader and denominators. Nothing here calls a model.

Normalized file (JSON). Condition keys are the response language's own literals (see
src/compiler/dsl.py _WHEN), so no translation step can change their meaning:
{
  "kb": "V0", "normalizer": "<role, not name>", "normalization_minutes": 0,
  "fields_edited": 0, "defaults": {"ttl_seconds": 1800, "confidence": 0.9, "scope": "flow"},
  "entries": [
    {"id": "E-9000001", "source": "sids.md SID 9000001 Response",
     "when": {"sids": [9000001], "src_protected": false},
     "then": {"action": "DROP", "scope": "flow", "ttl_seconds": 1800, "confidence": 0.9},
     "citation": ["SID 9000001"]}
  ]
}
"defaults" fill only absent DROP parameters and are reported with the results.

Reference schema: a file whose entries carry "outcome" (the input of
reference/carve_offline_checks.py) is compiled by that script's compile_entries() and
evaluated by its own evaluate(); ref_point() is the adapter from the real feature map.
Canonical literals: signature = integer SID or "unknown"; severity = "P1".."P4"; zones =
names in zones.md or "EXTERNAL"; protected = true/false; prior_alerts 0/1; other_targets
0/1/2; other_ports 0/1; policy_verdict ALLOW/DENY/INTRA/EXTERNAL. Literals outside these
are rejected.

Usage (from intelligence-layer/):
  .venv/bin/python ../experiments/carve_e01/consensus_adapter.py \
      --kb ../experiments/compiled_policy/kb_variants/V0 --normalized V0.json \
      --out ../experiments/results/carve_e01/<run> [--materialize]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

IL = Path(__file__).resolve().parents[2] / "intelligence-layer"
sys.path.insert(0, str(IL))
sys.path.insert(0, str(IL.parent / "experiments" / "compiled_policy"))

from src.compiler.dsl import ABSTAIN, Features, Outcome, Program, ProgramError, Rule  # noqa: E402
from src.compiler.kb import KBSnapshot  # noqa: E402
from src.compiler.verifier import SEMANTICS_VERSION, domain, realizable, verify  # noqa: E402
from evaluate import oracle, score  # noqa: E402


@dataclass
class ConsensusTable:
    """Point-wise consensus over normalized entries. Exposes .rules so the verifier's
    provenance check (rationale + citation on every DROP entry) applies unchanged."""
    rules: list[Rule]

    def evaluate(self, f: Features) -> Outcome:
        hit = [r for r in self.rules if r.matches(f)]
        if not hit:
            return ABSTAIN
        actions = {r.then.action for r in hit}
        if len(actions) > 1:
            return Outcome("abstain", rule_id="table:conflict")
        action = actions.pop()
        ids = "+".join(sorted(r.id for r in hit))
        if action == "abstain":
            return Outcome("abstain", rule_id=f"table:{ids}")
        if action == "log_only":
            return Outcome("log_only", rule_id=f"table:{ids}")
        params = {(r.then.scope, r.then.ttl_seconds, r.then.confidence) for r in hit}
        if len(params) > 1:
            return Outcome("abstain", rule_id="table:conflict")
        scope, ttl, conf = params.pop()
        return Outcome("DROP", scope=scope, ttl_seconds=ttl, confidence=conf, rule_id=f"table:{ids}")


def load_normalized(path: Path, kb: KBSnapshot) -> tuple[ConsensusTable, dict]:
    doc = json.loads(path.read_text(), parse_constant=lambda t: (_ for _ in ()).throw(ProgramError(f"non-finite {t}")))
    defaults = doc.get("defaults") or {}
    rules_json = []
    for i, e in enumerate(doc.get("entries") or []):
        then = dict(e.get("then") or {})
        if then.get("action") == "DROP":
            for k in ("scope", "ttl_seconds", "confidence"):
                if then.get(k) is None and k in defaults:
                    then[k] = defaults[k]
        rules_json.append({"id": str(e.get("id") or f"E{i + 1}"), "when": e.get("when") or {}, "then": then,
                           "rationale": e.get("source") or e.get("rationale") or "",
                           "kb_refs": e.get("citation") or []})
    # The production parser enforces the same well-formedness as for a CARVE candidate.
    prog = Program.from_json({"rules": rules_json}, kb.zone_names())
    meta = {k: doc.get(k) for k in ("kb", "normalizer", "normalization_minutes", "fields_edited")}
    meta["defaults"] = defaults
    meta["entries"] = len(rules_json)
    return ConsensusTable(prog.rules), meta


# ── reference schema (reference/carve_offline_checks.py) ──────────────────────
# The reference evaluator compares literals exactly (x[k] in vals). The adapter maps each
# point of D(K) to these canonical encodings, and rejects any literal outside them so that
# a mis-encoded entry fails loudly instead of silently never matching.
def ref_point(f: Features) -> dict:
    return {"signature": f.sid if f.sid else "unknown", "severity": f"P{f.severity}",
            "source_zone": f.src_zone, "destination_zone": f.dst_zone, "protected": f.src_protected,
            "prior_alerts": f.prior_alerts, "other_targets": f.distinct_targets,
            "other_ports": f.ports_on_target, "policy_verdict": f.verdict}


def _ref_domain(kb: KBSnapshot) -> dict:
    zones = kb.zone_names() + ["EXTERNAL"]
    return {"signature": set(kb.sids) | {"unknown"}, "severity": {"P1", "P2", "P3", "P4"},
            "source_zone": set(zones), "destination_zone": set(zones), "protected": {True, False},
            "prior_alerts": {0, 1}, "other_targets": {0, 1, 2}, "other_ports": {0, 1},
            "policy_verdict": {"ALLOW", "DENY", "INTRA", "EXTERNAL"}}


class ReferenceTable:
    """Wraps the reference compiler's program and its evaluate() as a verifier decider."""

    def __init__(self, ref, program: dict, kb: KBSnapshot):
        self.ref, self.program = ref, program
        dom = _ref_domain(kb)
        self.rules: list[Rule] = []
        for i, r in enumerate(program["rules"]):
            for k, vals in r["when"].items():
                bad = [v for v in vals if v not in dom[k] or (isinstance(v, bool) and k not in ("protected",))]
                if bad:
                    raise ProgramError(f"entry {i + 1}: literal(s) {bad} not in the encoding of {k}")
            o = r["outcome"]
            if o["action"] == "drop":
                if o["ttl"] != int(o["ttl"]):
                    raise ProgramError(f"entry {i + 1}: ttl {o['ttl']} is not an integer")
                self.rules.append(Rule(f"N{i + 1}", {"sids": [v for v in r["when"].get("signature", []) if isinstance(v, int)]},
                                       Outcome("DROP", o["scope"], int(o["ttl"]), float(o["confidence"]), f"N{i + 1}"),
                                       f"normalized entry {i + 1}", list(o["citations"])))

    def evaluate(self, f: Features) -> Outcome:
        o = self.ref.evaluate(self.program, ref_point(f))
        a = o["action"]
        if a == "abstain":
            return Outcome("abstain", rule_id="ref:abstain")
        if a == "log_only":
            return Outcome("log_only", rule_id="ref")
        return Outcome("DROP", o["scope"], int(o["ttl"]), float(o["confidence"]), "ref:" + ",".join(o["citations"]))


def load_reference(path: Path, kb: KBSnapshot):
    import importlib.util
    spec = importlib.util.spec_from_file_location("carve_offline_checks", Path(__file__).parent / "reference" / "carve_offline_checks.py")
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    doc = json.loads(path.read_text(), parse_constant=lambda t: (_ for _ in ()).throw(ProgramError(f"non-finite {t}")))
    try:
        program = ref.compile_entries(doc["entries"])
    except ValueError as exc:
        raise ProgramError(f"reference compiler rejected input: {exc}") from exc
    meta = {k: doc.get(k) for k in ("kb", "normalizer", "normalization_minutes", "fields_edited")}
    meta.update({"defaults": doc.get("defaults") or {}, "entries": len(program["rules"]), "schema": "reference"})
    return ReferenceTable(ref, program, kb), meta


def unknown_actions(kb: KBSnapshot, decider) -> dict:
    c = Counter()
    for f in domain(kb):
        if realizable(kb, f) and oracle(kb, f) == "defer":
            c[decider.evaluate(f).action] += 1
    return dict(c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kb", required=True)
    ap.add_argument("--normalized", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--materialize", action="store_true", help="write the decision on every realizable point")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    kb = KBSnapshot.load(a.kb)
    t0 = time.perf_counter()
    try:
        doc_entries = json.loads(Path(a.normalized).read_text()).get("entries") or []
        if doc_entries and "outcome" in doc_entries[0]:
            table, meta = load_reference(Path(a.normalized), kb)
        else:
            table, meta = load_normalized(Path(a.normalized), kb)
    except ProgramError as exc:
        res = {"kb_digest": kb.digest, "well_formed": False, "error": str(exc)}
        (out / "result.json").write_text(json.dumps(res, indent=2))
        print(json.dumps(res, indent=2))
        sys.exit(1)
    build_s = time.perf_counter() - t0
    t1 = time.perf_counter()
    rep = verify(kb, table)
    verify_s = time.perf_counter() - t1
    sc = score(kb, lambda f: table.evaluate(f).action)
    n, d, b = sc["known_points"], sc["known_points"] - sc["abstain"], None
    b = sc["TP"] + sc["TN"]
    res = {
        "kb_root": str(kb.root), "kb_digest": kb.digest, "semantics_version": SEMANTICS_VERSION,
        "normalized": str(a.normalized), **meta, "well_formed": True,
        "verified": rep.ok, "verification": rep.summary(), "counterexamples": rep.counterexamples(20),
        "graded_n": n, "decided_d": d, "correct_b": b,
        "agreement": round(b / d, 4) if d else None, "coverage": round(d / n, 4) if n else None,
        "correct_fraction": round(b / n, 4) if n else None,
        "wrong_drop": sc["FP"], "missed_drop": sc["FN"],
        "unknown_actions": unknown_actions(kb, table), "ungraded_actions": sc["ambiguous_actions"],
        "conflict_points": sum(v for k, v in rep.rule_hits.items() if k == "table:conflict"),
        "build_seconds": round(build_s, 3), "verify_seconds": round(verify_s, 1), "llm_tokens": 0,
        "grader": sc,
    }
    (out / "result.json").write_text(json.dumps(res, indent=2))
    if a.materialize:
        with open(out / "decision_table.jsonl", "w") as fh:
            for f in domain(kb):
                if realizable(kb, f):
                    o = table.evaluate(f)
                    fh.write(json.dumps({**f.__dict__, "action": o.action, "scope": o.scope, "ttl": o.ttl_seconds,
                                         "confidence": o.confidence, "entries": o.rule_id}) + "\n")
    print(json.dumps({k: res[k] for k in ("kb", "verified", "agreement", "coverage", "correct_fraction",
                                          "wrong_drop", "missed_drop", "conflict_points", "unknown_actions")}, indent=2))


if __name__ == "__main__":
    main()
