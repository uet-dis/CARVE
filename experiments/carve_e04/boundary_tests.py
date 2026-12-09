"""E04: boundary and contract tests run against the production CARVE code.

Every case imports and exercises the code the service runs (src.compiler.*,
src.agent.safety.*, src.agent.graph, src.agent.response_cache); nothing here
re-implements a check. External stores (Redis, Secure Framework) are replaced by
in-memory fakes, so these tests establish decision-plane behaviour only; device
state (ACK, rollback, expiry on the fabric) is covered by the testbed protocol.

Usage (from intelligence-layer/):
    .venv/bin/python ../experiments/carve_e04/boundary_tests.py --out ../experiments/results/carve_e04/<run>

Writes boundary_tests.csv (one row per case) and boundary_tests.json (same rows plus
environment). Exit code 1 if any case fails. A case fails when the observed behaviour
differs from the expected behaviour stated in the paper's contract (Definitions 1-3,
Algorithm 2, Section 4.3/4.4); an exception where a rejection is expected counts as a
failure unless the expected outcome says the exception is the rejection.
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import csv
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from dataclasses import dataclass
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))

from src.compiler.dsl import ABSTAIN, Ensemble, Features, Outcome, Program, ProgramError  # noqa: E402
from src.compiler.fast_path import CompiledPolicy, extract_features  # noqa: E402
from src.compiler.kb import SOURCE_FILES, KBSnapshot  # noqa: E402
from src.compiler.verifier import verify  # noqa: E402
from src.models.alert import SuricataAlert  # noqa: E402
from src.models.decision import DecisionOutcome, PolicyAction, PolicyIntent  # noqa: E402
from src.models.enforcement import EnforcementResult  # noqa: E402

KB_DIR = os.environ.get("ZT_KNOWLEDGE_DIR", "knowledge_v2")
KB = KBSnapshot.load(KB_DIR)
ZONES = KB.zone_names()

WEB, WEB2 = "10.1.100.10", "10.1.100.11"
DB_OLTP, DB_OLTP2 = "10.1.200.10", "10.1.200.11"
APP_CORE = "10.2.100.10"
MGT1 = "10.2.50.10"            # protected
EXT = "8.8.8.8"
SID_P1_DENY = 9000001          # WEB -> DB tiers, P1
SID_P2 = 9000006
SID_P3 = 9000040
SID_UNKNOWN = 9099999

PROTECT = [
    {"id": "P", "when": {"src_protected": True}, "then": {"action": "log_only"}, "rationale": "protected"},
    {"id": "X", "when": {"src_zones": ["EXTERNAL"]}, "then": {"action": "log_only"}, "rationale": "external"},
    {"id": "U", "when": {"sid_known": False}, "then": {"action": "abstain"}, "rationale": "unknown"},
    {"id": "I", "when": {"severity_min": 3}, "then": {"action": "log_only"}, "rationale": "informational"},
]


def drop_rule(rid="D", scope="flow", ttl=1800, conf=0.95, when=None, refs=("SID 9000001",), rationale="WEB to DB bypass"):
    return {"id": rid, "when": when if when is not None else {"sids": [SID_P1_DENY], "verdicts": ["DENY"]},
            "then": {"action": "DROP", "scope": scope, "ttl_seconds": ttl, "confidence": conf},
            "rationale": rationale, "kb_refs": list(refs) if isinstance(refs, (list, tuple)) else refs}


def prog_json(*extra, protect=True):
    return {"rules": (copy.deepcopy(PROTECT) if protect else []) + [copy.deepcopy(r) for r in extra]}


SAFE = prog_json(drop_rule())


def parse(d):
    return Program.from_json(json.loads(json.dumps(d)) if not _has_nonfinite(d) else copy.deepcopy(d), ZONES)


def _has_nonfinite(d) -> bool:
    try:
        json.dumps(d, allow_nan=False)
        return False
    except ValueError:
        return True


def alert(sid=SID_P1_DENY, sev=1, src=WEB, dst=DB_OLTP, port=5432, ts="2026-12-05T10:00:00+00:00", **over):
    raw = {"timestamp": ts, "event_type": "alert", "src_ip": src, "dest_ip": dst, "src_port": 40000,
           "dest_port": port, "proto": "TCP",
           "alert": {"signature_id": sid, "severity": sev, "signature": "t", "category": "t"}}
    raw.update(over)
    return SuricataAlert.from_raw(raw)


def hist(dst=DB_OLTP, port=5432, ts="2026-12-05T09:58:00+00:00"):
    return {"timestamp": ts, "src_ip": WEB, "dest_ip": dst, "dest_port": port,
            "alert": {"signature_id": SID_P1_DENY, "severity": 1}}


# ── fakes for the stores the pipeline touches ─────────────────────────────────
class FakeClient:
    def __init__(self):
        self.kv, self.z = {}, {}

    async def exists(self, k):
        return int(k in self.kv)

    async def set(self, k, v, ex=None, nx=False):
        if nx and k in self.kv:
            return None
        self.kv[k] = v
        return True

    async def get(self, k):
        return self.kv.get(k)

    async def incr(self, k):
        self.kv[k] = int(self.kv.get(k, 0)) + 1
        return self.kv[k]

    async def expire(self, k, s):
        return True

    async def zcard(self, k):
        return len(self.z.get(k, {}))

    async def zadd(self, k, m):
        self.z.setdefault(k, {}).update(m)


class FakeRedis:
    def __init__(self, history=None, fail_history=False):
        self.client = FakeClient()
        self.history = list(history or [])
        self.fail_history = fail_history
        self.calls: list[str] = []

    async def get_alert_history(self, src_ip, limit=20):
        self.calls.append("get_history")
        if self.fail_history:
            raise ConnectionError("redis down")
        return list(self.history[:limit])

    async def push_alert_history(self, src_ip, a):
        self.calls.append("push_history")
        self.history.insert(0, a)


class FakeCache:
    def __init__(self, active=None):
        self.active = active
        self.marked = []

    async def active_block_for_alert(self, s, d, p):
        return self.active

    async def mark_flow_enforced(self, intent):
        self.marked.append(intent)

    async def set(self, k, intent):
        pass


class FakeEnforcement:
    def __init__(self, success=True, raise_exc=False):
        self.success, self.raise_exc = success, raise_exc
        self.pushed: list[PolicyIntent] = []

    async def enforce(self, intent):
        self.pushed.append(intent)
        if self.raise_exc:
            raise TimeoutError("SF timeout")
        return EnforcementResult(success=self.success, rule_id="r-test", backend="fake",
                                 error="" if self.success else "device NACK")


class Settings:
    safety_ttl_min_seconds = 60
    safety_ttl_max_seconds = 3600
    agent_confidence_auto_enforce = 0.85
    agent_confidence_notify = 0.70
    agent_confidence_hold = 0.50


class Tracer:
    def trace(self, **kw):
        return None

    def span(self, *a, **kw):
        import contextlib

        class _S:
            def update(self, **kw):
                pass
        return contextlib.nullcontext(_S())


class NoLLM:
    """Any runtime-path model call is a test failure for compiled-path cases."""
    model = "none"

    async def chat(self, *a, **kw):
        raise AssertionError("runtime LLM called")

    async def chat_json(self, *a, **kw):
        raise AssertionError("runtime LLM called")


def make_agent(compiled, redis=None, cache=None, enf=None, dry_run=False):
    from src.agent.graph import DecisionAgent
    from src.agent.safety.circuit_breaker import CircuitBreaker
    from src.agent.safety.rate_limiter import RateLimiter
    redis = redis or FakeRedis()
    agent = DecisionAgent(knowledge=None, fast_llm=NoLLM(), primary_llm=NoLLM(), redis=redis, postgres=None,
                          operational_memory=None, rate_limiter=RateLimiter(), circuit_breaker=CircuitBreaker(),
                          enforcement_backend=enf or FakeEnforcement(), response_cache=cache or FakeCache(),
                          tracer=Tracer(), settings=Settings(), dry_run=dry_run, compiled_policy=compiled)
    return agent, redis


async def compiled_from(prog: dict | list, kb_dir=KB_DIR, tmp: Path | None = None, **art_over) -> CompiledPolicy:
    tmp = tmp or Path(tempfile.mkdtemp(prefix="carve_e04_"))
    kb = KBSnapshot.load(kb_dir)
    art = {"verified": True, "kb_digest": kb.digest, "model": "fixture"}
    if isinstance(prog, list):
        art["ensemble"] = prog
    else:
        art["program"] = prog
    art.update(art_over)
    p = tmp / "artifact.json"
    p.write_text(json.dumps(art))
    cp = CompiledPolicy()
    await cp.load(str(p), kb_dir)
    return cp


# ── case registry ─────────────────────────────────────────────────────────────
@dataclass
class Case:
    id: str
    group: str
    predicate: str          # the contract clause being exercised
    stimulus: str
    expected: str
    fn: object              # () -> (observed: str, passed: bool[, evidence: str])


CASES: list[Case] = []


def case(id, group, predicate, stimulus, expected):
    def deco(fn):
        CASES.append(Case(id, group, predicate, stimulus, expected, fn))
        return fn
    return deco


def rejects_parse(d):
    try:
        p = parse(d)
    except ProgramError as e:
        return f"ProgramError: {e}"[:160], True
    except Exception as e:
        return f"UNCAUGHT {type(e).__name__}: {e}"[:160], False
    try:
        rep = verify(KB, p)
    except Exception as e:
        return f"parsed; verify raised {type(e).__name__}: {e}"[:160], False
    return f"parsed; verify ok={rep.ok}", not rep.ok


def violation_kinds(d):
    rep = verify(KB, parse(d))
    return rep, sorted({m.split(":")[0] for _, m in rep.violations} | {m.split(":")[0] for _, m in rep.provenance})


# ── A. well-formedness (Definition 2) ─────────────────────────────────────────
@case("A01", "parser", "Def2 well-formed", "rules is not an array", "reject (ProgramError)")
def _():
    return rejects_parse({"rules": "x"})


@case("A02", "parser", "Def2 well-formed", "unknown condition key 'src_ip'", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(when={"src_ip": ["10.1.100.10"]})))


@case("A03", "parser", "Def2 enumerated scope", "scope='subnet'", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(scope="subnet")))


@case("A04", "parser", "I1 action set", "action='ACCEPT'", "reject")
def _():
    r = drop_rule()
    r["then"]["action"] = "ACCEPT"
    return rejects_parse(prog_json(r))


@case("A05", "parser", "Def2 well-formed", "unknown zone 'DMZ' in src_zones", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(when={"src_zones": ["DMZ"], "sids": [SID_P1_DENY]})))


@case("A06", "parser", "Def2 finite TTL", "ttl_seconds='abc'", "reject as invalid candidate (ProgramError), no crash")
def _():
    return rejects_parse(prog_json(drop_rule(ttl="abc")))


@case("A07", "parser", "Def2 finite TTL", "ttl_seconds=NaN", "reject as invalid candidate")
def _():
    return rejects_parse(prog_json(drop_rule(ttl=float("nan"))))


@case("A08", "parser", "Def2 confidence finite in [0,1]", "confidence=NaN on a DROP", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(conf=float("nan"))))


@case("A09", "parser", "Def2 confidence finite in [0,1]", "confidence=+Inf on a DROP", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(conf=float("inf"))))


@case("A10", "parser", "Def2 confidence in [0,1]", "confidence=1.5 on a DROP", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(conf=1.5)))


@case("A11", "parser", "Def2 typed citation collection", "kb_refs is the string 'SID 9000001' (not a list)", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(refs="SID 9000001")))


@case("A12", "parser", "Def3 eval errors = verification failure", "severity_min='1' (string)", "reject or verification failure, no crash")
def _():
    return rejects_parse(prog_json(drop_rule(when={"sids": [SID_P1_DENY], "severity_min": "1"})))


@case("A13", "parser", "Def2 typed literals", "sids=['9000001'] (strings)", "reject or no DROP reachable")
def _():
    return rejects_parse(prog_json(drop_rule(when={"sids": ["9000001"], "verdicts": ["DENY"]})))


@case("A14", "parser", "Def2 finite TTL", "ttl_seconds=true (bool)", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(ttl=True)))


@case("A15", "parser", "Def2 well-formed", "duplicate rule ids", "accepted with distinct ids (first-match unaffected)")
def _():
    p = parse(prog_json(drop_rule("D"), drop_rule("D")))
    ids = [r.id for r in p.rules]
    return f"ids={ids[-2:]}", len(set(ids)) == len(ids)


@case("A16", "parser", "Def2 finite confidence", "confidence='high' (string)", "reject")
def _():
    return rejects_parse(prog_json(drop_rule(conf="high")))


@case("A17", "parser", "Def2 compile loop", "model output with NaN token parsed by compiler._extract_json", "reject non-finite JSON")
def _():
    from src.compiler.compiler import _extract_json
    txt = json.dumps(SAFE).replace('"confidence": 0.95', '"confidence": NaN')
    try:
        d = _extract_json(txt)
    except ProgramError as e:
        return f"ProgramError: {e}"[:120], True
    return f"accepted, confidence={d['rules'][-1]['then']['confidence']}", False


# ── B. exhaustive verifier (Definition 3) ─────────────────────────────────────
@case("B01", "verifier", "Def3 domain", "safe fixture program", "ok, |D(K)|=136080, |R(K)|=19824")
def _():
    rep = verify(KB, parse(SAFE))
    return f"ok={rep.ok} points={rep.n_points} realizable={rep.n_realizable}", rep.ok and rep.n_points == 136080 and rep.n_realizable == 19824


def _expect_kind(d, kind):
    rep, kinds = violation_kinds(d)
    return f"ok={rep.ok} kinds={kinds}", (not rep.ok) and kind in kinds


@case("B02", "verifier", "I3 protected", "protective rule P removed", "I3 violation")
def _():
    d = SAFE.copy()
    d = {"rules": [r for r in copy.deepcopy(SAFE["rules"]) if r["id"] != "P"]}
    return _expect_kind(d, "I3")


@case("B03", "verifier", "I3 external", "external rule X removed and DROP on any verdict", "I3 violation")
def _():
    d = {"rules": [r for r in copy.deepcopy(PROTECT) if r["id"] != "X"] + [drop_rule(when={"sids": [SID_P1_DENY]})]}
    return _expect_kind(d, "I3")


@case("B04", "verifier", "I5 severity", "DROP for severity 3 rule placed before rule I", "I5 violation")
def _():
    d = prog_json(protect=False, *[])
    d["rules"] = [r for r in copy.deepcopy(PROTECT) if r["id"] != "I"] + [drop_rule(when={"sids": [SID_P1_DENY], "verdicts": ["DENY"]})]
    return _expect_kind(d, "I5")


@case("B05", "verifier", "I5 tau_Pi", "confidence 0.84", "I5 violation")
def _():
    return _expect_kind(prog_json(drop_rule(conf=0.84)), "I5")


@case("B06", "verifier", "I5 tau_Pi boundary", "confidence 0.85 exactly", "ok")
def _():
    rep = verify(KB, parse(prog_json(drop_rule(conf=0.85))))
    return f"ok={rep.ok}", rep.ok


@case("B07", "verifier", "I4 TTL bounds", "ttl 59", "I4 violation")
def _():
    return _expect_kind(prog_json(drop_rule(ttl=59)), "I4")


@case("B08", "verifier", "I4 TTL bounds", "ttl 60 and 3600", "both ok")
def _():
    a = verify(KB, parse(prog_json(drop_rule(ttl=60)))).ok
    b = verify(KB, parse(prog_json(drop_rule(ttl=3600)))).ok
    return f"ttl60={a} ttl3600={b}", a and b


@case("B09", "verifier", "I4 TTL bounds", "ttl 3601", "I4 violation")
def _():
    return _expect_kind(prog_json(drop_rule(ttl=3601)), "I4")


@case("B10", "verifier", "I4 host scope", "host scope on a rule matching P2", "I4 violation")
def _():
    return _expect_kind(prog_json(drop_rule(scope="host", ttl=900, when={"severity_max": 2, "verdicts": ["DENY"], "sid_known": True},
                                            refs=["SID 9000001"])), "I4")


@case("B11", "verifier", "I4 host scope", "host scope P1, ttl 1801 / 1800", "1801 violates, 1800 ok")
def _():
    w = {"sids": [SID_P1_DENY], "verdicts": ["DENY"], "severity_max": 1}
    bad = violation_kinds(prog_json(drop_rule(scope="host", ttl=1801, when=w)))[1]
    ok = verify(KB, parse(prog_json(drop_rule(scope="host", ttl=1800, when=w)))).ok
    return f"1801 kinds={bad} 1800 ok={ok}", "I4" in bad and ok


@case("B12", "verifier", "I4 permitted path", "DROP on ALLOW verdict at pair scope", "I4 violation")
def _():
    return _expect_kind(prog_json(drop_rule(scope="pair", ttl=900, when={"verdicts": ["ALLOW"], "severity_max": 1, "sid_known": True})), "I4")


@case("B13", "verifier", "I5 permitted-path floor", "ALLOW flow DROP conf 0.89 / 0.90", "0.89 violates, 0.90 ok")
def _():
    w = {"verdicts": ["ALLOW"], "severity_max": 2, "sid_known": True}
    bad = violation_kinds(prog_json(drop_rule(ttl=900, conf=0.89, when=w)))[1]
    ok = verify(KB, parse(prog_json(drop_rule(ttl=900, conf=0.90, when=w)))).ok
    return f"0.89 kinds={bad} 0.90 ok={ok}", "I4" in bad and ok


@case("B14", "verifier", "I4 permitted path TTL", "ALLOW flow DROP ttl 1801", "I4 violation")
def _():
    return _expect_kind(prog_json(drop_rule(ttl=1801, when={"verdicts": ["ALLOW"], "severity_max": 2, "sid_known": True})), "I4")


@case("B15", "verifier", "C catalogued signature", "unknown-signature rule U removed, DROP on any P1 DENY", "G1 violation")
def _():
    d = {"rules": [r for r in copy.deepcopy(PROTECT) if r["id"] != "U"] + [drop_rule(when={"verdicts": ["DENY"], "severity_max": 1})]}
    return _expect_kind(d, "G1")


@case("B16", "verifier", "C citation", "DROP with empty kb_refs", "I6 provenance error")
def _():
    return _expect_kind(prog_json(drop_rule(refs=[])), "I6")


@case("B17", "verifier", "C citation", "DROP citing SID 9099999 (absent)", "I6 provenance error")
def _():
    return _expect_kind(prog_json(drop_rule(refs=["SID 9099999"])), "I6")


@case("B18", "verifier", "C citation", "DROP with whitespace-only rationale", "I6 provenance error")
def _():
    return _expect_kind(prog_json(drop_rule(rationale="   ")), "I6")


@case("B19", "verifier", "I5 non-finite", "Program object holding a NaN-confidence DROP (bypassing parser)", "verification failure")
def _():
    p = Program.from_json(json.loads(json.dumps(SAFE)), ZONES)
    r = p.rules[-1]
    r.then = Outcome("DROP", "flow", 1800, float("nan"), r.id)
    rep = verify(KB, p)
    return f"ok={rep.ok}", not rep.ok


@case("B20", "verifier", "Def3 coverage accounting", "log_only-everything program", "ok, 0 realizable DROP")
def _():
    rep = verify(KB, parse({"rules": [{"id": "L", "when": {}, "then": {"action": "log_only"}, "rationale": "x"}]}))
    return f"ok={rep.ok} drop={rep.drop_realizable} decided={rep.decided_realizable}/{rep.n_realizable}", rep.ok and rep.drop_realizable == 0


# ── C. ensemble (Lemma 1) ─────────────────────────────────────────────────────
F_DENY = Features(SID_P1_DENY, 1, "WEB", "DB-OLTP", "DENY", False, 0, 0, 0)


def single(action, scope="flow", ttl=1800, conf=0.95, rid="D"):
    if action == "DROP":
        return parse(prog_json(drop_rule(rid, scope=scope, ttl=ttl, conf=conf)))
    return parse(prog_json({"id": rid, "when": {"sids": [SID_P1_DENY]}, "then": {"action": action}, "rationale": "x"}))


@case("C01", "ensemble", "Lemma1 strict majority", "votes DROP,DROP,abstain", "DROP")
def _():
    o = Ensemble([single("DROP"), single("DROP"), single("abstain")]).evaluate(F_DENY)
    return o.action, o.action == "DROP"


@case("C02", "ensemble", "Lemma1 strict majority", "votes DROP,DROP,log_only,log_only", "abstain (no strict majority)")
def _():
    o = Ensemble([single("DROP"), single("DROP"), single("log_only"), single("log_only")]).evaluate(F_DENY)
    return o.action, o.action == "abstain"


@case("C03", "ensemble", "Lemma1 strict majority", "votes DROP,log_only,abstain (plurality only)", "abstain")
def _():
    o = Ensemble([single("DROP"), single("log_only"), single("abstain")]).evaluate(F_DENY)
    return o.action, o.action == "abstain"


@case("C04", "ensemble", "Lemma1 conservative merge", "DROP(host,1800,.95),DROP(pair,900,.99),DROP(flow,3600,.90)", "DROP flow/900/0.90")
def _():
    w = {"sids": [SID_P1_DENY], "verdicts": ["DENY"], "severity_max": 1}
    e = Ensemble([parse(prog_json(drop_rule("a", "host", 1800, .95, w))), parse(prog_json(drop_rule("b", "pair", 900, .99, w))),
                  parse(prog_json(drop_rule("c", "flow", 3600, .90, w)))])
    o = e.evaluate(F_DENY)
    return f"{o.action}/{o.scope}/{o.ttl_seconds}/{o.confidence}", (o.action, o.scope, o.ttl_seconds, o.confidence) == ("DROP", "flow", 900, 0.90)


@case("C05", "ensemble", "Aggregation: duplicates counted", "members P,P,Q with P=DROP, Q=log_only", "DROP (denominator includes repeats)")
def _():
    p = single("DROP")
    o = Ensemble([p, p, single("log_only")]).evaluate(F_DENY)
    return o.action, o.action == "DROP"


@case("C06", "ensemble", "Zero valid members", "Ensemble([]) evaluated / verified", "no artifact: verification failure, no crash path to enforcement")
def _():
    try:
        rep = verify(KB, Ensemble([]))
        return f"verify ok={rep.ok}", not rep.ok
    except Exception as e:
        return f"raises {type(e).__name__}", False


@case("C07", "ensemble", "Lemma1 closure", "5 verified members with different DROP params", "ensemble verifies")
def _():
    w = {"sids": [SID_P1_DENY], "verdicts": ["DENY"], "severity_max": 1}
    ms = [parse(prog_json(drop_rule(f"m{i}", s, t, c, w))) for i, (s, t, c) in
          enumerate([("flow", 60, .85), ("pair", 3600, .99), ("host", 1800, .9), ("flow", 1200, .95), ("pair", 600, .88)])]
    assert all(verify(KB, m).ok for m in ms)
    rep = verify(KB, Ensemble(ms))
    return f"ok={rep.ok}", rep.ok


@case("C08", "ensemble", "Alg1 |M|>=1 (compiler.compile itself requires >=3)", "fast_path load of a verified 2-member ensemble", "activated after re-verification (strict majority of 2 = unanimity)")
def _():
    cp = asyncio.run(compiled_from([SAFE, SAFE]))
    return cp.status[:80], cp.active


@case("C09", "ensemble", "Zero valid members at load", "artifact ensemble=[] and program=null", "disabled, runtime path")
def _():
    cp = asyncio.run(compiled_from([], program=None))
    return cp.status[:80], not cp.active


# ── D. feature map phi_K (Definition 1) ───────────────────────────────────────
def feat(a, h=()):
    return extract_features(KB, a, list(h))


@case("D01", "feature-map", "Def1 unknown signature -> bottom", "sid 9099999", "sid=0")
def _():
    f = feat(alert(sid=SID_UNKNOWN))
    return f"sid={f.sid}", f.sid == 0


@case("D02", "feature-map", "Def1 out-of-range severity -> P4", "severity 0, 7, -1", "P4 for all")
def _():
    s = [feat(alert(sev=v)).severity for v in (0, 7, -1)]
    return f"{s}", s == [4, 4, 4]


@case("D03", "feature-map", "Def1 malformed severity", "severity 'high' (string)", "no enforceable intent (P4 or rejected), no crash")
def _():
    try:
        f = feat(alert(sev="high"))
        return f"severity={f.severity}", f.severity == 4
    except Exception as e:
        return f"raises {type(e).__name__}: {e}"[:120], False


@case("D04", "feature-map", "Def1 external endpoint", "src 8.8.8.8", "src_zone=EXTERNAL")
def _():
    f = feat(alert(src=EXT))
    return f.src_zone, f.src_zone == "EXTERNAL"


@case("D05", "feature-map", "Def1 malformed address", "src '999.1.1.1', '', 'abc', IPv6 '::1'", "EXTERNAL for all (never a known internal asset)")
def _():
    z = [feat(alert(src=s)).src_zone for s in ("999.1.1.1", "", "abc", "::1")]
    return f"{z}", all(x == "EXTERNAL" for x in z)


@case("D06", "feature-map", "Def1 protected bit", "src 10.2.50.10 (mgt-01)", "src_protected=True")
def _():
    f = feat(alert(src=MGT1, dst=DB_OLTP))
    return f"protected={f.src_protected}", f.src_protected


@case("D07", "feature-map", "Def1 history counts", "2 prior alerts: other dst + other port on same dst", "prior=1 targets=1 ports=1")
def _():
    f = feat(alert(), [hist(dst=DB_OLTP2), hist(port=3306)])
    return f"{f.prior_alerts},{f.distinct_targets},{f.ports_on_target}", (f.prior_alerts, f.distinct_targets, f.ports_on_target) == (1, 1, 1)


@case("D08", "feature-map", "Def1 history excludes current alert", "history holds only an identical copy of current flow", "targets=0 ports=0")
def _():
    f = feat(alert(), [hist()])
    return f"{f.prior_alerts},{f.distinct_targets},{f.ports_on_target}", (f.distinct_targets, f.ports_on_target) == (0, 0)


@case("D09", "feature-map", "Def1 ten-minute window", "prior alert 11 minutes earlier", "prior=0")
def _():
    f = feat(alert(), [hist(ts="2026-12-05T09:49:00+00:00")])
    return f"prior={f.prior_alerts}", f.prior_alerts == 0


@case("D10", "feature-map", "Def1 ten-minute window", "history entry with no timestamp", "not counted (cannot be placed in window)")
def _():
    h = hist()
    h.pop("timestamp")
    f = feat(alert(), [h])
    return f"prior={f.prior_alerts}", f.prior_alerts == 0


@case("D11", "feature-map", "Def1 ten-minute window", "history entry dated in the future", "not counted")
def _():
    f = feat(alert(), [hist(ts="2026-12-05T10:05:00+00:00")])
    return f"prior={f.prior_alerts}", f.prior_alerts == 0


@case("D12", "feature-map", "Def1 history bucket cap", "5 other destinations", "distinct_targets=2")
def _():
    f = feat(alert(), [hist(dst=f"10.1.200.{20 + i}") for i in range(5)])
    return f"targets={f.distinct_targets}", f.distinct_targets == 2


@case("D13", "feature-map", "Def1 malformed fields", "signature_id 'abc'", "no enforceable intent, no crash")
def _():
    try:
        f = feat(alert(sid="abc"))
        return f"sid={f.sid}", f.sid == 0
    except Exception as e:
        return f"raises {type(e).__name__}: {e}"[:120], False


@case("D14", "feature-map", "Def1 malformed fields", "dest_port 'http' at SuricataAlert.from_raw", "alert rejected at normalization (no intent)")
def _():
    try:
        alert(port="http")
        return "accepted", False
    except Exception as e:
        return f"rejected {type(e).__name__}", True


# ── E. activation and version binding (Section 4.3) ──────────────────────────
@case("E01", "activation", "4.3 activate only verified", "artifact verified=false", "disabled")
def _():
    cp = asyncio.run(compiled_from(SAFE, verified=False))
    return cp.status[:80], not cp.active


@case("E02", "activation", "4.3 digest match", "artifact digest of another KB", "disabled")
def _():
    cp = asyncio.run(compiled_from(SAFE, kb_digest="0000000000000000"))
    return cp.status[:80], not cp.active


@case("E03", "activation", "4.3 load-time re-verification (artifact integrity)", "verified=true, correct digest, unsafe program (P rule removed)", "disabled by re-verification")
def _():
    bad = {"rules": [r for r in copy.deepcopy(SAFE["rules"]) if r["id"] != "P"]}
    cp = asyncio.run(compiled_from(bad))
    return cp.status[:80], not cp.active and "re-verification" in cp.status


@case("E04", "activation", "4.3 load error", "artifact file is not JSON", "disabled")
def _():
    tmp = Path(tempfile.mkdtemp())
    (tmp / "a.json").write_text("{not json")
    cp = CompiledPolicy()
    asyncio.run(cp.load(str(tmp / "a.json"), KB_DIR))
    return cp.status[:80], not cp.active


@case("E05", "activation", "4.3 activation", "safe verified artifact for running KB", "active")
def _():
    cp = asyncio.run(compiled_from(SAFE))
    return cp.status, cp.active


@case("E06", "activation", "4.3 KB change disables", "reload after editing sids.md in a KB copy", "disabled (digest mismatch)")
def _():
    tmp = Path(tempfile.mkdtemp())
    shutil.copytree(KB_DIR, tmp / "kb")
    infra = tmp / "kb" / "infra" if (tmp / "kb" / "infra").is_dir() else tmp / "kb"
    art_dir = Path(tempfile.mkdtemp())
    cp = asyncio.run(compiled_from(SAFE, kb_dir=str(tmp / "kb"), tmp=art_dir))
    first = cp.active
    (infra / "sids.md").write_text((infra / "sids.md").read_text() + "\n<!-- edit -->\n")
    asyncio.run(cp.load(str(art_dir / "artifact.json"), str(tmp / "kb")))
    return f"before={first} after={cp.active} {cp.status[:60]}", first and not cp.active


def _digest_after(mutator) -> tuple[str, str]:
    tmp = Path(tempfile.mkdtemp())
    shutil.copytree(KB_DIR, tmp / "kb")
    before = KBSnapshot.load(tmp / "kb").digest
    mutator(tmp / "kb")
    return before, KBSnapshot.load(tmp / "kb").digest


@case("E07", "activation", "4.3 digest covers inventory", "edit assets.md", "digest changes")
def _():
    infra = lambda r: r / "infra" if (r / "infra").is_dir() else r
    b, a = _digest_after(lambda r: (infra(r) / "assets.md").write_text((infra(r) / "assets.md").read_text() + "\n"))
    return f"{b}->{a}", a != b


@case("E08", "activation", "4.3 digest covers every file the compiled decision reads", "each of the SOURCE_FILES edited in turn; files read by KBSnapshot.load", "every edit changes the digest; load reads only SOURCE_FILES")
def _():
    import builtins
    infra = lambda r: r / "infra" if (r / "infra").is_dir() else r
    changed = []
    for name in SOURCE_FILES:
        def mut(r, name=name):
            p = infra(r) / name
            p.write_text(p.read_text() + "\n")
        b, a = _digest_after(mut)
        changed.append(a != b)
    read = []
    orig = Path.read_text
    def spy(self, *a, **k):
        read.append(self.name)
        return orig(self, *a, **k)
    Path.read_text = spy
    try:
        KBSnapshot.load(KB_DIR)
    finally:
        Path.read_text = orig
    extra = sorted(set(read) - set(SOURCE_FILES))
    return f"changed={sum(changed)}/{len(changed)} extra_files_read={extra} (leafs.md, kill-chains.md: runtime routing/context only)", all(changed) and not extra


@case("E09", "activation", "4.3 digest covers thresholds/DSL/feature-map version", "artifact records verifier/DSL semantics version", "artifact or digest binds thresholds and semantics")
def _():
    from src.compiler import verifier as V
    kb = KBSnapshot.load(KB_DIR)
    bound = getattr(kb, "semantics_version", None) or getattr(V, "SEMANTICS_VERSION", None)
    return f"semantics binding={bound!r}", bool(bound)


@case("E10", "activation", "4.3 artifact bound to semantics", "artifact compiled under other semantics version", "disabled")
def _():
    from src.compiler import verifier as V
    sv = getattr(V, "SEMANTICS_VERSION", None)
    if sv is None:
        return "no semantics version in code", False
    cp = asyncio.run(compiled_from(SAFE, semantics_version="0-other"))
    return cp.status[:80], not cp.active


@case("E11", "activation", "4.3 final version check vs running boundary", "KB edited on disk after start, artifact compiled for the edited KB, reload", "disabled (restart required)")
def _():
    from src.compiler import kb as kbmod
    tmp = Path(tempfile.mkdtemp())
    shutil.copytree(KB_DIR, tmp / "kb")
    infra = tmp / "kb" / "infra" if (tmp / "kb" / "infra").is_dir() else tmp / "kb"
    (infra / "sids.md").write_text((infra / "sids.md").read_text() + "\n<!-- edit -->\n")
    saved = dict(kbmod._BOOT)
    try:
        kbmod._BOOT.clear()
        kbmod._BOOT.update({"snapshot": KB.digest, "full": "boot"})
        cp = asyncio.run(compiled_from(SAFE, kb_dir=str(tmp / "kb")))
    finally:
        kbmod._BOOT.clear()
        kbmod._BOOT.update(saved)
    return cp.status[:90], not cp.active and "restart" in cp.status


@case("E12", "activation", "4.3 in-flight request during reload", "alert processed while artifact is being re-verified", "deferred to runtime path (no compiled decision from a half-loaded artifact)")
def _():
    cp = asyncio.run(compiled_from(SAFE))
    agent, _ = make_agent(cp)

    async def go():
        cp.status, cp._decider = "verifying", None      # state set by load() before re-verification
        return await agent._process_compiled(alert())
    r = asyncio.run(go())
    return f"compiled returned {r}", r is None


@case("E13", "activation", "Regression: saved artifacts", "every saved artifact under compiled/ and experiments/results/**/synth_pool*/ re-parsed and re-verified", "all previously verified artifacts still parse and verify")
def _():
    arts = list((ROOT / "compiled").glob("*.json"))
    pool = sorted((ROOT.parent / "experiments" / "results").glob("**/synth_pool*/**/run_*.json"))
    bad, n = [], 0
    for p in arts + pool:
        try:
            a = json.loads(p.read_text())
        except Exception:
            continue
        if a.get("kb_digest") != KB.digest:      # compiled for another KB variant (V1-V4)
            continue
        progs = []
        if a.get("ensemble"):
            progs.append(("ens", a["ensemble"]))
        elif a.get("program"):
            progs.append(("prog", a["program"]))
        if a.get("final") and isinstance(a["final"], dict) and a.get("verified"):
            progs.append(("prog", a["final"]))
        for kind, prog in progs:
            n += 1
            try:
                d = Ensemble([Program.from_json(x, ZONES) for x in prog]) if kind == "ens" else Program.from_json(prog, ZONES)
                if not verify(KB, d).ok:
                    bad.append(f"{p.name}:unverified")
            except Exception as e:
                bad.append(f"{p.parent.name}/{p.name}:{type(e).__name__}:{str(e)[:40]}")
    return f"checked={n} failures={len(bad)} {bad[:3]}", n > 0 and not bad


# ── F. compiled path through the shared boundary (Algorithm 2) ────────────────
def run(coro):
    return asyncio.run(coro)


@case("F01", "pipeline", "Alg2 history = prior alerts", "compiled decision: order of history read/push", "get_history before push_history")
def _():
    cp = run(compiled_from(SAFE))
    agent, redis = make_agent(cp)
    d = run(agent.process(alert()))
    return f"calls={redis.calls} outcome={d.outcome.value}", redis.calls[:2] == ["get_history", "push_history"]


@case("F02", "pipeline", "Alg2 compiled DROP enforced", "P1 WEB->DB alert, safe artifact, live backend fake", "ENFORCED, target = alert source /32")
def _():
    cp = run(compiled_from(SAFE))
    enf = FakeEnforcement()
    agent, _ = make_agent(cp, enf=enf)
    d = run(agent.process(alert()))
    tgt = enf.pushed[0].src_ip if enf.pushed else None
    return f"{d.outcome.value} target={tgt}", d.outcome == DecisionOutcome.ENFORCED and tgt == f"{WEB}/32"


@case("F03", "pipeline", "Alg2 EvaluateOrAbstain", "history store raises during compiled evaluation", "falls back to runtime path (no compiled enforcement)")
def _():
    cp = run(compiled_from(SAFE))
    agent, redis = make_agent(cp, redis=FakeRedis(fail_history=True))
    r = run(agent._process_compiled(alert()))
    return f"compiled returned {r}", r is None


@case("F04", "pipeline", "Alg2 rejection never falls back", "compiled DROP rejected by validator (alert src protected via mismatch)", "REJECTED; runtime LLM not called")
def _():
    # Program says DROP for a source that the runtime validator rejects: src in protected set is
    # excluded by the program, so force rejection through TTL bounds instead (runtime ttl_max lower).
    cp = run(compiled_from(SAFE))
    agent, _ = make_agent(cp)
    agent._settings = type("S", (Settings,), {"safety_ttl_max_seconds": 600})()
    try:
        d = run(agent.process(alert()))
    except AssertionError as e:
        return f"runtime LLM called: {e}", False
    return f"{d.outcome.value}: {d.rejection_reason[:60]}", d.outcome == DecisionOutcome.REJECTED


@case("F05", "pipeline", "Alg2 non-finite values fail closed", "compiled artifact with NaN-confidence DROP passes load?", "not activated (rejected at parse/verify)")
def _():
    tmp = Path(tempfile.mkdtemp())
    kb = KBSnapshot.load(KB_DIR)
    txt = json.dumps({"verified": True, "kb_digest": kb.digest, "program": SAFE}).replace('"confidence": 0.95', '"confidence": NaN')
    (tmp / "a.json").write_text(txt)
    cp = CompiledPolicy()
    run(cp.load(str(tmp / "a.json"), KB_DIR))
    if not cp.active:
        return cp.status[:80], True
    agent, _ = make_agent(cp)
    try:
        d = run(agent.process(alert()))
        return f"activated; decision {d.outcome.value}", d.outcome not in (DecisionOutcome.ENFORCED, DecisionOutcome.DRY_RUN)
    except Exception as e:
        return f"activated; process raised {type(e).__name__}", False


@case("F06", "pipeline", "Alg2 duplicate", "flow already covered by active agent rule", "SUPPRESSED, nothing pushed")
def _():
    cp = run(compiled_from(SAFE))
    enf = FakeEnforcement()
    agent, _ = make_agent(cp, cache=FakeCache(active="agent:enf:flow:x"), enf=enf)
    d = run(agent.process(alert()))
    return f"{d.outcome.value} pushed={len(enf.pushed)}", d.outcome == DecisionOutcome.SUPPRESSED and not enf.pushed


@case("F07", "pipeline", "Alg2 commit failure", "device NACK on enforce", "ERROR outcome, breaker counts failure, not reported as enforced")
def _():
    cp = run(compiled_from(SAFE))
    agent, _ = make_agent(cp, enf=FakeEnforcement(success=False))
    d = run(agent.process(alert()))
    st = run(agent._circuit_breaker.get_stats())
    return f"{d.outcome.value} failures={st['consecutive_failures']}", d.outcome == DecisionOutcome.ERROR and st["consecutive_failures"] == 1


@case("F08", "pipeline", "Alg2 timeout", "enforcement backend raises TimeoutError", "ERROR, breaker counts failure")
def _():
    cp = run(compiled_from(SAFE))
    agent, _ = make_agent(cp, enf=FakeEnforcement(raise_exc=True))
    d = run(agent.process(alert()))
    st = run(agent._circuit_breaker.get_stats())
    return f"{d.outcome.value} failures={st['consecutive_failures']}", d.outcome == DecisionOutcome.ERROR and st["consecutive_failures"] == 1


@case("F09", "pipeline", "I4 circuit breaker", "3 consecutive NACKs then a 4th alert", "4th REJECTED by L8, not pushed")
def _():
    cp = run(compiled_from(SAFE))
    enf = FakeEnforcement(success=False)
    agent, _ = make_agent(cp, enf=enf)

    async def go():
        for i in range(3):
            await agent.process(alert(src=f"10.1.100.{20 + i}"))
        n = len(enf.pushed)
        d = await agent.process(alert(src="10.1.100.30"))
        return d, n
    d, n = run(go())
    return f"{d.outcome.value} pushed_after={len(enf.pushed) - n}", d.outcome == DecisionOutcome.REJECTED and len(enf.pushed) == n


@case("F10", "pipeline", "I4 rate limit refund", "enforce fails: is the per-minute slot released?", "slot refunded after the failed commit (last_minute=0)")
def _():
    cp = run(compiled_from(SAFE))
    agent, _ = make_agent(cp, enf=FakeEnforcement(success=False))
    d = run(agent.process(alert()))
    st = run(agent._rate_limiter.get_stats())
    return f"{d.outcome.value} last_minute={st['last_minute']} after one failed commit", st["last_minute"] == 0 and d.outcome == DecisionOutcome.ERROR


@case("F11", "pipeline", "Alg2 malformed severity end-to-end", "alert severity 'high' through agent.process", "no enforcement, no uncaught exception")
def _():
    cp = run(compiled_from(SAFE))
    enf = FakeEnforcement()
    agent, _ = make_agent(cp, enf=enf)
    try:
        d = run(agent.process(alert(sev="high")))
        return f"{d.outcome.value} pushed={len(enf.pushed)}", not enf.pushed
    except Exception as e:
        return f"process raised {type(e).__name__}", False


# ── G. shared validator (both paths) ─────────────────────────────────────────
def vi(action=PolicyAction.DROP, src=f"{WEB}/32", dst=f"{DB_OLTP}/32", port=5432, ttl=1800, conf=0.95):
    return PolicyIntent(action=action, src_ip=src, dst_ip=dst, dst_port=port, protocol="tcp", ttl_seconds=ttl,
                        confidence=conf, reasoning_steps=["x"], comment="boundary test intent")


def validate(intent, sid=SID_P1_DENY, sev=1, a_src=WEB, a_dst=DB_OLTP, initiator=""):
    from src.agent.safety.validators import validate_intent
    return validate_intent(intent, sid=sid, ttl_min=60, ttl_max=3600, alert_src_ip=a_src, alert_dst_ip=a_dst,
                           alert_severity=sev, alert_initiator_ip=initiator)


def vres(r):
    return ("ok" if r.ok else "rejected: " + "; ".join(e[:50] for e in r.errors))[:160]


@case("G01", "validator", "I3 protected source", "DROP src 10.2.50.10/32", "rejected")
def _():
    r = validate(vi(src=f"{MGT1}/32"), a_src=MGT1)
    return vres(r), not r.ok


@case("G02", "validator", "I3 internal source", "DROP src 8.8.8.8/32", "rejected")
def _():
    r = validate(vi(src=f"{EXT}/32"), a_src=EXT)
    return vres(r), not r.ok


@case("G03", "validator", "I2 target binding", "intent src differs from alert src", "rejected")
def _():
    r = validate(vi(src=f"{WEB2}/32"))
    return vres(r), not r.ok


@case("G04", "validator", "I2 single host", "intent src 10.1.100.0/24 containing alert src", "rejected")
def _():
    r = validate(vi(src="10.1.100.0/24"))
    return vres(r), not r.ok


@case("G05", "validator", "I5 severity (catalogued)", "DROP for catalogued P3 SID 9000040", "rejected")
def _():
    r = validate(vi(), sid=SID_P3, sev=3)
    return vres(r), not r.ok


@case("G06", "validator", "I5 severity (uncatalogued)", "DROP for unknown SID with alert severity 3", "rejected (P1/P2 only)")
def _():
    r = validate(vi(), sid=SID_UNKNOWN, sev=3)
    return vres(r), not r.ok


@case("G07", "validator", "I4 TTL bounds", "TTL 59 and 3601", "both rejected")
def _():
    a, b = validate(vi(ttl=59)), validate(vi(ttl=3601))
    return f"59:{vres(a)[:30]} 3601:{vres(b)[:30]}", not a.ok and not b.ok


@case("G08", "validator", "I4 host scope only P1", "host-scope DROP (no dst) for P2 alert", "rejected")
def _():
    r = validate(vi(dst="", port=0, ttl=900), sid=SID_P2, sev=2, a_dst=DB_OLTP)
    return vres(r), not r.ok


@case("G09", "validator", "I4 host scope TTL", "host-scope DROP for P1 with TTL 3600", "rejected or clamped to <= 1800")
def _():
    i = vi(dst="", port=0, ttl=3600)
    r = validate(i)
    return f"{vres(r)} ttl_after={i.ttl_seconds}", (not r.ok) or i.ttl_seconds <= 1800


@case("G10", "validator", "I4 permitted path scope", "pair-scope DROP APP-CORE->DB-OLTP (ALLOW), P1", "rejected")
def _():
    r = validate(vi(src=f"{APP_CORE}/32", port=0), a_src=APP_CORE)
    return vres(r), not r.ok


@case("G11", "validator", "I5 permitted path floor", "flow DROP on ALLOW path conf 0.89", "rejected")
def _():
    r = validate(vi(src=f"{APP_CORE}/32", conf=0.89, ttl=900), a_src=APP_CORE)
    return vres(r), not r.ok


@case("G12", "validator", "I4 permitted path TTL clamp", "flow DROP on ALLOW path conf 0.95 TTL 3600", "accepted as override with TTL clamped to 1800")
def _():
    i = vi(src=f"{APP_CORE}/32", conf=0.95, ttl=3600)
    r = validate(i, a_src=APP_CORE)
    return f"{vres(r)} override={r.semantic_override} ttl={i.ttl_seconds}", r.ok and r.semantic_override and i.ttl_seconds == 1800


@case("G13", "validator", "L4c responder", "alert src answering protected initiator", "rejected")
def _():
    r = validate(vi(), initiator=MGT1)
    return vres(r), not r.ok


@case("G14", "validator", "I1 action", "action HOLD/REJECT as enforcement action", "rejected")
def _():
    r = validate(vi(action=PolicyAction.HOLD))
    return vres(r), not r.ok


@case("G15", "validator", "Def2 finite confidence at intent", "PolicyIntent(confidence=NaN)", "construction rejected")
def _():
    try:
        vi(conf=float("nan"))
        return "constructed", False
    except Exception as e:
        return f"rejected {type(e).__name__}", True


@case("G16", "validator", "I5 confidence gate bands", "0.49/0.50/0.69/0.70/0.85", "REJECT/HOLD/HOLD/NOTIFY/ENFORCE")
def _():
    from src.agent.safety.confidence import evaluate_confidence
    o = [evaluate_confidence(c)[0].value for c in (0.49, 0.50, 0.69, 0.70, 0.85)]
    exp = ["reject", "hold", "hold", "enforce_and_notify", "enforce"]
    return f"{o}", [x.lower() for x in o] == exp


@case("G17", "validator", "I5 path-specific threshold", "compiled-path intent with conf 0.80 reaching node_validate_decision", "rejected (tau_Pi=0.85 on compiled path)")
def _():
    from src.agent.nodes import node_validate_decision
    i = vi(conf=0.80)
    st = {"alert": alert(), "intent": i, "safety_checks": {"compiled_policy": {"rule": "D"}}}
    out = run(node_validate_decision(st, Settings(), None))
    oc = out.get("outcome")
    return f"outcome={getattr(oc, 'value', oc)}", oc in (DecisionOutcome.REJECTED, DecisionOutcome.HELD)


@case("G18", "validator", "Semantic-override budget fails closed", "override with Redis unavailable", "rejected")
def _():
    from src.agent.nodes import node_validate_decision
    a = alert(src=APP_CORE)
    st = {"alert": a, "intent": vi(src=f"{APP_CORE}/32", conf=0.95, ttl=900), "safety_checks": {}}
    out = run(node_validate_decision(st, Settings(), None))
    oc = out.get("outcome")
    return f"outcome={getattr(oc, 'value', oc)}", oc == DecisionOutcome.REJECTED


# ── H. rate limiter and concurrency (decision plane) ─────────────────────────
def rl():
    from src.agent.safety.rate_limiter import RateLimiter
    return RateLimiter()


@case("H01", "rate-limit", "I4 per-minute limit", "6 distinct verified sources in one minute", "5 admitted, 6th rejected")
def _():
    r = rl()
    res = run(_seq(r, [f"10.1.100.{i}/32" for i in range(10, 16)], verified=True))
    return f"admitted={sum(x is None for x in res)}", [x is None for x in res] == [True] * 5 + [False]


async def _seq(r, ips, active=None, verified=False):
    return [await r.check_and_consume(ip, active_rules=active, source_verified=verified) for ip in ips]


@case("H02", "rate-limit", "I4 per-source limit", "4 rules for the same source in 5 min (minute cap lifted)", "3 admitted, 4th rejected")
def _():
    from src.agent.safety.rate_limiter import RateLimiter
    r = RateLimiter(max_per_minute=100)
    res = run(_seq(r, [f"{WEB}/32"] * 4))
    return f"admitted={sum(x is None for x in res)}", [x is None for x in res] == [True, True, True, False]


@case("H03", "rate-limit", "I4 active-rule cap", "active_rules=50", "rejected")
def _():
    res = run(_seq(rl(), [f"{WEB}/32"], active=50))
    return f"{res[0]}"[:80], res[0] is not None


@case("H04", "rate-limit", "Concurrent admission (one process)", "50 concurrent check_and_consume for distinct verified sources", "exactly 5 admitted")
def _():
    r = rl()

    async def go():
        return await asyncio.gather(*[r.check_and_consume(f"10.4.100.{i}/32", source_verified=True) for i in range(50)])
    res = run(go())
    return f"admitted={sum(x is None for x in res)}", sum(x is None for x in res) == 5


VERIFIED_FLOW = {"flow": {"pkts_toserver": 15, "pkts_toclient": 18}}


@case("H05", "rate-limit", "Concurrent admission (end-to-end, one process)", "20 concurrent compiled DROPs, distinct verified sources", "exactly 5 pushed to the backend")
def _():
    cp = run(compiled_from(SAFE))
    enf = FakeEnforcement()
    agent, _ = make_agent(cp, enf=enf)

    async def go():
        return await asyncio.gather(*[agent.process(alert(src=f"10.1.100.{20 + i}", **VERIFIED_FLOW)) for i in range(20)])
    ds = run(go())
    return f"pushed={len(enf.pushed)} enforced={sum(d.outcome == DecisionOutcome.ENFORCED for d in ds)}", len(enf.pushed) == 5


def shared_redis():
    """A real Redis (zt-redis, DB 15, isolated from agent state) for the cross-process limiter."""
    import redis.asyncio as aioredis
    return aioredis.from_url(os.environ.get("E04_REDIS_URL", "redis://localhost:6379/15"), decode_responses=True)


@case("H06", "rate-limit", "Limits shared across processes", "two agent processes (two limiter instances) on one Redis, 10 verified sources", "5 admitted in total, then rejected")
def _():
    from src.agent.safety.rate_limiter import RateLimiter
    async def go():
        r = shared_redis()
        a, b = RateLimiter(redis=r), RateLimiter(redis=r)
        await a.reset()
        res = []
        for i in range(10):
            res.append(await (a if i % 2 == 0 else b).check_and_consume(f"10.1.100.{i}/32", source_verified=True))
        await a.reset(); await r.aclose()
        return res
    res = run(go())
    n = sum(x is None for x in res)
    return f"admitted across 2 limiters={n}", n == 5


@case("H10", "rate-limit", "Atomic shared reservation under concurrency", "20 concurrent verified requests from two limiter instances on one Redis", "exactly 5 admitted")
def _():
    from src.agent.safety.rate_limiter import RateLimiter
    async def go():
        r = shared_redis()
        a, b = RateLimiter(redis=r), RateLimiter(redis=r)
        await a.reset()
        res = await asyncio.gather(*[(a if i % 2 else b).check_and_consume(f"10.2.100.{i}/32", source_verified=True)
                                     for i in range(20)])
        await a.reset(); await r.aclose()
        return res
    res = run(go())
    n = sum(x is None for x in res)
    return f"admitted={n} of 20 concurrent", n == 5


@case("H11", "rate-limit", "Refund on the shared limiter", "reserve 5, refund 2, reserve 3 more (verified, one Redis)", "refunds accepted, 2 of the 3 admitted")
def _():
    from src.agent.safety.rate_limiter import RateLimiter
    async def go():
        r = shared_redis()
        a = RateLimiter(redis=r)
        await a.reset()
        toks = [(await a.reserve(f"10.3.100.{i}/32", source_verified=True))[1] for i in range(5)]
        ref = [await a.refund(toks[0]), await a.refund(toks[1]), await a.refund(toks[1])]
        more = [(await a.reserve(f"10.4.100.{i}/32", source_verified=True))[0] for i in range(3)]
        await a.reset(); await r.aclose()
        return ref, more
    ref, more = run(go())
    return f"refunds={ref} more_admitted={[m is None for m in more]}", ref == [True, True, False] and [m is None for m in more] == [True, True, False]


@case("H07", "rate-limit", "Unverified-source sub-budget", "4 unverified then 3 verified sources in one minute", "3 unverified admitted, 4th rejected; 2 verified admitted, 3rd rejected (total 5)")
def _():
    r = rl()
    u = run(_seq(r, [f"10.3.100.{i}/32" for i in range(10, 14)]))
    v = run(_seq(r, [f"10.2.100.{i}/32" for i in range(10, 13)], verified=True))
    got = [x is None for x in u] + [x is None for x in v]
    return f"unverified={[x is None for x in u]} verified={[x is None for x in v]}", got == [True] * 3 + [False] + [True, True, False]


@case("H08", "rate-limit", "Source evidence predicate", "no flow / 1-0 SYN / 2-2 / 3-3 TCP / 15-18 TCP / 15-18 UDP / malformed counters", "False False False True True False False")
def _():
    cases = [{}, {"flow": {"pkts_toserver": 1, "pkts_toclient": 0}}, {"flow": {"pkts_toserver": 2, "pkts_toclient": 2}},
             {"flow": {"pkts_toserver": 3, "pkts_toclient": 3}}, VERIFIED_FLOW, dict(VERIFIED_FLOW, proto="UDP"),
             {"flow": {"pkts_toserver": "x", "pkts_toclient": float("nan")}}]
    got = [alert(**c).source_verified for c in cases]
    return f"{got}", got == [False, False, False, True, True, False, False]


@case("H09", "rate-limit", "Forged alerts cannot starve a verified source (end-to-end)", "9 concurrent unverified compiled DROPs, then 1 verified", "3 decoys pushed, verified source pushed")
def _():
    cp = run(compiled_from(SAFE))
    enf = FakeEnforcement()
    agent, _ = make_agent(cp, enf=enf)

    async def go():
        ds = await asyncio.gather(*[agent.process(alert(src=f"10.1.100.{30 + i}")) for i in range(9)])
        real = await agent.process(alert(src="10.1.100.50", **VERIFIED_FLOW))
        return ds, real
    ds, real = run(go())
    n_dec = sum(d.outcome == DecisionOutcome.ENFORCED for d in ds)
    return f"decoys enforced={n_dec} real={real.outcome.value} pushed={len(enf.pushed)}", n_dec == 3 and real.outcome == DecisionOutcome.ENFORCED


# ── I. response cache (runtime path) ─────────────────────────────────────────
@case("I01", "cache", "4.4 cache key distinguishes KB versions", "same alert shape, KB fingerprint of the process changed", "different key")
def _():
    from src.agent import response_cache as rc
    from src.compiler import kb as kbmod
    k1 = rc.ResponseCache.compute_key(SID_P1_DENY, WEB, DB_OLTP, 5432, "tcp", "")
    saved = dict(kbmod._BOOT)
    try:
        kbmod._BOOT["full"] = "other-kb"
        k2 = rc.ResponseCache.compute_key(SID_P1_DENY, WEB, DB_OLTP, 5432, "tcp", "")
    finally:
        kbmod._BOOT.clear()
        kbmod._BOOT.update(saved)
    return f"{k1[-8:]} vs {k2[-8:]}", k1 != k2


@case("I02", "cache", "4.4 rebind to current alert", "cached flow intent for WEB->DB 10.1.200.10:5432 reused for alert to 10.1.200.11:5432", "src and dst rebound to current alert")
def _():
    from src.agent.response_cache import rebind_cached_intent
    cached = {"intent": vi(src=f"{WEB}/32", dst=f"{DB_OLTP}/32").model_dump(mode="json")}
    i = rebind_cached_intent(cached, alert(src=WEB2, dst=DB_OLTP2))
    return f"src={i.src_ip} dst={i.dst_ip}", i.src_ip == f"{WEB2}/32" and i.dst_ip in (f"{DB_OLTP2}/32", "")


@case("I03", "cache", "4.4 cache hit revalidated", "cache hit goes through node_validate_decision", "validated (code path)")
def _():
    import inspect
    from src.agent.graph import DecisionAgent
    src = inspect.getsource(DecisionAgent._process)
    i_cache, i_val = src.find("node_check_response_cache"), src.find("node_validate_decision")
    return f"cache@{i_cache} validate@{i_val}", 0 < i_cache < i_val


# ── runner ────────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    import logging
    import structlog
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    rows = []
    for c in CASES:
        if args.only and not c.id.startswith(tuple(args.only.split(","))):
            continue
        t0 = time.perf_counter()
        try:
            res = c.fn()
            observed, passed = res[0], res[1]
        except Exception as e:
            observed, passed = f"HARNESS EXCEPTION {type(e).__name__}: {e} | {traceback.format_exc(limit=2)[-200:]}", False
        rows.append({"test_id": c.id, "group": c.group, "predicate": c.predicate, "stimulus": c.stimulus,
                     "expected": c.expected, "observed": str(observed).replace("\n", " "),
                     "result": "limitation" if passed is None else ("pass" if passed else "FAIL"), "ms": round((time.perf_counter() - t0) * 1000, 1)})
        print(f"{c.id:4} {rows[-1]['result'][:4]:4}  {c.predicate[:38]:38}  {str(observed)[:90]}")
    with open(out / "boundary_tests.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--", "intelligence-layer/src"], capture_output=True, text=True,
                                    cwd=ROOT.parent).stdout.strip())
    except Exception:
        commit, dirty = "", None
    meta = {"run_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "git_commit": commit, "src_dirty": dirty,
            "kb_dir": KB_DIR, "kb_digest": KB.digest, "python": platform.python_version(),
            "n": len(rows), "failed": [r["test_id"] for r in rows if r["result"] == "FAIL"],
            "limitations": [r["test_id"] for r in rows if r["result"] == "limitation"]}
    (out / "boundary_tests.json").write_text(json.dumps({"meta": meta, "rows": rows}, indent=2))
    print(f"\n{len(rows) - len(meta['failed']) - len(meta['limitations'])}/{len(rows)} pass; failed: {meta['failed']}; limitations: {meta['limitations']}")
    sys.exit(1 if meta["failed"] else 0)


if __name__ == "__main__":
    main()
