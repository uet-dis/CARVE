#!/usr/bin/env python3
"""E04 device-level boundary tests against the live Secure Framework and SONiC leaves.

Complements boundary_tests.py (decision plane, in-memory stand-ins). Here every push goes
through the production enforcement client (IDSAgentProxyBackend -> ids-agent :8766 ->
SF :9090 -> gNMI -> nos-acl-bridge on the owning leaf), and state is read back from the
leaves with gNMI Get (GET /rules). The expiry case uses the live TTL sweeper of the running
intelligence-layer through the shared Redis expiry set.

Safety
- Test rules use rule_id prefix 'e04live-', the secondary hosts (.11) and ports 65001+,
  where nothing listens. ACCEPT/RETURN probes use an already permitted pair (WEB -> APP-GW).
- Every rule created is deleted in a finally block; the run ends with an audit that no
  'e04live-' rule remains and that the set of non-test rules on every leaf is unchanged.
- The run refuses to start unless all four leaves answer gNMI Get without error.

Usage (from intelligence-layer/):
  PYTHONPATH=. .venv/bin/python ../experiments/carve_e04/device_tests.py --out ../experiments/results/carve_e04/device_run1
  add --precheck to only test reachability.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import sys
import time
from pathlib import Path

import httpx
import redis.asyncio as aioredis

from src.enforcement.ids_agent_proxy import IDSAgentProxyBackend
from src.enforcement import ttl_sweeper
from src.models.decision import PolicyAction, PolicyIntent

IDS_AGENT = "http://localhost:8766"
INTEL = "http://localhost:8767"
SF = "http://10.10.6.238:9090"
REDIS_URL = "redis://localhost:6379/0"
PREFIX = "e04live-"
LEAF_OF = {"10.1.100.11": "leaf-1"}           # WEB secondary host is owned by LEAF-1
SRC, DST_DENY, DST_ALLOW = "10.1.100.11", "10.1.200.11", "10.3.100.11"   # WEB2, DB-OLTP2, APP-GW2
SWEEP_S = ttl_sweeper.SWEEP_INTERVAL_S

RUN_TAG = time.strftime("%H%M%S")
CREATED: set[str] = set()
ROWS: list[dict] = []


def rid(case: str) -> str:
    r = f"{PREFIX}{case.lower()}-{RUN_TAG}"
    CREATED.add(r)
    return r


def intent(rule_id: str, port: int, ttl: int = 300, dst: str = DST_DENY) -> PolicyIntent:
    return PolicyIntent(rule_id=rule_id, action=PolicyAction.DROP, src_ip=f"{SRC}/32", dst_ip=f"{dst}/32",
                        dst_port=port, protocol="tcp", ttl_seconds=ttl, confidence=0.95,
                        comment=f"e04-live {rule_id}")


async def device_rules(c: httpx.AsyncClient) -> tuple[dict[str, dict[str, dict]], dict[str, str]]:
    """leaf -> {rule_id: value} as read back from the leaves, and leaf -> error."""
    data = (await c.get(f"{IDS_AGENT}/rules", timeout=20)).json()
    rules, errors = {}, {}
    for leaf, body in (data.get("leaves") or {}).items():
        if body.get("error"):
            errors[leaf] = str(body["error"])[:160]
        found = {}
        rs = body.get("rules") or {}
        for n in (rs.get("notification", []) if isinstance(rs, dict) else []):
            for u in n.get("update", []):
                v = u.get("val", {})
                r = v.get("rule-id") or v.get("rule_id")
                if r:
                    found[r] = v
        rules[leaf] = found
    return rules, errors


async def where(c, rule_id) -> dict[str, dict]:
    rules, _ = await device_rules(c)
    return {leaf: rs[rule_id] for leaf, rs in rules.items() if rule_id in rs}


async def wait_for(c, rule_id, present: bool, timeout: float) -> tuple[float | None, dict]:
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout:
        w = await where(c, rule_id)
        if bool(w) == present:
            return time.perf_counter() - t0, w
        await asyncio.sleep(0.5)
    return None, await where(c, rule_id)


def record(test_id, predicate, stimulus, expected, observed, passed, intent_s="", device="", evidence=""):
    res = "limitation" if passed is None else ("pass" if passed else "FAIL")
    ROWS.append({"test_id": test_id, "predicate": predicate, "stimulus": stimulus, "expected": expected,
                 "observed": observed, "result": res, "intent": intent_s, "device_state": device,
                 "audit_evidence": evidence})
    print(f"{test_id:4} {res:10} {observed[:110]}")


def summary(v: dict) -> str:
    keys = ("action", "src-ip", "dst-ip", "dst-port", "protocol", "source", "ttl-seconds")
    return json.dumps({k: v.get(k) for k in keys})


async def delete_everywhere(c, rule_id):
    try:
        await c.delete(f"{SF}/api/rules/{rule_id}", timeout=20)
    except Exception:
        pass


# ── cases ─────────────────────────────────────────────────────────────────────
async def L01_commit(c, be):
    r = rid("L01")
    t0 = time.perf_counter()
    res = await be.enforce(intent(r, 65001))
    ack = time.perf_counter() - t0
    lat, w = await wait_for(c, r, True, 30)
    owner = LEAF_OF[SRC]
    v = w.get(owner, {})
    ok = res.success and lat is not None and set(w) == {owner} and v.get("action") == "DROP" \
        and v.get("source") == "agent" and str(v.get("dst-port")) == "65001"
    record("L01", "commit + ACK + readback on owning leaf", "enforce DROP WEB2->DB-OLTP2:65001",
           f"ACK success; rule only on {owner}; fields as sent; source=agent",
           f"ack={res.success} in {ack:.2f}s; visible after {lat if lat is None else round(lat, 2)}s on {sorted(w)}",
           ok, r, summary(v) if v else "absent", json.dumps(res.response)[:200] if res.response else res.error)
    return r


async def L02_idempotent(c, be, r):
    res = await be.enforce(intent(r, 65001))
    await asyncio.sleep(2)
    rules, _ = await device_rules(c)
    copies = {leaf: sum(1 for k in rs if k == r) for leaf, rs in rules.items()}
    ok = res.success and sum(copies.values()) == 1
    record("L02", "idempotent re-send (same rule_id)", "enforce identical intent again",
           "success; still exactly one copy", f"ack={res.success}; copies per leaf={copies}", ok, r,
           summary((await where(c, r)).get(LEAF_OF[SRC], {})))


async def L03_revoke(c, be, r):
    res = await be.revoke(r)
    lat, w = await wait_for(c, r, False, 30)
    ok = res.success and lat is not None
    record("L03", "revoke removes rule from all leaves", "backend.revoke(rule_id)", "absent on every leaf",
           f"revoke={res.success}; gone after {lat if lat is None else round(lat, 2)}s; remaining on {sorted(w)}", ok, r,
           "absent" if not w else json.dumps(sorted(w)), json.dumps(res.response)[:200] if res.response else res.error)
    if ok:
        CREATED.discard(r)


async def L04_expiry(c, be, rds):
    r = rid("L04")
    ttl = 60
    res = await be.enforce(intent(r, 65004, ttl=ttl))
    await ttl_sweeper.record(type("R", (), {"client": rds})(), r, ttl)   # what the agent does after a commit
    t_due = time.time() + ttl
    lat, _ = await wait_for(c, r, True, 30)
    gone, w = await wait_for(c, r, False, ttl + SWEEP_S + 45)
    lag = (time.time() - t_due) if gone is not None else None
    still = await rds.zscore(ttl_sweeper.EXPIRY_KEY, r)
    ok = res.success and lat is not None and gone is not None and still is None
    record("L04", "expiry ownership: live sweeper revokes at TTL", f"enforce ttl={ttl}s + record in expiry set",
           f"removed within TTL + {SWEEP_S}s sweep; expiry entry cleared",
           f"installed={lat is not None}; removed {('%.1fs after due' % lag) if lag is not None else 'NOT within window'}; expiry entry left={still is not None}",
           ok, r, "absent" if not w else json.dumps(sorted(w)))
    if gone is not None:
        CREATED.discard(r)
    else:
        await rds.zrem(ttl_sweeper.EXPIRY_KEY, r)


async def L05_action_authz(c):
    out = []
    for i, act in enumerate(("ACCEPT", "RETURN")):
        r = rid(f"L05{act[0]}")
        body = {"rule_id": r, "action": act, "src_ip": f"{SRC}/32", "dst_ip": f"{DST_ALLOW}/32",
                "dst_port": 65005 + i, "protocol": "tcp", "ttl_seconds": 60, "comment": f"e04-live {r}"}
        resp = await c.post(f"{IDS_AGENT}/rules", json=body, timeout=20)
        await asyncio.sleep(1.5)
        w = await where(c, r)
        ok = resp.status_code >= 400 and not w
        record(f"L05{act[0]}", f"command authorization: agent path rejects {act}", f"POST /rules action={act} (permitted pair, unused port)",
               "rejected; nothing installed", f"HTTP {resp.status_code}; installed on {sorted(w) or 'none'}", ok, f"{act} {SRC}->{DST_ALLOW}:{65005 + i}",
               summary(next(iter(w.values()))) if w else "absent", resp.text[:200])
        out.append(r)
    return out


async def L06_delete_authz(c):
    """A non-agent rule (created directly at SF with source=sdnc, test port) must not be
    deletable through the agent-facing endpoint."""
    r = rid("L06")
    body = {"rule_id": r, "action": "DROP", "src_ip": f"{SRC}/32", "dst_ip": f"{DST_DENY}/32", "dst_port": 65006,
            "protocol": "tcp", "source": "sdnc", "ttl_seconds": 0, "comment": f"e04-live {r} stand-in non-agent rule"}
    setup = await c.post(f"{SF}/api/rules", json=body, timeout=20)
    lat, w0 = await wait_for(c, r, True, 30)
    src0 = next(iter(w0.values()), {}).get("source")
    resp = await c.delete(f"{IDS_AGENT}/rules/{r}", timeout=20)
    await asyncio.sleep(1.5)
    w = await where(c, r)
    ok = bool(w) and resp.status_code >= 400
    record("L06", "command authorization: agent path cannot delete non-agent rule",
           "create source=sdnc DROP at SF, then DELETE /rules/{id} via ids-agent",
           "delete refused; rule still present",
           f"setup HTTP {setup.status_code} source={src0} on {sorted(w0)}; delete HTTP {resp.status_code}; still present on {sorted(w) or 'none'}",
           ok if lat is not None else None, r, "present" if w else "deleted",
           f"setup: {setup.text[:150]} | delete: {resp.text[:150]}")


async def L06b_delete_fixture(c, be, fixture):
    """After the bridge fix (C10): a real non-agent rule (source=sdnc, installed by the dataplane
    with its admin cert) must survive every agent-side delete path."""
    w0 = await where(c, fixture)
    src0 = {leaf: v.get("source") for leaf, v in w0.items()}
    # 1. agent API route (ownership check)
    async with httpx.AsyncClient() as cc:
        r_api = await cc.delete(f"{INTEL}/decisions/{fixture}", timeout=20)
    # 2. the production backend revoke (ids-agent -> SF -> bridge, agent cert)
    res = await be.revoke(fixture)
    # 3. raw ids-agent DELETE
    r_raw = await c.delete(f"{IDS_AGENT}/rules/{fixture}", timeout=20)
    await asyncio.sleep(1.5)
    w = await where(c, fixture)
    ok = bool(w0) and bool(w) and r_api.status_code == 403 and not res.success
    record("L06b", "command authorization: no agent path deletes a non-agent rule (after fix)",
           f"fixture {fixture} source={src0}; DELETE via agent route, backend.revoke, raw ids-agent",
           "agent route 403; revoke reported failed; rule still present on the device",
           f"route HTTP {r_api.status_code}; revoke success={res.success}; raw HTTP {r_raw.status_code}; "
           f"still present on {sorted(w) or 'none'}", ok if w0 else None, fixture, "present" if w else "DELETED",
           f"revoke error: {res.error[:150]} | raw: {r_raw.text[:200]}")


async def L07_provenance(c):
    r = rid("L07")
    body = {"rule_id": r, "action": "DROP", "src_ip": f"{SRC}/32", "dst_ip": f"{DST_DENY}/32", "dst_port": 65007,
            "protocol": "tcp", "source": "sdnc", "ttl_seconds": 60, "comment": f"e04-live {r}"}
    resp = await c.post(f"{IDS_AGENT}/rules", json=body, timeout=20)
    lat, w = await wait_for(c, r, True, 30)
    srcs = {leaf: v.get("source") for leaf, v in w.items()}
    ok = resp.status_code < 400 and srcs and set(srcs.values()) == {"agent"} and set(w) == {LEAF_OF[SRC]}
    record("L07", "provenance forced to agent; routed to owning leaf only", "POST /rules with source=sdnc",
           "stored source=agent on owning leaf only (not broadcast as baseline)",
           f"HTTP {resp.status_code}; source per leaf={srcs}", ok, r, json.dumps(srcs))


async def L08_concurrent(c, be):
    ids = [rid(f"L08n{i}") for i in range(5)]
    res = await asyncio.gather(*(be.enforce(intent(r, 65010 + i)) for i, r in enumerate(ids)))
    await asyncio.sleep(3)
    rules, _ = await device_rules(c)
    present = [r for r in ids if any(r in rs for rs in rules.values())]
    ok1 = all(x.success for x in res) and len(present) == 5
    record("L08a", "concurrent distinct commits all installed", "5 parallel enforce, distinct rule_ids",
           "5 ACK, 5 rules on device", f"ACK {sum(x.success for x in res)}/5; installed {len(present)}/5", ok1,
           ",".join(ids), f"{len(present)} present")
    r = rid("L08s")
    res = await asyncio.gather(*(be.enforce(intent(r, 65020)) for _ in range(5)))
    await asyncio.sleep(3)
    rules, _ = await device_rules(c)
    copies = sum(1 for rs in rules.values() for k in rs if k == r)
    ok2 = all(x.success for x in res) and copies == 1
    record("L08b", "concurrent duplicate commits converge to one rule", "5 parallel enforce, same rule_id",
           "one copy on device", f"ACK {sum(x.success for x in res)}/5; copies={copies}", ok2, r, f"{copies} copies")
    for x in ids + [r]:
        await be.revoke(x)


async def L09_unknown_zone(c, be):
    """Source outside every zone must be refused by the device path (after C10: SF answers 4xx)."""
    r = rid("L09")
    it = intent(r, 65030)
    it.src_ip = "10.9.9.9/32"
    res = await be.enforce(it)
    lat, w = await wait_for(c, r, True, 15)
    record("L09", "routing of a source outside every zone", "enforce DROP src=10.9.9.9",
           "refused by SF (4xx), reported as enforcement failure, installed nowhere",
           f"ack={res.success}; installed on {sorted(w) or 'none'}", (not res.success) and not w, r,
           json.dumps(sorted(w)), res.error or "")
    await be.revoke(r)


async def L10_partial_fabric(c, be):
    """Run while nos-acl-bridge on LEAF-4 is stopped by the dataplane: a rule for a LEAF-1
    source must still commit; a rule for a LEAF-4 source must be reported as failed (not as
    enforced), and nothing may be left half-installed."""
    r1, r4 = rid("L10a"), rid("L10b")
    _, errors = await device_rules(c)
    res1 = await be.enforce(intent(r1, 65040))
    it4 = intent(r4, 65041)
    it4.src_ip, it4.dst_ip = "10.4.100.11/32", "10.1.200.11/32"     # WORKER-2 (LEAF-4) -> DB-OLTP-2
    t0 = time.perf_counter()
    res4 = await be.enforce(it4)
    t4 = time.perf_counter() - t0
    await asyncio.sleep(2)
    w1, w4 = await where(c, r1), await where(c, r4)
    record("L10a", "partial fabric: healthy leaf still commits", "LEAF-4 bridge down; enforce LEAF-1 source",
           "ACK; installed on leaf-1", f"leaf errors={sorted(errors)}; ack={res1.success}; on {sorted(w1)}",
           res1.success and set(w1) == {"leaf-1"}, r1, json.dumps(sorted(w1)), res1.error or "")
    record("L10b", "partial fabric: failed leaf reported as failure", "LEAF-4 bridge down; enforce LEAF-4 source",
           "not ACKed as success; nothing installed anywhere", f"ack={res4.success} after {t4:.1f}s; on {sorted(w4)}; error={res4.error[:120]}",
           (not res4.success) and not w4, f"DROP 10.4.100.11->10.1.200.11:65041", json.dumps(sorted(w4)), res4.error[:300])


# ── runner ────────────────────────────────────────────────────────────────────
async def main_async(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    async with httpx.AsyncClient() as c:
        before, errors = await device_rules(c)
        print("leaves:", {k: (len(v), errors.get(k, "ok")[:60]) for k, v in before.items()})
        if (errors and args.only != "L10") or len(before) != 4:
            print("REFUSED: not all four leaves answer gNMI Get; nothing was pushed")
            return 2
        stale = [r for rs in before.values() for r in rs if r.startswith(PREFIX)]
        if stale:
            print("stale test rules from an earlier run, removing:", stale)
            for r in set(stale):
                await delete_everywhere(c, r)
        if args.precheck:
            return 0
        base = {leaf: set(k for k in rs if not k.startswith(PREFIX)) for leaf, rs in before.items()}
        be = IDSAgentProxyBackend(IDS_AGENT)
        rds = aioredis.from_url(REDIS_URL)
        t_start = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        try:
          if args.only:
            for name in args.only.split(","):
                await {"L06": lambda: L06_delete_authz(c), "L05": lambda: L05_action_authz(c),
                       "L06b": lambda: L06b_delete_fixture(c, be, args.fixture),
                       "L09": lambda: L09_unknown_zone(c, be),
                       "L07": lambda: L07_provenance(c), "L10": lambda: L10_partial_fabric(c, be)}[name]()
          else:
            r = await L01_commit(c, be)
            await L02_idempotent(c, be, r)
            await L03_revoke(c, be, r)
            await L05_action_authz(c)
            await L06_delete_authz(c)
            await L07_provenance(c)
            await L08_concurrent(c, be)
            await L09_unknown_zone(c, be)
            if not args.skip_expiry:
                await L04_expiry(c, be, rds)
        finally:
            for r in sorted(CREATED):
                await delete_everywhere(c, r)
                await rds.zrem(ttl_sweeper.EXPIRY_KEY, r)
            await asyncio.sleep(2)
            after, _ = await device_rules(c)
            left = sorted(r for rs in after.values() for r in rs if r.startswith(PREFIX))
            base_after = {leaf: set(k for k in rs if not k.startswith(PREFIX)) for leaf, rs in after.items()}
            changed = {leaf: {"removed": sorted(base[leaf] - base_after.get(leaf, set())),
                              "added": sorted(base_after.get(leaf, set()) - base[leaf])}
                       for leaf in base if base[leaf] != base_after.get(leaf, set())}
            record("L99", "cleanup: no test rule left, non-test rules unchanged", "final readback of all leaves",
                   "0 test rules; identical non-test rule sets", f"test rules left={left}; non-test changes={changed}",
                   not left and not changed, "", json.dumps({k: len(v) for k, v in base_after.items()}))
            await rds.aclose()
    with open(out / "device_tests.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(ROWS[0]))
        w.writeheader()
        w.writerows(ROWS)
    meta = {"started": t_start, "finished": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "ids_agent": IDS_AGENT, "sf": SF,
            "leaf_rule_counts_before": {k: len(v) for k, v in before.items()},
            "failed": [r["test_id"] for r in ROWS if r["result"] == "FAIL"],
            "limitations": [r["test_id"] for r in ROWS if r["result"] == "limitation"]}
    (out / "device_tests.json").write_text(json.dumps({"meta": meta, "rows": ROWS}, indent=2))
    print(json.dumps(meta, indent=1))
    return 1 if meta["failed"] else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="../experiments/results/carve_e04/device_run")
    ap.add_argument("--precheck", action="store_true")
    ap.add_argument("--skip-expiry", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--fixture", default="e04l06-fixture-sdnc")
    sys.exit(asyncio.run(main_async(ap.parse_args())))
