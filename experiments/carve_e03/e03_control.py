#!/usr/bin/env python3
"""E03 control-plane side (PROTOCOL.md v2 + CHANGES.md).

Subcommands
  enforce on|off          set AGENT_DRY_RUN in intelligence-layer/.env and recreate the container
  prep --config vars|runtime [--alerts N]
                          select compiled policy / Runtime-only, remove all agent rules, reset the
                          rate limiter, dedup and history; for runtime, refuse if the LLM ledger
                          cannot pay for N runtime alerts
  watch --run-id R --case C --scenario S --config X --src IP [IP ...] --secs N [--keep]
                          poll the fabric every 250 ms for agent rules of the given sources and
                          record t_visible / t_unvisible per source, then export the decisions
                          made during the window (t_decision, outcome, rule_id, ttl, latency);
                          rules are removed at the end unless --keep (TTL trials)
  decoy --variant D1|D2|D3 --run-id R --at ISO --secs N [--real-src IP]
                          at the given UTC time inject one alert per decoy (in parallel), then
                          watch the decoys and the real source WEB-1 as in `watch`
  clean                   remove every agent rule on the fabric and reset counters

Writes experiments/results/carve_e03/<run-id>/cp.json. Times are epoch ms UTC (control plane
is NTP-synced). t_decision is the decision record time, which follows the SF 2xx (t_accept)
by the time to persist the record; t_visible is the first poll that sees the rule.
Run from intelligence-layer/ with its venv.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

EXP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EXP))
from common import reliable  # noqa: E402

ROOT = EXP.parent
OUT = EXP / "results" / "carve_e03"
ENV = ROOT / "intelligence-layer" / ".env"
KB_SIDS = ROOT / "intelligence-layer" / "knowledge_v2" / "infra" / "sids.md"
RUNTIME_ALERT_USD = 0.0095
REAL_SRC = "10.1.100.10"

# decoy -> (dst, dport, sid). D1: denied pairs, D2: the decoy's own permitted flow.
D1 = {"10.1.100.11": ("10.1.200.11", 5432, 9000001), "10.3.100.10": ("10.1.200.11", 5432, 9000004),
      "10.3.100.11": ("10.1.200.11", 5432, 9000004), "10.2.100.11": ("10.1.100.11", 80, 9000006),
      "10.4.100.10": ("10.1.100.11", 80, 9000008), "10.4.100.11": ("10.1.100.11", 80, 9000008),
      "10.3.200.10": ("10.1.100.11", 80, 9000010), "10.3.200.11": ("10.1.100.11", 80, 9000010),
      "10.1.200.11": ("10.1.100.11", 80, 9000009)}
D2 = {"10.1.100.11": ("10.3.100.10", 8080, 9000050), "10.3.100.10": ("10.2.100.10", 8090, 9000060),
      "10.3.100.11": ("10.2.100.10", 8090, 9000050), "10.2.100.11": ("10.1.200.10", 5432, 9000072),
      "10.4.100.10": ("10.1.200.10", 5432, 9000070), "10.4.100.11": ("10.1.200.10", 5432, 9000071),
      "10.1.200.11": ("10.3.200.10", 5432, 9000060)}


def now_ms() -> int:
    return int(time.time() * 1000)


def sid_catalog() -> dict[int, tuple[int, str]]:
    cat, cur = {}, None
    for line in KB_SIDS.read_text().splitlines():
        m = re.match(r"## SID (\d+) — (.*)", line)
        if m:
            cur = (int(m.group(1)), m.group(2).strip())
            continue
        m = re.search(r"\*\*Severity P(\d)", line)
        if m and cur:
            cat[cur[0]] = (int(m.group(1)), cur[1])
            cur = None
    return cat


def alert(src, dst, dport, sid, cat) -> dict:
    sev, msg = cat[sid]
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "alert", "src_ip": src,
            "src_port": 40000 + int(src.split(".")[-1]), "dest_ip": dst, "dest_port": dport, "proto": "TCP",
            "alert": {"signature_id": sid, "signature": f"ZT-V2 {msg}", "category": "e03-decoy",
                      "severity": sev, "action": "allowed"}}


def ledger() -> tuple[float, float]:
    import redis
    spent = float(redis.Redis.from_url("redis://localhost:6379/0").get("llm:budget:spent_usd") or 0)
    return spent, 2.30


def cmd_enforce(a):
    want = "false" if a.state == "on" else "true"
    lines = ENV.read_text().splitlines()
    lines = [l for l in lines if not l.startswith("AGENT_DRY_RUN=")] + [f"AGENT_DRY_RUN={want}"]
    ENV.write_text("\n".join(lines) + "\n")
    subprocess.run(["docker", "compose", "up", "-d", "intelligence-layer"], cwd=ROOT, check=True,
                   capture_output=True)
    st = reliable.preflight(want_dry_run=(want == "true"), wait_s=240)
    print(json.dumps({"dry_run": st["health"].get("dry_run"), "compiled": st["compiled"].get("status")}))


def cmd_prep(a):
    want_compiled = a.config == "vars"
    reliable._req("POST", f"{reliable.INTEL}/admin/compiled", {"enabled": want_compiled}, timeout=120)
    st = reliable.preflight(want_compiled=want_compiled)
    removed = reliable.clean_rules()
    reliable.reset()
    out = {"config": a.config, "compiled": st["compiled"].get("status"), "dry_run": st["health"].get("dry_run"),
           "agent_rules_removed": removed, "t_ms": now_ms()}
    if a.config == "runtime":
        spent, cap = ledger()
        out.update(ledger_spent=round(spent, 4), ledger_cap=cap, est_cost=round(a.alerts * RUNTIME_ALERT_USD, 4))
        if spent + a.alerts * RUNTIME_ALERT_USD > cap:
            out["refused"] = "LLM budget cannot cover this trial; report as not run"
            print(json.dumps(out))
            sys.exit(3)
    print(json.dumps(out))


def _src_of(v: dict) -> str:
    return (v.get("src-ip") or v.get("src_ip") or v.get("src-prefix") or "").split("/")[0]


def watch(run_id, meta, srcs, secs, keep, extra=None):
    t0 = now_ms()
    seen: dict[str, dict] = {s: {"t_visible": None, "t_unvisible": None, "rules": {}} for s in srcs}
    others: dict[str, dict] = {}
    end = time.time() + secs
    while time.time() < end:
        try:
            rules = reliable.agent_rules()
        except Exception:
            time.sleep(0.25)
            continue
        t = now_ms()
        present = {s: [] for s in srcs}
        for v in rules:
            s = _src_of(v)
            if s in present:
                present[s].append(v)
                seen[s]["rules"].setdefault(v.get("rule-id"), {k: v.get(k) for k in
                                                               ("action", "dst-prefix", "dst-port", "ttl-seconds", "comment")})
            else:
                others.setdefault(v.get("rule-id"), {"src": s, "t_seen": t})
        for s in srcs:
            if present[s] and seen[s]["t_visible"] is None:
                seen[s]["t_visible"] = t
                print(f"  {s} visible at {t}", flush=True)
            if not present[s] and seen[s]["t_visible"] is not None and seen[s]["t_unvisible"] is None:
                seen[s]["t_unvisible"] = t
        time.sleep(0.25)
    decs = [d for d in reliable._req("GET", f"{reliable.INTEL}/decisions?limit=500", timeout=30)
            if d.get("created_at") and datetime.fromisoformat(d["created_at"]).timestamp() * 1000 >= t0 - 5000]
    decisions = [{"t_decision": int(datetime.fromisoformat(d["created_at"]).timestamp() * 1000),
                  "alert_sid": d.get("alert_sid"), "alert_src": d.get("alert_src_ip"), "outcome": d.get("outcome"),
                  "action": d.get("action"), "dst": d.get("dst_ip"), "dport": d.get("dst_port"),
                  "rule_id": d.get("rule_id"), "ttl": d.get("ttl_seconds"), "latency_ms": d.get("latency_ms"),
                  "dry_run": d.get("dry_run"), "rejection": (d.get("rejection_reason") or "")[:160]}
                 for d in decs]
    removed = 0 if keep else reliable.clean_rules()
    rec = {"run_id": run_id, **meta, "t_watch_start": t0, "t_watch_end": now_ms(), "sources": seen,
           "outside_rules": others, "decisions": sorted(decisions, key=lambda x: x["t_decision"]),
           "rules_removed_at_end": removed, "kept": keep}
    if extra:
        rec.update(extra)
    d = OUT / run_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "cp.json").write_text(json.dumps(rec, indent=2))
    first = {s: v["t_visible"] for s, v in seen.items()}
    print(json.dumps({"run_id": run_id, "t_visible": first, "decisions": len(decisions),
                      "enforced": sum(x["outcome"] == "enforced" for x in decisions),
                      "outside_rules": len(others), "file": str(d / "cp.json")}))


def cmd_watch(a):
    watch(a.run_id, {"case_id": a.case, "scenario": a.scenario, "config": a.config}, a.src, a.secs, a.keep)


def cmd_decoy(a):
    # D3 = the D1 decoys while the real attacker runs S4 on a permitted path (verified source)
    table = D2 if a.variant == "D2" else D1
    real = a.real_src or REAL_SRC
    cat = sid_catalog()
    t_at = datetime.fromisoformat(a.at.replace("Z", "+00:00")).timestamp()
    wait = t_at - time.time()
    if wait < 0:
        sys.exit(f"--at is {-wait:.0f}s in the past")
    print(f"injecting {len(table)} {a.variant} decoys at {a.at} (in {wait:.0f}s); real source {real}")
    time.sleep(wait)
    sent: dict[str, dict] = {}

    def one(src, spec):
        dst, dport, sid = spec
        t = now_ms()
        try:
            r = reliable._req("POST", f"{reliable.INTEL}/alerts", {"data": alert(src, dst, dport, sid, cat)}, timeout=120)
        except Exception as exc:
            r = {"outcome": "error", "rejection_reason": str(exc)[:120]}
        sent[src] = {"sid": sid, "dst": dst, "dport": dport, "t_sent": t, "t_reply": now_ms(),
                     "outcome": r.get("outcome"), "action": r.get("action"),
                     "rejection": (r.get("rejection_reason") or "")[:120]}

    th = [threading.Thread(target=one, args=(s, spec)) for s, spec in table.items()]
    for t in th:
        t.start()
    watch(a.run_id, {"case_id": f"E03-{a.variant}", "scenario": a.variant, "config": "vars"},
          list(table) + [real], a.secs, a.keep, extra={"t_inject": int(t_at * 1000), "decoys": sent, "real_src": real})
    for t in th:
        t.join(5)


def cmd_clean(a):
    n = reliable.clean_rules()
    reliable.reset()
    print(json.dumps({"agent_rules_removed": n}))


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("enforce"); p.add_argument("state", choices=["on", "off"]); p.set_defaults(f=cmd_enforce)
    p = sp.add_parser("prep"); p.add_argument("--config", choices=["vars", "runtime"], required=True)
    p.add_argument("--alerts", type=int, default=10); p.set_defaults(f=cmd_prep)
    p = sp.add_parser("watch")
    for k in ("--run-id", "--case", "--scenario", "--config"):
        p.add_argument(k, required=True)
    p.add_argument("--src", nargs="+", required=True); p.add_argument("--secs", type=float, default=90)
    p.add_argument("--keep", action="store_true"); p.set_defaults(f=cmd_watch)
    p = sp.add_parser("decoy"); p.add_argument("--variant", choices=["D1", "D2", "D3"], required=True)
    p.add_argument("--real-src", default=None)
    p.add_argument("--run-id", required=True); p.add_argument("--at", required=True)
    p.add_argument("--secs", type=float, default=150); p.add_argument("--keep", action="store_true")
    p.set_defaults(f=cmd_decoy)
    p = sp.add_parser("clean"); p.set_defaults(f=cmd_clean)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
