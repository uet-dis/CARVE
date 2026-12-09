"""Replay every DROP admitted by the agent (enforced or dry-run) between two dates through the
current production validator (src.agent.safety.validators.validate_intent) and report the
decisions it would no longer admit. No LLM, no network writes.

Usage (from intelligence-layer/):
  .venv/bin/python ../experiments/carve_e04/replay_decisions.py 2026-10-18 2026-12-04 ../experiments/results/carve_e04/replay_validator
"""
import csv, json, subprocess, sys, collections
from pathlib import Path
sys.path.insert(0, ".")
from src.agent.safety.validators import validate_intent
from src.models.decision import PolicyIntent, PolicyAction
from src.core.knowledge import get_sid_info
from src.config import Settings

start, end, out = sys.argv[1], sys.argv[2], Path(sys.argv[3])
out.mkdir(parents=True, exist_ok=True)
q = ("copy (select id, created_at, alert_sid, alert_src_ip, outcome, dry_run, src_ip, coalesce(dst_ip,''), "
     "coalesce(dst_port,0), coalesce(ttl_seconds,0), coalesce(confidence,0), left(safety_checks, 400) "
     f"from decisions_history where action='DROP' and outcome in ('enforced','dry_run') "
     f"and created_at between '{start}' and '{end}' order by created_at) to stdout with csv")
raw = subprocess.run(["docker", "exec", "zt-postgres", "psql", "-U", "ztuser", "-d", "zerotrust", "-c", q],
                     capture_output=True, text=True, check=True).stdout
s = Settings()
rows, flagged = list(csv.reader(raw.splitlines())), []
by_day = collections.Counter(); flag_day = collections.Counter(); reasons = collections.Counter()
for r in rows:
    did, ts, sid, asrc, oc, dry, src, dst, dport, ttl, conf, sc = r
    sid = int(sid); info = get_sid_info(sid)
    sev = info["severity"] if info else None
    path = "compiled" if "compiled_policy" in sc else "runtime"
    intent = PolicyIntent(action=PolicyAction.DROP, src_ip=src, dst_ip=dst, dst_port=int(dport),
                          ttl_seconds=int(ttl), confidence=float(conf), comment="replay of stored decision")
    res = validate_intent(intent, sid=sid, ttl_min=s.safety_ttl_min_seconds, ttl_max=s.safety_ttl_max_seconds,
                          alert_src_ip=asrc, alert_dst_ip=dst.split("/")[0], alert_severity=sev or 2)
    day = ts[:10]; by_day[day] += 1
    if not res.ok or info is None:
        why = "; ".join(res.errors) if not res.ok else "uncatalogued SID: alert severity not stored (assumed P2)"
        flagged.append({"id": did, "created_at": ts, "sid": sid, "alert_src": asrc, "outcome": oc, "dry_run": dry,
                        "path": path, "src": src, "dst": dst, "dport": dport, "ttl": ttl, "conf": conf,
                        "rejected_now": not res.ok, "reason": why[:200]})
        flag_day[day] += 1; reasons[(path, why.split(":")[0] + ":" + why.split(":")[1][:40] if ":" in why else why)] += 1
with open(out / "replay_flagged.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(flagged[0].keys()) if flagged else ["id"]); w.writeheader(); w.writerows(flagged)
summ = {"window": [start, end], "admitted_drops": len(rows), "flagged": len(flagged),
        "rejected_now": sum(x["rejected_now"] for x in flagged),
        "by_day": {d: [by_day[d], flag_day[d]] for d in sorted(by_day)},
        "reasons": {f"{k[0]} | {k[1]}": v for k, v in reasons.most_common()}}
(out / "replay_summary.json").write_text(json.dumps(summ, indent=1)); print(json.dumps(summ, indent=1))
