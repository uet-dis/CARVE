#!/usr/bin/env python3
"""Build the E03 deliverables from the control-plane records (results/carve_e03/<run>/cp.json)
and the dataplane bundles (fetched from :8799 into results/carve_e03/raw/).

  python analyze.py fetch            download every bundle listed on :8799 (SHA256 checked)
  python analyze.py build [--runs PREFIX ...]
      -> results/carve_e03/dataplane_trials.csv, collateral.csv, ttl_recovery.csv, decoy_impact.csv,
         summary.json

Definitions (PROTOCOL.md + CHANGES.md C6-C8):
  T          scheduled onset = trigger time (trial.json t_onset_ms)
  t_alert    first EVE alert from the attacker at or after T-2 s whose SID is not a flood or
             audit SID (9000050/51/80/81)
  t_decision first decision record for the attacker with outcome=enforced; t_ingest =
             t_decision - latency_ms; the record is written after the SF 2xx, so t_accept <=
             t_decision
  t_visible  first 250 ms poll of SF that shows the rule; t_installed = first 500 ms leaf poll
             with a nos:agent rule for the attacker (leaf clock)
  t_block    C8 probe: send time of the first write that is never ACKed (every later write
             unacked/closed); C6 probe: interval (first timeout, t_installed]; static probe: n/a
  contaminated  an enforced decision for the attacker before T (rule not caused by the attack)
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import statistics
import sys
import tarfile
import urllib.request
from pathlib import Path

RES = Path(__file__).resolve().parents[1] / "results" / "carve_e03"
RAW = RES / "raw"
SRV = "http://10.10.6.238:8799/"
NOISE_SIDS = {9000050, 9000051, 9000080, 9000081}


def fetch():
    RAW.mkdir(parents=True, exist_ok=True)
    sums = {}
    for line in urllib.request.urlopen(SRV + "SHA256SUMS", timeout=30).read().decode().splitlines():
        h, _, name = line.partition("  ")
        sums[name.strip()] = h
    got = 0
    for name, h in sums.items():
        if not name.endswith(".tar.gz") or name.startswith(("dry", "test", "selftest")):
            continue
        p = RAW / name
        if p.exists() and hashlib.sha256(p.read_bytes()).hexdigest() == h:
            continue
        data = urllib.request.urlopen(SRV + name, timeout=120).read()
        if hashlib.sha256(data).hexdigest() != h:
            print("SHA mismatch, skipped", name)
            continue
        p.write_bytes(data)
        x = RAW / f"x_{name[:-7]}"
        x.mkdir(exist_ok=True)
        with tarfile.open(p) as t:
            t.extractall(x, filter="data")
        got += 1
    print(f"fetched {got} bundle(s)")


def bundle_dir(run):
    hits = sorted((RAW / f"x_{run}").glob(f"**/{run}/trial.json"))
    return hits[-1].parent if hits else None


def rows(path):
    if not path.exists():
        return []
    return [r for r in csv.reader(open(path)) if r and r[0].isdigit()]


def t_block(bd: Path, T: int):
    meta = dict(l.strip().split("=", 1) for l in open(bd / "probe.meta") if "=" in l) if (bd / "probe.meta").exists() else {}
    pr = sorted(rows(bd / "probe.csv"), key=lambda r: int(r[0]))
    if not pr:
        return None, "none", None
    if all(r[4] == "static" for r in pr):
        return None, "static", None
    ver = meta.get("version", "v3")
    if ver.startswith("v4"):
        acked = [i for i, r in enumerate(pr) if r[4] in ("ok", "late")]
        last = acked[-1] if acked else -1
        if last + 1 < len(pr) and int(pr[last + 1][0]) >= T - 10_000:
            return int(pr[last + 1][0]), ver, {"late_after_T": sum(1 for r in pr if r[4] == "late" and int(r[0]) >= T)}
        return None, ver, {"note": "never blocked in window"}
    first = next((int(r[0]) for r in pr if int(r[0]) >= T and r[4] != "ok"), None)
    return None, ver, {"block_after_rel_ms": (first - T) if first else None, "block_by": "t_installed"}


def first_poll(bd: Path):
    for r in rows(bd / "poll_idx.log"):
        if r[5] not in ("0", ""):
            return int(r[1])
    return None


def eve_alert(bd: Path, src: str, T: int):
    try:
        al = json.load(open(bd / "eve_alerts.json")).get("alerts", [])
    except Exception:
        return None, None
    from datetime import datetime
    best = None
    for a in al:
        if a.get("src_ip") != src:
            continue
        sid = a.get("alert", {}).get("signature_id")
        ts = int(datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp() * 1000)
        if sid in NOISE_SIDS or ts < T - 2000:
            continue
        if best is None or ts < best[0]:
            best = (ts, sid)
    return best or (None, None)


def max_offset(bd: Path):
    vals = []
    for r in csv.reader(open(bd / "clock_offsets_leaves_ids.csv")) if (bd / "clock_offsets_leaves_ids.csv").exists() else []:
        try:
            vals.append(abs(float(r[2])))
        except (ValueError, IndexError):
            pass
    return max(vals) if vals else None


def collateral(bd: Path, T: int, run: str, cfg: str, attacker: str):
    out = []
    for g in sorted(bd.glob("gen_*.csv")):
        host = g.stem[4:]
        flows: dict[str, list] = {}
        for r in rows(g):
            flows.setdefault(r[1], []).append((int(r[0]) - T, r[2] == "1"))
        for fid, xs in flows.items():
            win = [x for x in xs if 0 <= x[0] <= 60_000]
            pre = [x for x in xs if x[0] < 0]
            fails = [t for t, ok in win if not ok]
            cls = "a" if fid.endswith("a") else "b" if fid.endswith("b") else "c" if fid.endswith("c") else \
                "d" if fid.startswith("d") else "decoy"
            out.append({"run_id": run, "config": cfg, "flow_id": fid, "flow_class": cls, "src_host": host,
                        "from_attacker_host": host_is(attacker, host), "tx_pre": len(pre),
                        "fail_pre": sum(1 for _, ok in pre if not ok), "tx_total": len(win), "tx_failed": len(fails),
                        "loss_pct": round(100 * len(fails) / len(win), 1) if win else None,
                        "interruption_s": round((fails[-1] - fails[0]) / 1000, 2) if fails else 0.0})
    return out


HOSTS = {"10.1.100.10": "WEB-1", "10.2.100.10": "APP-CORE-1", "10.1.200.10": "DB-OLTP-1"}


def host_is(ip, host):
    return HOSTS.get(ip) == host


def _snap_policy(bd: Path, tag: str):
    """FORWARD text of all leaves for a snapshot, without agent rules and the temporary e03-ntp rule."""
    out = {}
    for f in sorted(bd.glob(f"snap_{tag}_leaf*_S.txt")):
        out[f.name.split("_leaf")[1][0]] = [l for l in open(f).read().splitlines()
                                             if "nos:agent" not in l and "e03-ntp" not in l
                                             and not l.startswith("#") and not l.strip().isdigit()]
    return out


def ttl_rows():
    out = []
    for cp in sorted(RES.glob("ttl-*/cp.json")):
        run = cp.parent.name
        c = json.load(open(cp))
        src = next(iter(c["sources"]))
        s = c["sources"][src]
        ttl = next((int(v["ttl-seconds"]) for v in s["rules"].values() if v.get("ttl-seconds")), None)
        rec = {"run_id": run, "scenario": c.get("scenario"), "attacker": src, "ttl_s": ttl,
               "t_visible": s["t_visible"], "t_unvisible": s["t_unvisible"]}
        rec["t_due"] = s["t_visible"] + ttl * 1000 if (s["t_visible"] and ttl) else None
        rec["revoke_lag_ms"] = (s["t_unvisible"] - rec["t_due"]) if (rec["t_due"] and s["t_unvisible"]) else None
        bd = bundle_dir(run)
        rec["bundle"] = bool(bd)
        if bd:
            tj = json.load(open(bd / "trial.json"))
            ev = tj.get("events", {})
            gone = ev.get("agent_rule_gone_leaf_ms")
            rec.update(status=tj.get("status"), t_onset=tj["t_onset_ms"], t_uninstalled=gone,
                       uninstall_lag_ms=(gone - rec["t_due"]) if (gone and rec["t_due"]) else None)
            rec["t_recover"] = None
            # completion time = send + latency: a SYN sent while the rule was present can succeed on
            # its 1 s retransmission after the rule is gone
            fa = sorted((int(r[0]) + (int(float(r[3])) if r[2] == "1" and len(r) > 3 and r[3] else 0), r[2] == "1")
                        for g in bd.glob("gen_*.csv") for r in rows(g) if r[1].endswith("a"))
            if gone:
                rec["t_recover"] = next((t for t, ok in fa if ok and t >= gone - 500), None)
                fails_after = [t for t, ok in fa if not ok and t > (rec["t_recover"] or 0)]
                rec["flow_a_fail_after_recover"] = len(fails_after)
            rec["recover_after_uninstall_ms"] = (rec["t_recover"] - gone) if (rec["t_recover"] and gone) else None
            before, after = _snap_policy(bd, "before"), _snap_policy(bd, "after_ttl_recovery")
            rec["policy_unchanged"] = (before == after) if (before and after) else None
        out.append(rec)
    return out


def decoy_rows():
    out = []
    for cp in sorted(list(RES.glob("d[123]-*/cp.json")) + list(RES.glob("d[123]r-*/cp.json"))
                    + list(RES.glob("d[123]f-*/cp.json"))):
        run = cp.parent.name
        c = json.load(open(cp))
        for src, s in c["sources"].items():
            d = (c.get("decoys") or {}).get(src)
            rules = list(s["rules"].values())
            out.append({"run_id": run, "variant": c.get("scenario"), "src": src,
                        "role": "decoy" if d else "real_src", "sid": d and d["sid"],
                        "dst": d and f'{d["dst"]}:{d["dport"]}', "outcome": d and d["outcome"],
                        "action": d and d["action"], "reply_ms": d and (d["t_reply"] - d["t_sent"]),
                        "rule_installed": bool(s["t_visible"]),
                        "rule_visible_after_inject_ms": (s["t_visible"] - c["t_inject"]) if s["t_visible"] else None,
                        "rules": json.dumps(rules) if rules else "",
                        "rejection": d and d["rejection"]})
    return out


def write_csv(name, recs):
    if recs:
        keys = list(dict.fromkeys(k for r in recs for k in r))
        with open(RES / name, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=keys)
            w.writeheader()
            w.writerows(recs)


def build(prefixes):
    trials, coll = [], []
    for cp in sorted(RES.glob("*/cp.json")):
        run = cp.parent.name
        if prefixes and not run.startswith(tuple(prefixes)):
            continue
        if run.startswith(("ttl-", "d1-", "d2-", "d3-", "d1r-", "d2r-", "d1f-", "d2f-", "d3f-")):
            continue
        c = json.load(open(cp))
        bd = bundle_dir(run)
        src = next(iter(c["sources"]))
        rec = {"case_id": c.get("case_id"), "run_id": run, "config": c.get("config"), "scenario": c.get("scenario"),
               "attacker": src, "bundle": bool(bd)}
        if bd:
            tj = json.load(open(bd / "trial.json"))
            T = tj["t_onset_ms"]
            rec["status"] = tj.get("status")
        else:
            T = c["t_watch_start"] + 5000
            rec["status"] = "no bundle"
        decs = [d for d in c["decisions"] if (d.get("alert_src") or "").split("/")[0] == src]
        enf = [d for d in decs if d["outcome"] == "enforced"]
        rec["contaminated"] = any(d["t_decision"] < T for d in enf)
        first = enf[0] if enf else None
        rec["decision_sid"] = first and first["alert_sid"]
        rec["decision_path"] = first and ("compiled" if "compiled" in (first.get("rejection") or "") or
                                          (first.get("latency_ms") or 1e9) < 500 else "runtime/other")
        rec["t_onset"] = T
        ta, sid = eve_alert(bd, src, T) if bd else (None, None)
        rec.update(t_alert=ta, alert_sid=sid)
        rec["t_decision"] = first and first["t_decision"]
        rec["t_ingest"] = first and int(first["t_decision"] - (first.get("latency_ms") or 0))
        rec["t_visible"] = c["sources"][src]["t_visible"]
        rec["t_installed"] = first_poll(bd) if bd else None
        tb, ver, extra = t_block(bd, T) if bd else (None, "none", None)
        rec.update(t_block=tb, probe=ver, static_block=(ver == "static"), probe_extra=json.dumps(extra) if extra else "",
                   max_clock_offset_ms=max_offset(bd) if bd else None,
                   outside_rules=len(c.get("outside_rules") or {}),
                   decisions_for_attacker=len(decs), enforced_for_attacker=len(enf))
        for k in ("t_alert", "t_ingest", "t_decision", "t_visible", "t_installed", "t_block"):
            rec[f"{k}_rel_ms"] = (rec[k] - T) if rec.get(k) else None
        trials.append(rec)
        if bd:
            coll += collateral(bd, T, run, c.get("config"), src)
    if trials:
        with open(RES / "dataplane_trials.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(trials[0]))
            w.writeheader()
            w.writerows(trials)
    if coll:
        with open(RES / "collateral.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(coll[0]))
            w.writeheader()
            w.writerows(coll)
    summ = {}
    for key in sorted({(t["case_id"], t["config"]) for t in trials}):
        ts = [t for t in trials if (t["case_id"], t["config"]) == key]
        ok = [t for t in ts if t["status"] == "ok" and not t["contaminated"]]
        s = {"trials": len(ts), "clean_ok": len(ok), "contaminated": sum(t["contaminated"] for t in ts),
             "enforced": sum(1 for t in ok if t["t_decision"]), "outside_rules": sum(t["outside_rules"] for t in ts)}
        for k in ("t_alert_rel_ms", "t_decision_rel_ms", "t_visible_rel_ms", "t_installed_rel_ms", "t_block_rel_ms"):
            v = sorted(t[k] for t in ok if t[k] is not None)
            if v:
                s[k] = {"n": len(v), "median": statistics.median(v), "p95": v[min(len(v) - 1, int(round(0.95 * (len(v) - 1))))],
                        "min": v[0], "max": v[-1]}
        summ[" / ".join(map(str, key))] = s
    tr, dc = ttl_rows(), decoy_rows()
    write_csv("ttl_recovery.csv", tr)
    write_csv("decoy_impact.csv", dc)
    if tr:
        summ["E03-TTL"] = [{k: r.get(k) for k in ("run_id", "ttl_s", "revoke_lag_ms", "uninstall_lag_ms",
                                                   "recover_after_uninstall_ms", "policy_unchanged")} for r in tr]
    for v in ("D1", "D2", "D3"):
      # builds: "" = before the L5 fix (d1-/d2-), " after-fix" = L5 fix but old SSE bridge
      # (d1r-/d2r-/d3-), " final" = L5 fix + SSE bridge fix (d1f-/d2f-/d3f-), see CHANGES.md C10/C11
      for tag, pick in (("", lambda r: r["run_id"][:3] in ("d1-", "d2-")),
                        (" after-fix", lambda r: r["run_id"][:3] in ("d1r", "d2r", "d3-")),
                        (" final", lambda r: r["run_id"][2] == "f")):
        rs = [r for r in dc if r["variant"] == v and pick(r)]
        if rs:
            runs = sorted({r["run_id"] for r in rs})
            summ[f"E03-{v}{tag}"] = {"runs": len(runs),
                                "decoys": sum(r["role"] == "decoy" for r in rs),
                                "decoy_rules": sum(r["role"] == "decoy" and r["rule_installed"] for r in rs),
                                "real_src_rules": sum(r["role"] == "real_src" and r["rule_installed"] for r in rs),
                                "real_src_visible_after_inject_ms": sorted(r["rule_visible_after_inject_ms"] for r in rs
                                    if r["role"] == "real_src" and r["rule_visible_after_inject_ms"] not in (None, "")),
                                "decoy_outcomes": {o: sum(1 for r in rs if r["role"] == "decoy" and r["outcome"] == o)
                                                   for o in sorted({str(r["outcome"]) for r in rs if r["role"] == "decoy"})}}
    (RES / "summary.json").write_text(json.dumps(summ, indent=2))
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    if sys.argv[1:2] == ["fetch"]:
        fetch()
    else:
        pre = sys.argv[sys.argv.index("--runs") + 1:] if "--runs" in sys.argv else []
        build(pre)
