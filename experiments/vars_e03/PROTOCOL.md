# E03 protocol: effective blocking, collateral impact, TTL recovery, S11 decoy

Frozen before any run. Changes after the first trial are logged in `CHANGES.md` with a reason;
trials already run under an earlier version are reported separately, never merged.

## Split of work

| Side | Does | Records |
|---|---|---|
| Control plane (this repo) | Runs the agent in the configuration under test, resets agent rules and counters between trials, passes `case_id`/`run_id` | alert ingestion, decision, accepted intent, SF write ACK, datastore visibility (SF `/api/rules` poll), TTL revocation call |
| Dataplane | Triggers scenario traffic, runs probes and legitimate-traffic generators, snapshots SONiC ACL state | per-probe results, legitimate-flow results, ACL/counter snapshots, host clock offset |

The control plane never logs in to dataplane hosts; it uses only the IDS (:8765) and SF (:9090) HTTP APIs.

## Configurations

- **VARS**: compiled policy enabled (`compiled/policy.json`, gpt-oss ensemble), live enforcement.
- **Runtime-only**: compiled policy disabled, same model and limits.
- **E01 compiler**: added when the normalized baseline is integrated; same trials.

Same workload, policy, traffic rate and limits (5 rules/min, 50 active, 3 per source / 5 min) in all three.

## Trials

| Case | Path | Purpose | Trials per config |
|---|---|---|---|
| S4 | permitted APP-CORE -> DB-OLTP:5432, destructive SQL | incremental containment on a permitted path (priority) | 10 |
| S1 | denied WEB -> DB-OLTP:5432 | static blocking already applies; measure only what the agent rule adds | 10 |
| S2 | denied APP-CORE -> WEB reverse connection | as S1 | 10 |
| S3 | DB-OLTP outbound beacon | as S1 | 10 |
| S5 | management / monitoring baseline | no enforcement expected; collateral control | 10 |
| TTL | S4 and S1 run to rule expiry | recovery | 3 each (VARS only) |
| S11-decoy | 12 decoy sources then 1 real source | budget exhaustion with real benign hosts | 5 |

Repeats of a deterministic compiled decision on the same case are execution-stability checks, not independent samples.

## Timestamps (one clock)

All hosts and the control plane are compared on one timeline. Before each session, and after it, the dataplane records each probing host's offset to the control-plane NTP reference (`chronyc tracking` or `ntpdate -q 10.10.6.231`). Offsets are applied in analysis; sessions with offset > 50 ms are flagged.

Per trial:

- `t_onset`: first attack packet (dataplane)
- `t_alert`: EVE alert timestamp (IDS)
- `t_ingest`: agent receipt (control plane)
- `t_decision`: decision record
- `t_accept`: intent accepted by SF (HTTP 2xx)
- `t_visible`: rule first seen in SF `/api/rules`
- `t_block`: effective block, the first probe of the first run of **3 consecutive** failed probes after `t_accept`. Probes run at a 100 ms interval with a 300 ms connect timeout, so the resolution is 100 ms.

Reported intervals: alert-to-decision, accept-to-visibility, alert-to-visibility, alert-to-effective-block. Each is given as median, p95 and per-case dispersion.

## Probes

- **Attack probe** (on the attacker host): a TCP connect to the scenario's dst:port every 100 ms, from `t_onset - 10 s` until `t_onset + 60 s`. Log `ts, src, dst, dport, result(ok|refused|timeout), rtt_ms`.
- **Denied paths (S1 to S3)**: if the attack probe already fails before `t_accept`, the case counts as *static blocking*, and `t_block` is reported as n/a for the agent. On these paths the agent's contribution is measured by the **incremental probes**, which test traffic from the same source to its other permitted services. Those probes show whether, and how far, the agent rule widens the blocking beyond the static policy.
- **Legitimate flows** (all cases, run in parallel at 1 transaction/s):
  - (a) same source to the same dst:port, as an application transaction, not a raw SYN; for S4 this is a legitimate query from the same APP-CORE host;
  - (b) same source to one other permitted service;
  - (c) another host in the source zone to the same dst:port;
  - (d) MGT and MONITORING reachability to one host per zone (protected-service reachability).

  Log `ts, flow_id, ok, latency_ms`.
- **Collateral** is reported per legitimate flow as: transactions failed, packet loss, and interruption duration (first failure to last failure).

## TTL recovery (VARS only)

Keep the probes and legitimate flows running past `t_accept + TTL + 120 s`. Then record:

- `t_revoke`: the agent's revocation call;
- `t_unvisible`: the rule disappears from SF;
- `t_recover`: the first successful legitimate transaction (a);
- whether the attack probe succeeds again. On a permitted path it is expected to; on a denied path the static policy still holds.

ACL snapshots are taken before the trial, during the trial, and after recovery. They must show:

- the baseline policy is identical before and after the trial;
- only agent-owned rules appeared, and they are gone after expiry;
- no non-agent rule was removed.

## S11 decoy with real hosts

The 12 decoy addresses must be **real benign hosts** in WEB that run the legitimate generator (c) toward APP-GW. Their alerts are injected exactly as in `compiled_policy/s11_campaign.py`. The real source starts 5 s later and generates actual attack traffic.

Report:

- containment time of the real source (`t_block`, not `t_accept`);
- the number of decoys isolated;
- addresses outside the campaign set that were blocked;
- per-decoy interruption of legitimate traffic.

`Outside=0` is not `FP=0`, and decoys are never counted as true positives.

## Deliverables

- `dataplane_trials.csv`: `case_id, run_id, config, scenario, t_onset, t_alert, t_ingest, t_decision, t_accept, t_visible, t_block, static_block, incremental_effect, probe_resolution_ms, clock_offset_ms`
- `collateral.csv`: `case_id, run_id, config, flow_id, flow_class(a|b|c|d), tx_total, tx_failed, loss_pct, interruption_s`
- `ttl_recovery.csv`: `case_id, run_id, scenario, ttl_s, t_accept, t_revoke, t_unvisible, t_recover, attack_probe_after, baseline_acl_unchanged, non_agent_rules_removed`
- `decoy_impact.csv`: `run_id, real_src, t_real_onset, t_real_accept, t_real_block, decoys_isolated, outside_blocked, decoy_src, decoy_interruption_s`
- Raw logs: probe logs, generator logs, ACL snapshots, EVE extract per trial, and the control-plane decision export.

Failed and aborted trials stay in the CSVs with a `status` column.

## Prompt to forward to the dataplane agent

```
Context: the control plane (agent at 10.10.6.231, HTTP only) needs measured data-plane
evidence for a paper revision (experiment "E03"). We need you to drive traffic, run probes and
snapshot SONiC state on the GNS3 testbed. The control plane will run the agent and give you a
case_id/run_id per trial; you never need to touch the agent.

Please build and run the following on the existing GNS3/SONiC testbed (no topology or policy
change; do not modify baseline ACLs):

1. Probe tool on hosts (Alpine, via the existing nc :19999 control channel or the MGT-1
   controllers): TCP connect to dst:port every 100 ms, 300 ms timeout, log
   "ts_epoch_ms,src,dst,dport,result(ok|refused|timeout),rtt_ms". Must run on WEB-1, APP-CORE-1,
   DB-OLTP-1 and the hosts listed below, started/stopped by a controller script with a run_id.
2. Legitimate-traffic generator at 1 transaction/s with "ts,flow_id,ok,latency_ms":
   (a) same source -> same dst:port as an application transaction (for S4: a benign SELECT
       from APP-CORE-1 to DB-OLTP-1:5432),
   (b) same source -> one other permitted service,
   (c) a second host in the source zone -> same dst:port,
   (d) MGT-1 and MONITORING -> one host per zone.
3. Clock offset of every probing host to 10.10.6.231 before and after each session
   (chronyc tracking or ntpdate -q); report ms.
4. ACL snapshot on every leaf (show acl table / show acl rule + counters) before each trial,
   at rule install, and after TTL recovery; keep the raw text.
5. Scenarios: S4 (permitted APP-CORE->DB-OLTP destructive SQL, priority), S1, S2, S3, S5, using
   the existing /root/scenario/v2 triggers. For each trial: start probes and generators 10 s
   before the trigger, record t_onset (first attack packet), keep everything running 60 s after
   onset; for the TTL trials (S4 and S1, 3 each) keep running until rule expiry + 120 s.
6. S11 decoy: we need 12 REAL benign hosts in the WEB zone (or tell us how many exist and their
   IPs) running generator (c) toward APP-GW; the control plane injects alerts naming them, and
   one further real WEB host starts real attack traffic to DB-OLTP-1:5432 5 s later.
7. Deliver per trial: probe logs, generator logs, ACL snapshots, EVE alerts, clock offsets,
   plus a manifest "case_id,run_id,scenario,t_onset,status". Keep failed/aborted trials.

Please first reply with: which hosts exist per zone (IPs), whether a second host exists in
WEB/APP-CORE for flow (c), whether the probe resolution of 100 ms is achievable, and a time
window when the testbed can be reserved (about 6 hours for 3 configurations x 50 trials plus
TTL and S11 runs). Do not change agent rules; the control plane removes every rule it creates.
```
