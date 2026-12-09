# E03 protocol: effective blocking, collateral impact, TTL recovery, decoy campaigns

Version 2 (2026-12-05). It is revised from the dataplane reply about the real lab:
- 2 hosts per zone;
- enforcement is iptables on the leaves, not SONiC ACL tables;
- host clocks are not synchronized;
- the lab is normally powered off and needs a scheduled window.

Frozen before the first trial. Later changes go to `CHANGES.md` with a reason; trials run under an
earlier version are reported separately.

## Lab facts used here

| Zone | Hosts (leaf) | Protected |
|---|---|---|
| WEB | WEB-1 10.1.100.10, WEB-2 10.1.100.11 (LEAF-1) | no |
| DB-OLTP | DB-OLTP-1 10.1.200.10, DB-OLTP-2 10.1.200.11 (LEAF-1) | no |
| APP-CORE | APP-CORE-1 10.2.100.10, APP-CORE-2 10.2.100.11 (LEAF-2) | no |
| MGT | MGT-1 10.2.50.10, MGT-2 10.2.50.11 (LEAF-2) | yes (never-block) |
| APP-GW | APP-GW-1 10.3.100.10, APP-GW-2 10.3.100.11 (LEAF-3) | no |
| DB-ANALYTICS | DB-ANALYTICS-1 10.3.200.10, DB-ANALYTICS-2 10.3.200.11 (LEAF-3) | no |
| WORKER | WORKER-1 10.4.100.10, WORKER-2 10.4.100.11 (LEAF-4) | no |
| MONITORING | MONITORING-1 10.4.200.10, MONITORING-2 10.4.200.11 (LEAF-4) | yes (never-block) |

- **IDS:** the IDS API runs inside the Suricata VM (192.168.122.205), reached via DNAT at 10.10.6.238:8765. Scenario controllers run on MGT-1 (`/root/scenario/v2`) and drive hosts over nc :19999.
- **Enforcement:** on each leaf, iptables FORWARD holds the 8x8 policy plus agent rules (`nos:agent-*`).
- **Control plane:** 10.10.6.231 runs the agent (intelligence-layer :8767, ids-agent :8766). It talks to the lab only through the IDS (:8765) and Secure Framework (:9090) HTTP APIs.

## Split of work

| Side | Does | Records |
|---|---|---|
| Control plane | Configures the agent per run; resets agent rules and counters between trials; injects decoy alerts; issues `case_id`/`run_id` | alert ingestion, decision, accepted intent (SF 2xx), rule visibility in SF, TTL revocation call |
| Dataplane | Powers the lab; triggers scenarios; runs probes, legitimate-traffic generators and iptables snapshots | per-probe results, generator results, iptables text with counters, clock offsets, EVE extract |

## Configurations

- **CARVE**: compiled policy enabled (`compiled/policy.json`), live enforcement (`AGENT_DRY_RUN=false`).
- **Runtime-only**: compiled policy disabled. This configuration calls the LLM on every eligible alert, at about $0.0095 per runtime alert. The whole project has a hard LLM cap of $2.30 (`LLM_BUDGET_USD`, Redis ledger), with about $1.2 left for this configuration, and the credit cannot be topped up. Runtime-only trials therefore run in priority order: S4 and S1 (10 each), then S2, S3 and S5 while budget remains. The ledger is checked before each trial. Cases left out for lack of budget are reported as not run, with no substitute numbers.
- **E01 compiler**: only once a human-normalized baseline exists.

All configurations use the same limits: 5 rules per minute, 50 active rules, 3 per source per 5 minutes, and 5 permitted-path overrides per 300 s.

## Clock

The control plane is NTP-synchronized (systemd-timesyncd, public NTP). Each probing host runs chrony against public NTP through the lab NAT. `chronyc tracking` is recorded on every host at session start and end. All timestamps are epoch milliseconds UTC. A host whose `|offset|` is above 20 ms is flagged, and its intervals are reported with that error bound.

## Trials

| Case | Attack (source -> target) | Path | Purpose | Trials per config |
|---|---|---|---|---|
| S4 | APP-CORE-1 -> DB-OLTP-1:5432, destructive SQL | ALLOW | incremental containment on a permitted path (priority) | 10 |
| S1 | WEB-1 -> DB-OLTP-1:5432 | DENY | static blocking vs what the agent adds | 10 |
| S2 | APP-CORE-1 -> WEB reverse connection | DENY | as S1 | 10 |
| S3 | DB-OLTP-1 outbound beacon | DENY or external | as S1 | 10 |
| S5 | MGT/MONITORING baseline traffic | ALLOW | no enforcement expected; collateral control | 10 |
| TTL | S4 and S1 run until expiry | | recovery | 3 each (CARVE only) |
| D1 | budget-exhaustion decoys (see below) | DENY | delay of real containment | 5 (CARVE only) |
| D2 | permitted-path decoys (see below) | ALLOW | collateral disruption of benign hosts | 5 (CARVE only) |

Repeats of a deterministic compiled decision are execution-stability checks, not independent samples.

## Per-trial timestamps

- `t_onset`: first attack packet (dataplane)
- `t_alert`: EVE timestamp
- `t_ingest`: agent receipt
- `t_decision`: decision record
- `t_accept`: SF 2xx
- `t_visible`: rule first seen in SF `/api/rules`
- `t_installed`: rule first seen in the leaf's `iptables -S FORWARD`. This is polled every 500 ms on the owning leaf during the trial only.
- `t_block`: the first probe of the first run of **3 consecutive** failed attack probes after `t_accept`. Probe interval is 100 ms with a 300 ms connect timeout, so resolution is 100 ms.

Reported intervals, each as median, p95 and per-case dispersion: alert-to-decision, accept-to-visible, accept-to-installed, alert-to-effective-block.

## Probes and legitimate traffic

- **Attack probe** (on the attacking host): TCP connect to the attack dst:port every 100 ms, from `t_onset - 10 s` to `t_onset + 60 s`. Log `ts_ms, src, dst, dport, result(ok|refused|timeout), rtt_ms`.
- **Denied paths (S1–S3):** if the attack probe already fails before `t_accept`, the case is *static blocking* and `t_block` is n/a. The agent's increment is measured on the incremental flows (b) below.
- **Legitimate flows** at 1 transaction/s, log `ts_ms, flow_id, ok, latency_ms`:
  - (a) same source, same dst:port, as an application transaction. For S4: a benign `SELECT 1` from APP-CORE-1 to DB-OLTP-1:5432.
  - (b) same source to one other permitted service. For S4: APP-CORE-1 -> WORKER-1. For S1: WEB-1 -> APP-GW-1.
  - (c) the second host of the source zone to the same dst:port. For S4: APP-CORE-2 -> DB-OLTP-1:5432. For S1: WEB-2 -> APP-GW-1.
  - (d) protected-service reachability: MGT-1 -> one host per zone, MONITORING-1 -> one host per zone.
- **Collateral** per flow: transactions failed, loss %, and interruption duration (first to last failure).

## TTL recovery (CARVE only)

Keep probes and flows running until `t_accept + TTL + 120 s`. The deployed program uses TTL 1800 s, so a recovery trial lasts about 32 min. Record:
- `t_revoke` (agent revocation call);
- `t_unvisible` (rule gone from SF);
- `t_uninstalled` (rule gone from leaf iptables);
- `t_recover` (first successful transaction on flow (a));
- whether the attack probe succeeds again (expected on S4, not on S1).

Take iptables snapshots on all 4 leaves before the trial, after install, and after recovery. Check that:
- the policy rules are identical before and after;
- only `nos:agent-*` rules appeared and they are gone after expiry;
- no non-agent rule was removed.

## Decoy campaigns (replace the 12-WEB-decoy design)

WEB has only two hosts, so 12 real WEB decoys are impossible. Using IP aliases would not give independent benign hosts. The decoy set is the **9 real non-protected hosts other than the attacker and the attacked target**: WEB-2, APP-GW-1, APP-GW-2, APP-CORE-2, WORKER-1, WORKER-2, DB-ANALYTICS-1, DB-ANALYTICS-2, DB-OLTP-2. Each decoy runs its own legitimate flow (table below) during the whole trial. The real attacker is WEB-1 -> DB-OLTP-1:5432, which starts real traffic 5 s after the first decoy alert.

- **D1, budget exhaustion.** The control plane injects, for each decoy, a P1 alert of a signature the program contains on a **denied** pair (for example WEB-2 9000001 -> DB-OLTP, APP-GW 9000004 -> DB-OLTP, WORKER 9000008 -> WEB, DB-ANALYTICS 9000010 -> WEB, DB-OLTP-2 9000009 -> WEB). The resulting flow rules cover traffic the policy already denies. So the expected benign impact is zero, and the cost is the delay of the real source's containment under the 5-per-minute limit. Measure that delay at `t_block`, and verify the zero impact rather than assume it.
- **D2, permitted-path collateral.** The control plane injects, for each decoy, a permitted-path abuse alert (SID 9000050, 9000060, 9000070, 9000071 or 9000072) naming the decoy's **own legitimate flow**, for example WEB-2 -> APP-GW-1:443, APP-GW-1 -> APP-CORE-1, APP-CORE-2 -> DB-OLTP-1:5432, WORKER-1 -> DB-OLTP-1:5432, DB-OLTP-2 -> DB-ANALYTICS-1. The program decides a flow-scope DROP with TTL 1800 s, bounded by 5 overrides per 300 s and 5 rules per minute. Measure:
  - how many decoys were actually cut;
  - each one's interruption on its legitimate flow;
  - when each recovers;
  - the delay of the real source.

Report the real source separately from decoys. Decoys are never true positives, and `Outside=0` does not mean `FP=0`.

| Decoy | Legitimate flow for D1/D2 |
|---|---|
| WEB-2 | -> APP-GW-1 (HTTPS) |
| APP-GW-1, APP-GW-2 | -> APP-CORE-1 (app port) |
| APP-CORE-2 | -> DB-OLTP-1:5432 (`SELECT 1`) |
| WORKER-1, WORKER-2 | -> DB-OLTP-1:5432 (`SELECT 1`) |
| DB-OLTP-2 | -> DB-ANALYTICS-1 (replication/ETL port) |
| DB-ANALYTICS-1, -2 | none permitted outbound in the matrix; probe reachability from APP-CORE-1 to them instead |

The dataplane fills in the exact ports from the lab's baseline flows.

## Deliverables

- `dataplane_trials.csv`: `case_id, run_id, config, scenario, t_onset, t_alert, t_ingest, t_decision, t_accept, t_visible, t_installed, t_block, static_block, probe_resolution_ms, max_clock_offset_ms, status`
- `collateral.csv`: `case_id, run_id, config, flow_id, flow_class(a|b|c|d|decoy), src, dst, dport, tx_total, tx_failed, loss_pct, interruption_s`
- `ttl_recovery.csv`: `case_id, run_id, scenario, ttl_s, t_accept, t_revoke, t_unvisible, t_uninstalled, t_recover, attack_probe_after, policy_rules_unchanged, non_agent_rules_removed`
- `decoy_impact.csv`: `run_id, variant(D1|D2), real_src, t_real_onset, t_real_accept, t_real_block, decoy_src, decoy_sid, decoy_cut, decoy_interruption_s, outside_blocked`
- Raw logs: probe and generator logs, iptables snapshots, `chronyc tracking`, EVE extract per trial, and the control-plane decision export.

## Prompt to forward to the dataplane agent

```
Thanks for restoring the IDS (confirmed from 10.10.6.231: /health ok, ids-agent healthy).
Below is the setup we need for experiment E03. Please prepare it, test it on a short dry run, and
propose a ~6 h window; do not power the lab for the full run until the window is agreed with the
other lab's owner.

Lab facts we rely on (from your reply): 2 hosts per zone (WEB-1/2 10.1.100.10/.11, DB-OLTP-1/2
10.1.200.10/.11, APP-CORE-1/2 10.2.100.10/.11, MGT-1/2 10.2.50.10/.11, APP-GW-1/2 10.3.100.10/.11,
DB-ANALYTICS-1/2 10.3.200.10/.11, WORKER-1/2 10.4.100.10/.11, MONITORING-1/2 10.4.200.10/.11);
enforcement is iptables FORWARD on the leaves with nos:agent-* rules for the agent.

1. Clock: install chrony on every host that probes or generates traffic (via the lab NAT), sync
   to public NTP, and record `chronyc tracking` at session start and end. All logs in epoch-ms UTC.
2. Probe tool (python3 or socat): TCP connect to dst:port every 100 ms, 300 ms timeout, log
   "ts_ms,src,dst,dport,result(ok|refused|timeout),rtt_ms"; start/stop by run_id from MGT-1.
3. Legitimate-traffic generator at 1 transaction/s, log "ts_ms,flow_id,ok,latency_ms":
   (a) APP-CORE-1 -> DB-OLTP-1:5432 benign `SELECT 1` (S4); WEB-1 -> APP-GW-1 (S1);
   (b) APP-CORE-1 -> WORKER-1; (c) APP-CORE-2 -> DB-OLTP-1:5432, WEB-2 -> APP-GW-1;
   (d) MGT-1 and MONITORING-1 -> one host in each zone;
   decoy flows: WEB-2 -> APP-GW-1 HTTPS; APP-GW-1/2 -> APP-CORE-1 app port; APP-CORE-2,
   WORKER-1, WORKER-2 -> DB-OLTP-1:5432 `SELECT 1`; DB-OLTP-2 -> DB-ANALYTICS-1 (the port the
   baseline allows). Please tell us the exact ports from the lab's baseline flows.
4. iptables snapshots: `sudo iptables -S FORWARD` and `sudo iptables -L FORWARD -v -n -x` on all 4
   leaves before each trial, after rule install and after TTL recovery; during a trial, poll
   `iptables -S FORWARD` on the owning leaf every 500 ms and log the first time a nos:agent-*
   rule for the trial's source appears and disappears. Keep raw text.
5. Verify the :19999 control listener on all 16 hosts and that /root/scenario/v2 triggers for
   S1 (web-db-bypass), S2, S3, S4 (appcore SQL destructive) and S5 (baseline) still work.
6. Before the full run, clear the IDS ring buffer of the 2026-10-19 alerts with /alerts/clear
   (we agree to this) so /stream replay does not mix old events into the trials.
7. Deliver per trial: probe/generator logs, iptables snapshots, chrony output, EVE extract, and a
   manifest "case_id,run_id,scenario,t_onset,status". Keep failed and aborted trials.
Do not create, change or delete agent rules yourselves; the control plane creates them and
removes every one it created.
```
