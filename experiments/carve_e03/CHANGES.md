# E03 protocol changes

## C1 (2026-12-05, before any real trial): measurement traffic must stay below the IDS flood thresholds

**Finding (dry run E03-DRY-S4, dry-s4-20261205T1933).** The probe and legitimate-traffic
generators alone triggered SID 9000050 (21 alerts; DROP src, P2, 200 SYN/10 s by_src) and
9000051 (90 alerts; log_only, 50 SYN/10 s by_both) for APP-CORE-1, APP-CORE-2, MGT-1 and
MONITORING-1. None fired in the 60 s before the trial. Suspected cause: SYNs mirrored to the
IDS more than once. With enforcement on, the agent would contain APP-CORE-2 (a legitimate
host) because of the measurement itself.

**Decision.** The agent, knowledge base, compiled program and IDS thresholds are frozen and are
not changed. The measurement load is reduced instead:
- the dataplane measures the mirror duplication factor `m` (EVE packets per probe SYN) and, if
  a duplicated mirror session exists, removes it;
- the attack probe interval becomes 200 ms (5 SYN/s), so effective-block resolution is 200 ms
  instead of 100 ms;
- each legitimate source sends at most 2 new connections per second in total: the (d)
  reachability flows of MGT-1 and MONITORING-1 rotate over their targets (one target per
  second) instead of 1 tx/s per target;
- one-shot nc mocks are replaced by listeners that accept repeated connections;
- a second dry run must show zero 9000050/9000051 alerts from any non-attacking source before
  real trials start. Flood alerts whose source is the attacker are recorded and reported.

## C2 (2026-12-05): clocks of leaves and IDS

Hosts are chrony-synced (<20 ms). Leaves (0.05-0.95 s) and the IDS (~0.3 s) were not. They are
synced to the same NTP source before real trials; `chronyc tracking` (or equivalent) is
recorded on the leaves and IDS VM at session start and end. Leaf events keep the 500 ms poll
cadence; t_installed is reported with that resolution.

## C3 (2026-12-05): flow (b) of S1

APP-GW-2:8080 was a one-shot mock. Superseded by C4: mocks are now socat fork listeners and the final S1 flow (b) is WEB-1 -> APP-GW-2:8080 /health (flows_final.csv).

## C4 (2026-12-05 20:12Z, dry run 2 passed): mirror kept, flow periods

The mirror is the designed one (ingress+egress of 6 ports per leaf): m=2 SYN copies at the IDS
on a same-leaf path, m=6 on a routed inter-leaf path. It is kept unchanged so that IDS
sensitivity matches all earlier results. Because 9000051 counts 50 SYN/10 s per (src,dst), a
routed pair trips it at ~0.83 new connections/s, so pair flows run every 1.5 s; (d) flows rotate
one target per second per source. Dry run 2: no 9000050/9000051 from any non-attacking source;
the attacker APP-CORE-1 raised 7 + 7 (its probe and its own legitimate flows); 9000072 fired
+84 ms after t_onset. Probe 200 ms, 350/350 logged; all flows 100 %.

## C5 (2026-12-05): clock method and temporary NTP path

Hosts: chrony to public NTP. Leaves and IDS VM: no internet, so a dataplane daemon steps them to
the GNS3 host clock (NTP-synced) every 15 s when |offset| > 3 ms; offsets < 1 ms (RTT ~2 ms),
logged per trial in clock_offsets_leaves_ids.csv (not chronyc output). For the campaign each
leaf carries a temporary FORWARD ACCEPT udp/123 rule at position 1 tagged `e03-ntp`
(MASQUERADE on SPINE-1, default route on LEAF-3/4). The "policy rules unchanged" checks exclude
`e03-ntp`; the dataplane removes it after the campaign and reports the before/after FORWARD text.

## C6 (2026-12-05 21:03Z): SYN probe replaced by a persistent-connection probe

**Finding (batch 1).** In vars-s4-02..04 the agent rule appeared at T-4 s, before the attack:
SID 9000050 (SYN flood, DROP src) fired from the attacker because the 5 SYN/s attack probe,
mirrored x6 on the routed path (~30 SYN/s seen, plus the attacker's own flows), exceeds
200 SYN/10 s within ~5.5 s of the probe start at T-10 s. vars-s4-01 escaped by chance. All
batch-1 runs are moved to `results/carve_e03/invalid_probe_flood/` and reported only as this
finding, not as containment measurements.

**Change.** The agent rule sits above `RELATED,ESTABLISHED ACCEPT` in FORWARD, so it also cuts
open connections. The attack probe therefore opens ONE TCP connection to the attack dst:port at
T-10 s and writes 1 byte every 100 ms; a write counts as failed when it is not ACKed within
300 ms (TCP_INFO). t_block = first of 3 consecutive failed writes after T; resolution 100 ms.
One SYN per trial, so the probe cannot raise flood alerts. If the connection cannot be opened
before T (denied or external path), the case is static blocking and t_block is n/a. Batch 1 is
re-run from vars-s4-01 under C6.

## C7 (2026-12-05 21:10Z): no probe SYNs on denied or external paths

Self-test of S1 under C6: the 1 Hz reconnect of the probe on the denied path WEB-1 ->
DB-OLTP-1:5432 is itself the S1 signature (71 x 9000001 + 71 x 9000012) and made the agent
install a rule at T-9 s. On denied/external attack paths (S1, S2, S3) the probe therefore runs
with PROBE_STATIC=1: no packets, `static` logged once per second. Static blocking is evidenced
by the FORWARD snapshots (policy DROP for the pair before T) and t_block is n/a; the agent's
increment on these cases is measured on the legitimate flows (b)/(c) and on rule installation.
The persistent-connection probe of C6 is used on permitted attack paths (S4).

## C8 (2026-12-05 21:37Z): probe logs real ACK times; t_block redefined

vars-s4-01 (C6 probe, 300 ms cut-off): the S4 destructive SQL slows DB-OLTP-1 at T (S4c to the
same DB, not blocked, took 525-758 ms), the write at T+17 ms was ACKed late and logged as
timeout, and the agent rule reached leaf-2 between T+445 and T+947 ms. A fixed ACK timeout
confuses slowness with blocking. Probe v4-c8 (hot-swapped on APP-CORE-1 at 21:37:01Z, first run
vars-s4-04) logs the real ACK time of every write from tcpi_bytes_acked: ok (<300 ms), late
(ACK >= 300 ms, ack_ms given), unacked (no ACK within 5 s), closed, static.
**t_block = send time of the first write that is never ACKed (all later writes unacked).**
vars-s4-01..03 used the C6 probe: for them only bounds are reported (first timeout, first leaf
poll with the rule]; three extra S4 trials (vars-s4-11..13) are run after B7 under C8.
The Postgres authentication_timeout closes the probe connection at about T+50 s; `closed` rows
after that are reconnect attempts, not the block.

## C9 (2026-12-06, analysis only): t_decision is not a containment time on the runtime path

On the runtime path the agent runs enforcement and the reasoning-trace LLM call in parallel
(graph.py, `asyncio.gather(_enforce_path, _reasoning_path)`) and writes the decision record only
after both finish. In rt-s4/rt-s1 the record is 0.6-1.4 s later than the first SF poll that shows
the rule. For both configurations the containment metrics are therefore t_visible, t_installed
and t_block; t_decision is reported only as "decision record persisted". Nothing in the agent
was changed.

## C10 (2026-12-06 06:00-07:00Z): fixes after the campaign, then targeted re-runs

The campaign exposed three weaknesses (E04 L06/L09, D1/D2). At the user's request they are fixed
and only the affected experiments are re-run; all earlier results are kept as the before-fix
measurements.
- Agent, revoke route: `DELETE /decisions/{rule_id}` now refuses (403) any rule id that is not in
  the agent's expiry set (rules the agent committed or adopted). Live check: non-owned id -> 403;
  owned id -> revoked and removed from the set.
- Agent, L5: the 5 rules / 60 s budget is kept, but alerts whose source is not proven by a
  bidirectional TCP exchange (EVE flow counters >= 3 packets each way) may use at most 3 slots;
  2 stay reserved for verified sources. Evidence from the campaign: S1/S2/S3 alerts carry 1/0
  packets (indistinguishable from a forged source), S4 carries 15/18. E04 decision-plane suite
  re-run: 112/114 pass, 2 known limitations (results/carve_e04/run3_after_hardening); H01/H04/H05
  now use verified sources, new H07-H09 test the sub-budget; fixture equivalence 0 mismatches.
- Dataplane: nos-acl-bridge delete checks the stored source against the caller's role; SF
  rejects sources outside every zone instead of routing them to leaf-1. Device L06/L09 re-run.
- Re-runs (chain_cp3.sh): Runtime-only S2/S3/S5 (missing from the campaign, budget allows),
  D1/D2 re-runs (d1r/d2r) and a new D3 (D1 decoys while the real attacker runs S4 on a permitted
  path, i.e. a verified source). Single-attack trials S1-S5 admit one rule per trial and are not
  affected by the L5 change, so they are not re-run.

## C11 (2026-12-06 11:16Z): ids-agent SSE bridge had a 30 s blind window every 4.5 min

Found while checking d3-04 (real S4 attacker contained only at +61 s although its alert, 16/22
packets, reached the IDS SSE stream at +5.2 s). The agent never received that alert: no
`POST /alerts`, no gate record. Cause, ids-agent/main.go `runBridge`: the max-connection-age
watchdog (4 min) cancels the upstream session, `consumeSSE` returns "context canceled", the
backoff is never reset after a successful session and sits at its 30 s cap, so the bridge was
disconnected 30 s out of every ~270 s (204 windows, 6326 s total since 2026-12-05 20:00Z, from
the ids-agent log). Alerts emitted inside a window are lost (the IDS API does not replay).
- Fix: rotation is make-before-break (the new session is opened, the old one is cancelled only
  after the new one has received its first line, i.e. the IDS API has registered it), duplicates
  during the overlap are dropped by a 10 s byte-level dedup, and the backoff resets to 1 s after
  every successful connect and applies only to real failures (connect error, stall, upstream
  close). Image rebuilt by overlaying a static binary on ids-agent:latest (Docker Hub
  unreachable; previous image kept as ids-agent:pre-ssefix); docker-compose.yml unchanged.
  Pre-fix source: scratchpad copy, diff in results/carve_e03/ids_agent_ssefix.diff.
- Impact on measured trials (windows mapped onto every cp.json, t_inject-2 s .. +120 s):
  S1-S5 CARVE/Runtime-only and TTL trials: windows fall at +34..+67 s, after the trigger alert
  was handled and the rule installed; every trial has its decision and rule, so containment
  timings are unaffected (re-alerts in the window are dropped by the 30 s dedup anyway).
  Decoys: d1-04 and d1r-04 (real source re-alert at +60 s fell in +31..+62 s, contained at
  +121 s; this is the previously "undetermined" d1-04 cause) and d3-04 (S4 alert at +5 s fell
  in +2..+33 s). All decoy variants are therefore re-run on the fixed bridge (chain_cp4.sh,
  d1f/d2f/d3f, 11:45-13:00Z); the paper uses only d1f/d2f/d3f for decoys.

## C12 (2026-12-06 evening): shared L5 limiter with refund; replay of stored decisions

- **L5 changes.** L5 is now shared across agent processes (Redis, atomic Lua reservation), and a failed write releases its slot. E04 decision plane: 116/116 pass (results/carve_e04/run4_shared_limiter).
- **Effect on E03.** The E03 trials and decoys are unaffected: the semantics in one process are unchanged, and no trial had a failed write.
- **S11 re-run.** S11 was re-run on 2026-12-06 13:31-14:35Z, before this change. That run is also unaffected: a single process with no failed writes.
- **Replay.** Every stored DROP went through the current validator. The only reported cell it changes is Qwen runtime-only live S2, which held host-scope P2 decisions. That cell is re-run (see results/carve_e04/README.md).
