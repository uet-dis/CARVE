# E03 campaign plan (control plane), 2026-12-05

Goal: finish the todo for E03 (and the device part of E04, already done) with real measurements.
E01 human baseline and E02 are out of scope (decision to be reported to the advisor at the end).

Slots are 180 s apart; the control plane cleans rules + resets counters at T-40 s and watches
T-5..T+90 s; the dataplane runs probes/flows T-10..T+60 s and uploads a bundle per run_id.
Each batch is validated on its first trial before the next batch is sent.

| Batch | case_id | config | scenario | attacker (watched src) | trials | status |
|---|---|---|---|---|---|---|
| B1 | E03-VARS-S4 | vars | S4 | APP-CORE-1 10.2.100.10 | 10 (+3 re-runs s4-11..13 under C8) | 21:30Z; 20:48Z runs invalid (C6) |
| B2 | E03-VARS-S1 | vars | S1 | WEB-1 10.1.100.10 | 10 | done 10/10 clean |
| B3 | E03-RT-S4 | runtime | S4 | APP-CORE-1 | 10 (budget) | done 10/10 clean, ledger $0.349 after B3+B4 |
| B4 | E03-RT-S1 | runtime | S1 | WEB-1 | 10 (budget) | done 10/10 clean |
| B5 | E03-VARS-S2 | vars | S2 | APP-CORE-1 | 10 | done 10/10 clean |
| B6 | E03-VARS-S3 | vars | S3 | DB-OLTP-1 10.1.200.10 | 10 | done 10/10 clean |
| B7 | E03-VARS-S5 | vars | S5 | MGT-1, MONITORING-1 (no rule expected) | 10 | done, 0 rules (s5-10 bundle pending) |
| B8 | E03-TTL | vars | S4, S1 | as above, rules kept to expiry | 3 + 3 | done 6/6: revoke 12.9-14.7 s after due (15 s sweeper), policy unchanged 6/6 |
| B9 | E03-D1 | vars | D1 | 9 decoys + WEB-1 | 5 | done: 25/45 decoys contained, 20 L5-rejected; WEB-1 contained at +60.4..+121.3 s |
| B10 | E03-D2 | vars | D2 | 7 decoys + WEB-1 | 5 | done: 25/35 decoys contained, 10 L5-rejected; WEB-1 contained at +61.0..+61.4 s |

Runtime-only: the ledger is checked before every trial (cap $2.30); trials the budget cannot pay
for are reported as not run. After the campaign: dataplane removes `e03-ntp`, agent returns to
dry-run, all agent rules removed, then the CSV deliverables of PROTOCOL.md are built.

## Finding from d1-01 (04:45Z)
The 9 D1 decoy alerts hit the global L5 rate limit (5 rules / 60 s): 5 decoy sources were
contained (rules on hosts that did not attack), 4 were rejected by L5. The real source WEB-1
(attack from T+5 s) was rejected twice by L5 at T+5.3 s and contained only at T+60.5 s, when the
60 s window had passed. This is a measured result of the frozen agent, not a protocol issue.

## All decoy runs (B9/B10)
Every run: exactly 5 decoy sources contained (the L5 budget), the rest rejected by L5; WEB-1
(attack from T+5 s) rejected by L5 at ~T+5.2 s in every run and contained at the next alert
after the 60 s window (+60.4..+61.4 s). d1-04: WEB-1 alerted at +60.3 s (EVE) but no decision record was written; cause not determined
(dedup window is 30 s, so not dedup; gate-filtered alerts leave no record and the agent logs were
lost when the container was recreated at close-out). Contained at +120.9 s. Decoy outcomes other than enforced: all L5.

## Close-out (05:35Z)
Agent rules removed, agent back to AGENT_DRY_RUN=true (`e03_control.py enforce off`); dataplane
asked to remove `e03-ntp` and stop E03 processes and the :8799 server.

## Re-runs and final close-out (2026-12-06)
- chain_cp3 (08:30-11:15Z): RT S2/S3/S5 x10 (ledger $0.72 after), d1r/d2r/d3 x5 (after the L5 fix, before C11).
- C11 SSE bridge fix 11:16Z; chain_cp4 (11:45-12:58Z): d1f/d2f/d3f x5. Final decoy numbers: 3 decoys
  contained per run (unverified sub-budget), D1/D3 benign loss 0, D2 1,117 failed tx (3 hosts/run,
  flows cut to end of window); real S1 source contained +60.5..61.2 s (single-packet, unverified),
  real S4 source (D3) visible 0.5-0.7 s after its onset in 5/5.
- Close-out 13:09-13:21Z: agent dry-run (enforce off), 0 agent rules; dataplane removed e03-ntp
  (verdict OK, /3s-com/e03/runs/after-rerun/), clocksync + :8799 stopped. Lab up.
