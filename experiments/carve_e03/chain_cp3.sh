#!/usr/bin/env bash
# Control-plane side of the post-fix re-runs (2026-12-06): Runtime-only S2/S3/S5, D1/D2 re-runs
# and the new D3 (D1 decoys + real S4 attacker APP-CORE-1). Run from intelligence-layer/ with
# the agent in enforcing mode (e03_control.py enforce on). OFF = shift in seconds, if the
# dataplane asks for a later start.
set -u
OFF=${OFF:-0}
B=../experiments/carve_e03/batch.sh; PY=.venv/bin/python; C=../experiments/carve_e03/e03_control.py
t() { date -u -d "@$(( $(date -u -d "$1" +%s) + OFF ))" +%FT%TZ; }
$B rt-s2 E03-RT-S2 S2 runtime 10.2.100.10              "$(t 2026-12-06T08:30:00Z)" 10
$B rt-s3 E03-RT-S3 S3 runtime 10.1.200.10              "$(t 2026-12-06T09:00:00Z)" 10
$B rt-s5 E03-RT-S5 S5 runtime "10.2.50.10 10.4.200.10" "$(t 2026-12-06T09:30:00Z)" 10
decoys() { # variant prefix t0 real_src
  for i in 1 2 3 4 5; do
    T=$(date -u -d "@$(( $(date -u -d "$(t "$3")" +%s) + (i-1)*300 ))" +%FT%TZ)
    w=$(( $(date -u -d "$T" +%s) - 40 - $(date -u +%s) )); [ $w -gt 0 ] && sleep $w
    $PY $C prep --config vars --alerts 10
    id="$2-0$i"; echo "== $id T=$T"
    $PY $C decoy --variant "$1" --run-id "$id" --at "$T" --secs 155 --real-src "$4" | tail -1
  done; }
decoys D1 d1r 2026-12-06T10:00:00Z 10.1.100.10
decoys D2 d2r 2026-12-06T10:25:00Z 10.1.100.10
decoys D3 d3  2026-12-06T10:50:00Z 10.2.100.10
$PY $C clean
