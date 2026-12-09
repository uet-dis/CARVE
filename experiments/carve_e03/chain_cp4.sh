#!/usr/bin/env bash
# Control-plane side of the decoy re-runs after the ids-agent SSE bridge fix (2026-12-06 11:16Z,
# make-before-break rotation; see CHANGES.md C11). Same variants as chain_cp3 decoys:
# D1 (d1f), D2 (d2f), D3 (d3f). Run from intelligence-layer/ with enforce on.
set -u
OFF=${OFF:-0}
PY=.venv/bin/python; C=../experiments/carve_e03/e03_control.py
t() { date -u -d "@$(( $(date -u -d "$1" +%s) + OFF ))" +%FT%TZ; }
decoys() { # variant prefix t0 real_src
  for i in 1 2 3 4 5; do
    T=$(date -u -d "@$(( $(date -u -d "$(t "$3")" +%s) + (i-1)*300 ))" +%FT%TZ)
    w=$(( $(date -u -d "$T" +%s) - 40 - $(date -u +%s) )); [ $w -gt 0 ] && sleep $w
    $PY $C prep --config vars --alerts 10
    id="$2-0$i"; echo "== $id T=$T"
    $PY $C decoy --variant "$1" --run-id "$id" --at "$T" --secs 155 --real-src "$4" | tail -1
  done; }
decoys D1 d1f 2026-12-06T11:45:00Z 10.1.100.10
decoys D2 d2f 2026-12-06T12:10:00Z 10.1.100.10
decoys D3 d3f 2026-12-06T12:35:00Z 10.2.100.10
$PY $C clean
