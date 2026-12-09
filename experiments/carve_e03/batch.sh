#!/usr/bin/env bash
# batch.sh RUN_PREFIX CASE SCENARIO CONFIG SRC T0_ISO N [SPACING_S]
# For slot i (1..N), T_i = T0 + (i-1)*SPACING: prep (clean rules + reset) at T_i-40 s,
# watch the fabric from T_i-5 s for 95 s. Run from intelligence-layer/.
set -u
PFX=$1 CASE=$2 SCN=$3 CFG=$4 SRC=$5 T0=$(date -u -d "$6" +%s) N=$7 SP=${8:-180}
PY=.venv/bin/python; C=../experiments/carve_e03/e03_control.py
for i in $(seq 1 "$N"); do
  Ti=$((T0 + (i-1)*SP)); id=$(printf "%s-%02d" "$PFX" "$i")
  w=$((Ti-40-$(date -u +%s))); [ $w -gt 0 ] && sleep $w
  $PY $C prep --config "$CFG" --alerts 10 || { echo "$id: prep refused/failed, stopping"; exit 3; }
  w=$((Ti-5-$(date -u +%s))); [ $w -gt 0 ] && sleep $w
  echo "== $id T=$(date -u -d @$Ti +%H:%M:%SZ)"
  $PY $C watch --run-id "$id" --case "$CASE" --scenario "$SCN" --config "$CFG" --src $SRC --secs 95 | tail -1
done
$PY $C clean
