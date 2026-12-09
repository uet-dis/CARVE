#!/usr/bin/env bash
# Control-plane side of B1r, B8 (TTL), B9 (D1), B10 (D2). Run from intelligence-layer/ AFTER chain_cp.sh.
PY=.venv/bin/python; C=../experiments/carve_e03/e03_control.py
at() { local w=$(( $(date -u -d "$1" +%s) - $(date -u +%s) )); [ $w -gt 0 ] && sleep $w; }
slot() { # id case scn src T secs keep
  local T=$5; at "$(date -u -d "$T -40 sec" +%FT%TZ)"; $PY $C prep --config vars --alerts 10
  at "$(date -u -d "$T -5 sec" +%FT%TZ)"; echo "== $1 T=$T"
  $PY $C watch --run-id "$1" --case "$2" --scenario "$3" --config vars --src $4 --secs "$6" $7 | tail -1; }
D=2026-12-06
slot vars-s4-11 E03-VARS-S4 S4 10.2.100.10 ${D}T01:00:00Z 95
slot vars-s4-12 E03-VARS-S4 S4 10.2.100.10 ${D}T01:03:00Z 95
slot vars-s4-13 E03-VARS-S4 S4 10.2.100.10 ${D}T01:06:00Z 95
slot ttl-s4-01 E03-TTL S4 10.2.100.10 ${D}T01:10:00Z 1955 --keep
slot ttl-s1-01 E03-TTL S1 10.1.100.10 ${D}T01:45:00Z 1955 --keep
slot ttl-s4-02 E03-TTL S4 10.2.100.10 ${D}T02:20:00Z 1955 --keep
slot ttl-s1-02 E03-TTL S1 10.1.100.10 ${D}T02:55:00Z 1955 --keep
slot ttl-s4-03 E03-TTL S4 10.2.100.10 ${D}T03:30:00Z 1955 --keep
slot ttl-s1-03 E03-TTL S1 10.1.100.10 ${D}T04:05:00Z 1955 --keep
for v in D1 D2; do
  for i in 1 2 3 4 5; do
    if [ $v = D1 ]; then T=$(date -u -d "${D}T04:45:00Z +$(( (i-1)*5 )) min" +%FT%TZ); else T=$(date -u -d "${D}T05:10:00Z +$(( (i-1)*5 )) min" +%FT%TZ); fi
    at "$(date -u -d "$T -40 sec" +%FT%TZ)"; $PY $C prep --config vars --alerts 10
    id=$(echo $v | tr A-Z a-z)-0$i; echo "== $id T=$T"
    $PY $C decoy --variant $v --run-id $id --at $T --secs 155 | tail -1
  done
done
$PY $C clean
