#!/usr/bin/env bash
# Control-plane side of batches B1..B7 (CAMPAIGN.md), fixed slot-1 times. Run from intelligence-layer/.
B=../experiments/carve_e03/batch.sh
$B vars-s4 E03-VARS-S4 S4 vars    10.2.100.10            2026-12-05T21:30:00Z 10
$B vars-s1 E03-VARS-S1 S1 vars    10.1.100.10            2026-12-05T22:00:00Z 10
$B rt-s4   E03-RT-S4   S4 runtime 10.2.100.10            2026-12-05T22:30:00Z 10
$B rt-s1   E03-RT-S1   S1 runtime 10.1.100.10            2026-12-05T23:00:00Z 10
$B vars-s2 E03-VARS-S2 S2 vars    10.2.100.10            2026-12-05T23:30:00Z 10
$B vars-s3 E03-VARS-S3 S3 vars    10.1.200.10            2026-12-06T00:00:00Z 10
$B vars-s5 E03-VARS-S5 S5 vars    "10.2.50.10 10.4.200.10" 2026-12-06T00:30:00Z 10
