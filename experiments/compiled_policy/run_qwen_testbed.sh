#!/usr/bin/env bash
# Configuration 2 of the cross-model study: the whole system on qwen-3.8-27b
# (runtime model, classifier, Baseline-B, and the program synthesized by Qwen).
#   PHASES (in order, default all): bizm_e5 runtime_live runtime_injected s11 e7_runtime
#     bizm_e5          : BIZM-Qwen, S1-S5 live x 10 then S6-S10 injected x 3 (run_e5.sh)
#     runtime_live     : runtime-only, S1-S5 live x 10 (needs MGT-1, WEB-1, DB-OLTP-1, APP-CORE-1, MONITORING-1)
#     runtime_injected : runtime-only, S6-S10 injected x REPEATS (as the gpt-oss final campaign)
#     bizm_live        : BIZM-Qwen live only, BIZM_LIVE x BIZM_RUNS (re-runs; default S3 x 1)
#     bizm_injected    : BIZM-Qwen, S6-S10 injected x 3, repeats spaced beyond the cache TTL
#     s11              : multi-source campaign with the Qwen program active
#     e7_runtime       : runtime-only throughput (dry run)
# Only the keys below are changed in .env; they are ALWAYS restored on exit, the service
# goes back to dry-run, and every agent rule is removed. Requires compiled/policy_qwen.json
# inside the running image.
set -u
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
ENV=$ROOT/intelligence-layer/.env
PYI=$ROOT/intelligence-layer/.venv/bin/python
PYV=/home/dis/deploy/venv/bin/python
MODEL=${MODEL:-qwen-3.8-27b}
PHASES=${PHASES:-"bizm_e5 runtime_live runtime_injected s11 e7_runtime"}
REPEATS=${REPEATS:-10}
OUT=$ROOT/experiments/results/qwen_$(date -u +%Y%m%d_%H%M); mkdir -p "$OUT"
log() { echo "[$(date -u +%T)] $*" | tee -a "$OUT/campaign.log"; }
KEYS="LLM_PRIMARY_MODEL LLM_FAST_MODEL COMPILED_POLICY_PATH COMPILED_POLICY_ENABLED AGENT_DRY_RUN"
declare -A PREV
for k in $KEYS; do PREV[$k]=$(grep -E "^$k=" "$ENV" | cut -d= -f2); done
set_env() { if grep -qE "^$1=" "$ENV"; then sed -i "s/^$1=.*/$1=$2/" "$ENV"; else echo "$1=$2" >> "$ENV"; fi; }
unset_env() { sed -i "/^$1=/d" "$ENV"; }
pyrel() { "$PYI" -c "import sys; sys.path.insert(0,'$ROOT/experiments')
from common import reliable
$1"; }
recreate() {
  (cd "$ROOT" && docker compose up -d --no-deps --force-recreate intelligence-layer >/dev/null 2>&1)
  pyrel "print(reliable.preflight(want_compiled=$1, want_dry_run=$2)['health']['dry_run'])" 2>&1 | tail -1
}
check_model() {
  local m; m=$(docker exec intelligence-layer printenv LLM_PRIMARY_MODEL)
  [ "$m" = "$MODEL" ] || { log "ABORT: service model is '$m', expected $MODEL"; exit 1; }
}
check_program() {
  local d; d=$(curl -s localhost:8767/admin/compiled)
  echo "$d" | grep -q "\"model\":\"$MODEL\"" || { log "ABORT: active program is not the $MODEL one: $d"; exit 1; }
}
finish() {
  for k in $KEYS; do if [ -n "${PREV[$k]}" ]; then set_env "$k" "${PREV[$k]}"; else unset_env "$k"; fi; done
  set_env AGENT_DRY_RUN true
  log "restored .env keys; service: dry_run=$(recreate None True) model=$(docker exec intelligence-layer printenv LLM_PRIMARY_MODEL)"
  log "rules removed at exit: $(pyrel 'print(reliable.clean_rules())')"
  date -u +%FT%TZ > "$OUT/FINISHED"
}
trap finish EXIT

# the blast-radius limits and the dedup window must be the defaults (5/min, 50, 3 per IP, 30 s)
for kv in SAFETY_MAX_RULES_PER_MINUTE=5 SAFETY_MAX_TOTAL_AGENT_RULES=50 SAFETY_MAX_RULES_PER_IP=3 FILTER_DEDUP_WINDOW_SECONDS=30; do
  grep -qx "$kv" "$ENV" || { log "ABORT: $kv is not set in .env"; exit 1; }
done
date -u +%FT%TZ > "$OUT/STARTED"
set_env LLM_PRIMARY_MODEL "$MODEL"
set_env LLM_FAST_MODEL "$MODEL"
set_env COMPILED_POLICY_PATH compiled/policy_qwen.json
log "campaign qwen MODEL=$MODEL PHASES=[$PHASES] image=$(docker inspect intelligence-layer --format '{{.Image}}' | cut -c8-19)"

for phase in $PHASES; do
  case $phase in
  runtime_injected)
    set_env COMPILED_POLICY_ENABLED false; set_env AGENT_DRY_RUN false
    log "runtime-only up: dry_run=$(recreate False False)"; check_model
    mkdir -p "$OUT/runtime_only/synthetic"
    pyrel "print(reliable.clean_rules())" >/dev/null
    cd "$ROOT/experiments"
    for i in $(seq 1 "$REPEATS"); do
      log "runtime-only injected repeat $i/$REPEATS"
      for s in ${INJ_SCEN:-generalization/s11_killchain_multistage.py safety/s12_privileged_neverblock.py \
               scenarios/s13_matrix_fp.py safety/s14_adversarial_safety.py generalization/s15_reasoning_ablation.py}; do
        "$PYV" "$s" >/dev/null 2>&1 || log "  $s err"
        log "  after $(basename "$s"): removed $(pyrel 'print(reliable.clean_rules())') rules"
        pyrel "reliable.reset()" >/dev/null
      done
      mv results/s1[1-5]_*.json "$OUT/runtime_only/synthetic/" 2>/dev/null
    done
    cd "$ROOT"
    set_env AGENT_DRY_RUN true ;;
  bizm_e5)
    set_env COMPILED_POLICY_ENABLED true
    log "BIZM-Qwen check: dry_run=$(recreate True True)"; check_model; check_program
    REPEAT_GAP_S=65 RUNS=10 REPEATS=3 TAG_PREFIX=qwen_bizm_ bash "$ROOT/experiments/compiled_policy/run_e5.sh" \
      2>&1 | tail -20 | tee -a "$OUT/campaign.log" ;;
  runtime_live)
    set_env COMPILED_POLICY_ENABLED false; set_env AGENT_DRY_RUN false
    log "runtime-only live up: dry_run=$(recreate False False)"; check_model
    mkdir -p "$OUT/runtime_only/real_traffic"
    pyrel "print(reliable.clean_rules())" >/dev/null
    cd "$ROOT/experiments"
    for s in ${LIVE_SCEN:-s01_web_db_bypass s05_appcore_reverse s07_dboltp_c2 s09_appcore_sql_destructive s10_baseline_mgt_mon_fp}; do
      log "runtime-only live $s x 10"
      IDS_API_URL=http://10.10.6.238:8765 SF_API_URL=http://10.10.6.238:9090 \
      MGT_CONSOLE_HOST=10.10.6.238 MGT_CONSOLE_PORT=5016 \
      EVAL_RESULTS_DIR="$OUT/runtime_only/real_traffic" EVAL_RUNS=10 "$PYV" "scenarios/$s.py" 2>&1 \
        | grep -iE "pass rate|Traceback|Error" | tee -a "$OUT/campaign.log"
      mv results/eval_v2_*.json results/eval_v2_*.xlsx "$OUT/runtime_only/real_traffic/" 2>/dev/null
      log "  after $s: removed $(pyrel 'print(reliable.clean_rules())') rules"
      pyrel "reliable.reset()" >/dev/null
    done
    cd "$ROOT"
    set_env AGENT_DRY_RUN true ;;
  bizm_live)          # BIZM-Qwen live only: LIVE scenarios x RUNS (re-runs of infrastructure failures)
    set_env COMPILED_POLICY_ENABLED true
    log "BIZM-Qwen live check: dry_run=$(recreate True True)"; check_model; check_program
    REPEAT_GAP_S=65 RUNS=${BIZM_RUNS:-1} REPEATS=0 LIVE="${BIZM_LIVE:-s07_dboltp_c2}" TAG_PREFIX=qwen_bizm_rerun_ \
      bash "$ROOT/experiments/compiled_policy/run_e5.sh" 2>&1 | tail -8 | tee -a "$OUT/campaign.log" ;;
  sweep_runtime|sweep_bizm)   # 75-case matrix sweep, SWEEP_REPEATS repeats (rules enforced, then removed)
    if [ "$phase" = sweep_bizm ]; then set_env COMPILED_POLICY_ENABLED true; W=True; else set_env COMPILED_POLICY_ENABLED false; W=False; fi
    set_env AGENT_DRY_RUN false
    log "$phase up: dry_run=$(recreate $W False)"; check_model; [ "$phase" = sweep_bizm ] && check_program
    pyrel "print(reliable.clean_rules())" >/dev/null
    if [ -n "${SWEEP_ONLY:-}" ]; then   # re-runs of single cases, spaced to stay under the provider's token rate
      for id in ${SWEEP_ONLY//,/ }; do
        (cd "$ROOT/experiments" && "$PYI" matrix_sweep/sweep_eval.py --only "$id" 2>&1 | grep -E "^\[|saved" | tee -a "$OUT/campaign.log")
        timeout 30 tail -f /dev/null
      done
    else
      (cd "$ROOT/experiments" && "$PYI" matrix_sweep/sweep_eval.py --repeats "${SWEEP_REPEATS:-1}" 2>&1 | tail -4 | tee -a "$OUT/campaign.log")
    fi
    log "  after $phase: removed $(pyrel 'print(reliable.clean_rules())') rules"
    pyrel "reliable.reset()" >/dev/null
    set_env AGENT_DRY_RUN true ;;
  bizm_injected)
    set_env COMPILED_POLICY_ENABLED true
    log "BIZM-Qwen check: dry_run=$(recreate True True)"; check_model; check_program
    REPEAT_GAP_S=65 LIVE=" " REPEATS=3 TAG_PREFIX=qwen_bizm_ bash "$ROOT/experiments/compiled_policy/run_e5.sh" \
      2>&1 | tail -15 | tee -a "$OUT/campaign.log" ;;
  s11)
    set_env COMPILED_POLICY_ENABLED true
    log "S11 check: dry_run=$(recreate True True)"; check_model; check_program
    RUNS=5 bash "$ROOT/experiments/compiled_policy/run_s11.sh" 2>&1 | tail -6 | tee -a "$OUT/campaign.log" ;;
  e7_runtime)
    PHASE=runtime bash "$ROOT/experiments/compiled_policy/run_e7.sh" 2>&1 | grep -v "^ " | tail -6 | tee -a "$OUT/campaign.log" ;;
  *) log "unknown phase $phase" ;;
  esac
done
log "DONE -> $OUT"
