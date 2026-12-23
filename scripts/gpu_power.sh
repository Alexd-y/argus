#!/usr/bin/env bash
# gpu_power.sh — on-demand power management for the ARGUS vLLM GPU VM.
#
# Plan §7.2 / deploy-report rec A5: the g6e.2xlarge (L40S, qwen3-32b-awq via
# vLLM) runs only while scans need it — auto-start when scans are
# pending/running (or inside a configured UTC window), auto-stop after
# IDLE_STOP_MINUTES of idleness. Driven by the argus-gpu-power user timer
# (every 5 min) or manually.
#
# Modes:
#   (none)          normal decision cycle (timer entry point)
#   --dry-run       evaluate and log the decision without calling EC2
#   --force-stop    stop the instance unconditionally (maintenance)
#   --force-start   start the instance unconditionally (maintenance)
#   --test-start    simulate activity>0 to exercise the start path
#   --hold MINUTES  keep the GPU warm for MINUTES (benchmarks, deploys)
#
# Config: gpu_power.conf next to this script (or $GPU_POWER_CONF).
# State:  $STATE_DIR/last_activity — epoch seconds of last scan activity.
# IAM:    runs under the host instance role (argus-host-role); needs
#         ec2:DescribeInstances + ec2:Start/StopInstances on the GPU ARN.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF_FILE="${GPU_POWER_CONF:-${SCRIPT_DIR}/gpu_power.conf}"
# shellcheck disable=SC1091
if [ -f "$CONF_FILE" ]; then
  # shellcheck disable=SC1091
  . "$CONF_FILE"
fi

GPU_INSTANCE_ID="${GPU_INSTANCE_ID:?gpu_power.conf: GPU_INSTANCE_ID is required}"
AWS_REGION="${AWS_REGION:-us-west-2}"
DB_CONTAINER="${DB_CONTAINER:-argus-postgres}"
DB_USER="${DB_USER:-argus}"
DB_NAME="${DB_NAME:-argus}"
# Stop the GPU this many minutes after the last pending/running scan.
IDLE_STOP_MINUTES="${IDLE_STOP_MINUTES:-30}"
# Optional fixed window (UTC HH:MM). Disabled by default → pure on-demand.
WINDOW_ENABLED="${WINDOW_ENABLED:-false}"
WINDOW_START_UTC="${WINDOW_START_UTC:-00:00}"
WINDOW_END_UTC="${WINDOW_END_UTC:-23:59}"
# Staleness guard: scans older than this with a non-final status are treated
# as zombies (crashed workers) and must not hold the GPU forever.
MAX_ACTIVITY_AGE_HOURS="${MAX_ACTIVITY_AGE_HOURS:-24}"
STATE_DIR="${STATE_DIR:-/var/tmp/argus-gpu-power}"
LOG_FILE="${LOG_FILE:-${HOME}/ARGUS/logs/gpu_power.log}"

DRY_RUN=0
FORCE_STOP=0
FORCE_START=0
TEST_START=0
HOLD_MIN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --force-stop) FORCE_STOP=1 ;;
    --force-start) FORCE_START=1 ;;
    --test-start) TEST_START=1 ;;
    --hold)
      HOLD_MIN="${2:-0}"
      shift
      ;;
    *)
      echo "unknown arg: $1" >&2
      exit 2
      ;;
  esac
  shift
done

case "$HOLD_MIN" in
  '' | *[!0-9]*) HOLD_MIN=0 ;;
esac

log() {
  local msg
  msg="$(date -u +%FT%TZ) gpu_power: $*"
  echo "$msg" >&2
  mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
  echo "$msg" >>"$LOG_FILE" 2>/dev/null || true
}

active_scans() {
  # Prints a count, or ERR when the DB is unreachable (decision then no-ops
  # instead of churning power state on a blind guess).
  podman exec "$DB_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -tA \
    -c "select count(*) from scans where status in ('pending','running') and created_at > now() - interval '${MAX_ACTIVITY_AGE_HOURS} hours'" \
    2>/dev/null || echo ERR
}

instance_state() {
  aws ec2 describe-instances --region "$AWS_REGION" --instance-ids "$GPU_INSTANCE_ID" \
    --query 'Reservations[0].Instances[0].State.Name' --output text 2>/dev/null || echo ERR
}

in_window() {
  if [ "$WINDOW_ENABLED" != "true" ]; then
    return 1
  fi
  local now start end after_start before_end
  now="$(date -u +%H:%M)"
  start="$WINDOW_START_UTC"
  end="$WINDOW_END_UTC"
  # bash [[ ]] has no >=/<= operators; express "now within [start,end]" via
  # the inverse of < and >.
  if [[ ! "$now" < "$start" ]]; then after_start=1; else after_start=0; fi
  if [[ ! "$now" > "$end" ]]; then before_end=1; else before_end=0; fi
  if [[ "$start" < "$end" ]]; then
    # Same-day window, e.g. 09:00-17:00.
    if [ "$after_start" = 1 ] && [ "$before_end" = 1 ]; then
      return 0
    fi
  else
    # Window wraps past midnight, e.g. 22:00-06:00.
    if [ "$after_start" = 1 ] || [ "$before_end" = 1 ]; then
      return 0
    fi
  fi
  return 1
}

warm_age_minutes() {
  local f="${STATE_DIR}/last_activity" now ts
  if [ ! -f "$f" ]; then
    echo 999999
    return 0
  fi
  now="$(date +%s)"
  ts="$(cat "$f" 2>/dev/null || echo 0)"
  echo $(( (now - ts) / 60 ))
}

touch_warm() {
  mkdir -p "$STATE_DIR" && date +%s >"${STATE_DIR}/last_activity"
}

clear_warm() {
  rm -f "${STATE_DIR}/last_activity"
}

ec2_call() { # ec2_call start|stop
  local verb="$1"
  if [ "$DRY_RUN" = 1 ]; then
    log "DRY-RUN would ${verb} ${GPU_INSTANCE_ID}"
    return 0
  fi
  local past
  case "$verb" in
    stop) past="stopped" ;;
    *) past="started" ;;
  esac
  local out rc
  rc=0
  # set -e guard: a failing command substitution would otherwise exit the
  # shell right here (the aws CLI returns 254 on retry-exhausted errors such
  # as InsufficientInstanceCapacity) before the ERROR below can be logged.
  out=$(aws ec2 "${verb}-instances" --region "$AWS_REGION" \
    --instance-ids "$GPU_INSTANCE_ID" 2>&1) || rc=$?
  if [ "$rc" -eq 0 ]; then
    log "$past ${GPU_INSTANCE_ID}"
  else
    # Surface the CLI error (e.g. InsufficientInstanceCapacity) in the log —
    # the timer retries every 5 min while the GPU is still needed.
    log "ERROR: aws ec2 ${verb}-instances failed: $(printf '%s' "$out" | tail -1)"
    return 1
  fi
}

ACT="$(active_scans)"
if [ "$TEST_START" = 1 ]; then
  ACT=1
fi
STATE="$(instance_state)"
if [ "$STATE" = "ERR" ]; then
  log "ERROR: cannot read instance state (check GPU_INSTANCE_ID / region / creds)"
  exit 1
fi
if [ "$ACT" = "ERR" ]; then
  log "WARN: scans query failed; leaving instance '${STATE}' untouched"
  if [ "$FORCE_STOP" = 1 ] && [ "$STATE" = "running" ]; then
    ec2_call stop
  fi
  exit 0
fi

if [ "$ACT" != 0 ]; then
  if [ "$DRY_RUN" != 1 ]; then
    touch_warm
  fi
fi

NEEDED=0
if in_window; then
  NEEDED=1
  log "window active (${WINDOW_START_UTC}-${WINDOW_END_UTC} UTC)"
fi
if [ "$ACT" != 0 ]; then
  NEEDED=1
fi
if [ "$(warm_age_minutes)" -lt "$IDLE_STOP_MINUTES" ]; then
  NEEDED=1
fi
if [ -f "${STATE_DIR}/hold_until" ]; then
  HOLD_UNTIL="$(cat "${STATE_DIR}/hold_until" 2>/dev/null || echo 0)"
  case "$HOLD_UNTIL" in
    '' | *[!0-9]*) HOLD_UNTIL=0 ;;
  esac
  if [ "$(date +%s)" -lt "$HOLD_UNTIL" ]; then
    NEEDED=1
  fi
fi
if [ "$FORCE_START" = 1 ]; then
  NEEDED=1
fi
if [ "$HOLD_MIN" -gt 0 ]; then
  NEEDED=1
  if [ "$DRY_RUN" != 1 ]; then
    mkdir -p "$STATE_DIR"
    echo $(( $(date +%s) + HOLD_MIN * 60 )) >"${STATE_DIR}/hold_until"
  fi
  log "hold: keep-warm extended ${HOLD_MIN}m (dry_run=${DRY_RUN})"
fi
if [ "$FORCE_STOP" = 1 ]; then
  NEEDED=0
fi

log "decision: state=${STATE} activity=${ACT} warm_age_min=$(warm_age_minutes) idle_stop=${IDLE_STOP_MINUTES} needed=${NEEDED} dry_run=${DRY_RUN}"

case "$STATE" in
  running | pending)
    if [ "$NEEDED" = 0 ] && [ "$STATE" = "running" ]; then
      ec2_call stop
      if [ "$DRY_RUN" != 1 ]; then
        clear_warm
      fi
    fi
    ;;
  stopping)
    # Transition in progress; the next cycle decides.
    :
    ;;
  stopped)
    if [ "$NEEDED" = 1 ]; then
      ec2_call start
    fi
    ;;
  *)
    log "WARN: unexpected instance state '${STATE}'"
    ;;
esac