#!/usr/bin/env bash
# =============================================================================
#  Vetted Room - minimal local health watchdog (no external SaaS required)
# =============================================================================
#  Cron (every 5 minutes):
#     PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
#     */5 * * * * /opt/vettedroom/scripts/health_monitor.sh >> /var/log/vettedroom/health-monitor-cron.log 2>&1
#
#  What it does
#    1. curl the LOCAL /health (liveness) and /health/ready (DB / Redis /
#       status-list readiness) - no public network involved, no auth needed.
#    2. Only after FAIL_THRESHOLD consecutive failures (default 2 = 10 min) it
#       pushes ONE alert to WeCom bot / Feishu bot / email. While still down it
#       repeats at most once per COOLDOWN_SEC (default 30 min) - no alert storm.
#    3. Sends ONE recovery notice when both probes are green again.
#
#  Secrets: bot webhook URLs live in /etc/vettedroom/monitor.env (mode 600),
#  NEVER in crontab, process list, log files or this script.
#
#  Usage
#     health_monitor.sh                # normal cron run
#     health_monitor.sh --dry-run      # probe only, no state change, no alerts
#     health_monitor.sh --send-test    # push a test message to every channel
#     health_monitor.sh --help
#
#  Exit codes: 0 = green (or dry-run/test handled) - 3 = degraded (cron ignores)
# =============================================================================

set -uo pipefail
umask 077

CONFIG_FILE="${VR_MONITOR_CONFIG:-/etc/vettedroom/monitor.env}"
STATE_DIR="${VR_MONITOR_STATE_DIR:-/var/lib/vettedroom/monitor}"
LOG_FILE="${VR_MONITOR_LOG:-/var/log/vettedroom/health-monitor.log}"

DRY_RUN=0
SEND_TEST=0
for arg in "$@"; do
  case "$arg" in
    --dry-run)   DRY_RUN=1 ;;
    --send-test) SEND_TEST=1 ;;
    -h|--help)   sed -n '2,30p' "$0"; exit 0 ;;
    *) printf 'unknown argument: %s\n' "$arg" >&2; exit 1 ;;
  esac
done

# ---------------------------------------------------------------------------
# Configuration: env vars injected by cron/systemd win; then the config file;
# then these defaults. Sourcing happens BEFORE defaults are applied.
# ---------------------------------------------------------------------------
if [[ -f "$CONFIG_FILE" ]]; then
  perm="$(stat -c '%a' "$CONFIG_FILE" 2>/dev/null || printf '600')"
  [[ "$perm" =~ ^[0-9]+$ ]] || perm=600
  if (( (8#$perm & 8#077) != 0 )); then
    printf 'WARN: %s is group/world readable; run: sudo chmod 600 %s\n' \
      "$CONFIG_FILE" "$CONFIG_FILE" >&2
  fi
  # Config must contain plain KEY=VALUE lines only.
  # shellcheck disable=SC1090
  . "$CONFIG_FILE"
fi

HEALTH_URL="${VR_HEALTH_URL:-http://127.0.0.1:8001/health}"
READY_URL="${VR_READY_URL:-http://127.0.0.1:8001/health/ready}"
CHECK_READY="${VR_CHECK_READY:-1}"
FAIL_THRESHOLD="${VR_FAIL_THRESHOLD:-2}"
COOLDOWN_SEC="${VR_ALERT_COOLDOWN_SEC:-1800}"
WECOM_WEBHOOK="${VR_ALERT_WECOM_WEBHOOK:-}"
FEISHU_WEBHOOK="${VR_ALERT_FEISHU_WEBHOOK:-}"
FEISHU_SECRET="${VR_ALERT_FEISHU_SECRET:-}"
EMAIL_TO="${VR_ALERT_EMAIL_TO:-}"

[[ "$FAIL_THRESHOLD" =~ ^[0-9]+$ ]] || FAIL_THRESHOLD=2
(( FAIL_THRESHOLD >= 1 )) || FAIL_THRESHOLD=1
[[ "$COOLDOWN_SEC" =~ ^[0-9]+$ ]] || COOLDOWN_SEC=1800

mkdir -p "$STATE_DIR" "$(dirname "$LOG_FILE")" || exit 1
STATE_FILE="$STATE_DIR/state.env"
HOST="$(hostname -f 2>/dev/null || hostname)"

log() {
  printf '%s  %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE" >&2
}

# ---------------------------------------------------------------------------
# JSON helpers - messages contain curl errors, so escaping matters.
# python3 is present on any app host; a sed fallback keeps email usable even
# if it is not.
# ---------------------------------------------------------------------------
json_escape() {
  local text="${1//$'\n'/ }"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$text"
  else
    printf '"%s"' "$(printf '%s' "$text" \
      | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e $'s/\t/ /g')"
  fi
}

post_json() {
  # $1 = url, $2 = JSON payload. Prints "HTTP <code> <body>" or fails.
  local url="$1" payload="$2" raw code body
  raw="$(curl -sS --max-time 8 -H 'Content-Type: application/json' \
        -d "$payload" -w '\n%{http_code}' "$url" 2>/dev/null)" || return 1
  code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  printf '%s %s' "$code" "$body"
}

send_wecom() {
  [[ -n "$WECOM_WEBHOOK" ]] || return 0
  local payload resp
  payload="$(printf '{"msgtype":"text","text":{"content":%s}}' "$(json_escape "$1")")"
  if ! resp="$(post_json "$WECOM_WEBHOOK" "$payload")"; then
    log "ALERT FAIL wecom: curl error"; return 1
  fi
  if [[ "$resp" == 200* ]] && grep -Eq '"errcode"[[:space:]]*:[[:space:]]*0' <<<"$resp"; then
    log "ALERT sent wecom"; return 0
  fi
  log "ALERT FAIL wecom: unexpected response (webhook hidden)"; return 1
}

send_feishu() {
  [[ -n "$FEISHU_WEBHOOK" ]] || return 0
  local payload resp
  if [[ -n "$FEISHU_SECRET" ]]; then
    if ! command -v python3 >/dev/null 2>&1; then
      log "ALERT SKIP feishu: signed bot needs python3"; return 1
    fi
    payload="$(python3 -c '
import base64, hashlib, hmac, json, sys, time
msg, secret = sys.argv[1], sys.argv[2]
body = {"msg_type": "text", "content": {"text": msg}}
ts = str(int(time.time()))
s = (ts + "\n" + secret).encode("utf-8")
body["timestamp"] = ts
body["sign"] = base64.b64encode(hmac.new(s, digestmod=hashlib.sha256).digest()).decode()
print(json.dumps(body, ensure_ascii=False))
' "$1" "$FEISHU_SECRET")" || { log "ALERT FAIL feishu: sign error"; return 1; }
  else
    payload="$(printf '{"msg_type":"text","content":{"text":%s}}' "$(json_escape "$1")")"
  fi
  if ! resp="$(post_json "$FEISHU_WEBHOOK" "$payload")"; then
    log "ALERT FAIL feishu: curl error"; return 1
  fi
  if [[ "$resp" == 200* ]] && grep -Eq '"(code|StatusCode)"[[:space:]]*:[[:space:]]*0' <<<"$resp"; then
    log "ALERT sent feishu"; return 0
  fi
  log "ALERT FAIL feishu: unexpected response (webhook hidden)"; return 1
}

send_email() {
  [[ -n "$EMAIL_TO" ]] || return 0
  if ! command -v mail >/dev/null 2>&1; then
    log "ALERT SKIP email: 'mail' not installed (sudo apt-get install -y mailutils)"
    return 1
  fi
  if printf '%s\n' "$1" | mail -s "$2" "$EMAIL_TO" 2>>"$LOG_FILE"; then
    log "ALERT sent email"; return 0
  fi
  log "ALERT FAIL email"; return 1
}

send_all() {
  local message="$1" subject="$2" sent=0
  if [[ -z "$WECOM_WEBHOOK$FEISHU_WEBHOOK$EMAIL_TO" ]]; then
    log "ALERT NOT SENT: no channel configured in $CONFIG_FILE"
    return 1
  fi
  if [[ -n "$WECOM_WEBHOOK" ]]; then
    send_wecom "$message" && sent=$((sent + 1))
  fi
  if [[ -n "$FEISHU_WEBHOOK" ]]; then
    send_feishu "$message" && sent=$((sent + 1))
  fi
  if [[ -n "$EMAIL_TO" ]]; then
    send_email "$message" "$subject" && sent=$((sent + 1))
  fi
  (( sent > 0 )) || { log "ALERT FAIL: every configured channel failed"; return 1; }
  return 0
}

# ---------------------------------------------------------------------------
# Probe: HTTP 200 AND body contains "status":"ok". --noproxy '*' is critical:
# a machine-wide HTTP_PROXY would otherwise send 127.0.0.1 through the proxy.
# ---------------------------------------------------------------------------
probe() {
  local url="$1" raw code
  raw="$(curl -sS --noproxy '*' --max-time 5 --retry 1 \
        -w '\n%{http_code}' "$url" 2>/dev/null)" || {
    printf 'curl failed (%s)' "$url"; return 1;
  }
  code="${raw##*$'\n'}"
  raw="${raw%$'\n'*}"
  if [[ "$code" != "200" ]]; then
    printf 'HTTP %s (%s)' "$code" "$url"; return 1
  fi
  if ! grep -Fq '"status":"ok"' <<<"$raw"; then
    printf 'body missing "status":"ok" (%s)' "$url"; return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Self-test: verify the alert pipeline without waiting for a real outage.
# ---------------------------------------------------------------------------
if (( SEND_TEST )); then
  TEST_MSG="[VettedRoom] monitor self-test ${HOST} $(date '+%F %T') - alerting works, no real incident."
  log "sending self-test alert"
  if send_all "$TEST_MSG" "[VettedRoom] monitor self-test"; then
    printf 'Self-test dispatched. Check your bot/email inbox.\n'
  else
    printf 'Self-test could not be dispatched; check %s\n' "$CONFIG_FILE" >&2
  fi
  exit 0
fi

# ---------------------------------------------------------------------------
# Run probes
# ---------------------------------------------------------------------------
reasons=""
ok=1
if ! err="$(probe "$HEALTH_URL")"; then
  reasons="[health] ${err}; "
  ok=0
fi
if [[ "$CHECK_READY" == "1" ]]; then
  if ! err="$(probe "$READY_URL")"; then
    reasons+="[ready] ${err}; "
    ok=0
  fi
fi

if (( DRY_RUN )); then
  if (( ok )); then
    printf 'DRY-RUN PASS  health=%s ready=%s\n' "$HEALTH_URL" \
      "$([[ "$CHECK_READY" == 1 ]] && echo "$READY_URL" || echo disabled)"
  else
    printf 'DRY-RUN FAIL  %s\n' "$reasons"
  fi
  exit 0
fi

# ---------------------------------------------------------------------------
# State machine (survives every 5-min cron run)
# ---------------------------------------------------------------------------
fails=0; down=0; last_alert=0
if [[ -f "$STATE_FILE" ]]; then
  fails="$(sed -n 's/^fails=//p' "$STATE_FILE" | head -n1)"
  down="$(sed -n 's/^down=//p' "$STATE_FILE" | head -n1)"
  last_alert="$(sed -n 's/^last_alert=//p' "$STATE_FILE" | head -n1)"
fi
[[ "$fails" =~ ^[0-9]+$ ]]      || fails=0
[[ "$down" =~ ^[01]$ ]]         || down=0
[[ "$last_alert" =~ ^[0-9]+$ ]] || last_alert=0

save_state() {
  local tmp="$STATE_FILE.tmp.$$"
  printf 'fails=%s\ndown=%s\nlast_alert=%s\n' \
    "$fails" "$down" "$last_alert" > "$tmp" && mv -f "$tmp" "$STATE_FILE"
}

now="$(date +%s)"

if (( ok )); then
  if (( down )); then
    MSG="[VettedRoom] SERVICE RECOVERED
host : ${HOST}
time : $(date '+%F %T')
all probes are 200 OK (health + ready). No action required."
    log "RECOVERED - sending recovery notice"
    send_all "$MSG" "[VettedRoom] RECOVERED" || true
    down=0
  fi
  fails=0
  last_alert=0
  log "OK health + $([[ "$CHECK_READY" == 1 ]] && echo ready || echo 'ready(disabled)')"
else
  fails=$((fails + 1))
  log "FAIL #${fails}: ${reasons}"
  if (( fails >= FAIL_THRESHOLD )); then
    if (( ! down )); then
      MSG="[VettedRoom] SERVICE DOWN
host : ${HOST}
time : $(date '+%F %T')
consecutive failures : ${fails} (every 5 min)
checks : ${reasons}
first steps:
  systemctl status vettedroom
  journalctl -u vettedroom -n 100 --no-pager
  redis-cli ping
  curl -sS --noproxy '*' ${HEALTH_URL}
  curl -sS --noproxy '*' ${READY_URL}"
      log "ALERT down - dispatching"
      send_all "$MSG" "[VettedRoom] DOWN" || true
      down=1
      last_alert="$now"
    elif (( now - last_alert >= COOLDOWN_SEC )); then
      MSG="[VettedRoom] STILL DOWN (reminder)
host : ${HOST}
time : $(date '+%F %T')
consecutive failures : ${fails}
checks : ${reasons}"
      log "ALERT still-down reminder - dispatching"
      send_all "$MSG" "[VettedRoom] STILL DOWN" || true
      last_alert="$now"
    fi
  fi
fi

save_state
exit $(( ok ? 0 : 3 ))
