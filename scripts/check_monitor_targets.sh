#!/usr/bin/env bash
# Pre-flight check for every URL we will register in UptimeRobot.
# Usage: bash scripts/check_monitor_targets.sh [https://thevettedroom.com]
# No secrets, no tokens, no POST bodies. Read-only GETs only.
set -uo pipefail

BASE="${1:-https://thevettedroom.com}"
fail=0

check() {
  local name="$1" path="$2" keyword="${3:-}"
  local body code
  if ! body="$(curl -sS -L --max-time 10 -w '\n%{http_code}' "${BASE}${path}" 2>/dev/null)"; then
    echo "FAIL ${name}: curl error"
    fail=1
    return
  fi
  code="${body##*$'\n'}"
  body="${body%$'\n'*}"
  if [ "${code}" != "200" ]; then
    echo "FAIL ${name}: HTTP ${code}"
    fail=1
    return
  fi
  if [ -n "${keyword}" ] && ! grep -Fq -- "${keyword}" <<<"${body}"; then
    echo "FAIL ${name}: missing keyword ${keyword}"
    fail=1
    return
  fi
  echo "PASS ${name}"
}

check "landing"          "/"                          "VERIFICATION-BASED PRIVATE NETWORK"
check "pricing"          "/pricing"                   '$299/year'
check "health"           "/health"                    '"status":"ok"'
check "ready"            "/health/ready"              '"status":"ok"'
check "billing-webhook"  "/api/v1/billing/config"     '"webhook_configured":true'
check "billing-live"     "/api/v1/billing/config"     '"sandbox":false'
check "billing-overlay"  "/api/v1/billing/config"     '"paddle_js_ready":true'
check "status-list"      "/status/1"                  ""

if [ "${fail}" -ne 0 ]; then
  echo "One or more monitor targets are not healthy. Fix before adding alerts."
  exit 1
fi
echo "All monitor targets healthy."
