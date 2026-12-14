#!/usr/bin/env bash
# VettedRoom :: Dodo Live cutover
# ---------------------------------------------------------------------------
# Fail-closed, idempotent, auto-rollback switch from Dodo TEST to Dodo LIVE.
#
#   sudo ./scripts/dodo_live_cutover.sh                 # interactive cutover
#   sudo ./scripts/dodo_live_cutover.sh --dry-run       # preview only
#   sudo ./scripts/dodo_live_cutover.sh --verify-only   # read-only probe
#   sudo ./scripts/dodo_live_cutover.sh --rollback      # 30s back to Paddle
#   sudo ./scripts/dodo_live_cutover.sh --restore       # full override restore
#
# Non-interactive (no prompt, secrets never written to disk or the script):
#   sudo DODO_LIVE_API_KEY=dodo_live_xxx \
#        DODO_LIVE_PRODUCT_ID=pdt_xxx \
#        DODO_LIVE_WEBHOOK_SECRET=whsec_xxx \
#        ./scripts/dodo_live_cutover.sh
#
# Overridable for offline testing: VR_UNIT VR_OVERRIDE VR_BACKUP_DIR
#   VR_BASE_URL VR_PUBLIC_URL VR_SYSTEMCTL VR_CURL VR_PYTHON VR_WAIT_TRIES
# ---------------------------------------------------------------------------
set -Eeuo pipefail

UNIT="${VR_UNIT:-vettedroom}"
OVERRIDE="${VR_OVERRIDE:-/etc/systemd/system/${UNIT}.service.d/override.conf}"
BACKUP_DIR="${VR_BACKUP_DIR:-/var/backups/vettedroom/env}"
BASE_URL="${VR_BASE_URL:-http://127.0.0.1:8001}"
PUBLIC_URL="${VR_PUBLIC_URL:-https://thevettedroom.com}"
SYSTEMCTL_BIN="${VR_SYSTEMCTL:-systemctl}"
CURL_BIN="${VR_CURL:-curl}"
PYTHON_BIN="${VR_PYTHON:-python3}"
WAIT_TRIES="${VR_WAIT_TRIES:-30}"

MODE="apply"
case "${1:-}" in
  "")                ;;
  --dry-run)         MODE="dry-run"     ;;
  --verify-only)     MODE="verify-only" ;;
  --rollback)        MODE="rollback"    ;;
  --restore)         MODE="restore"     ;;
  -h|--help)         MODE="help"        ;;
  *) printf 'usage: %s [--dry-run|--verify-only|--rollback|--restore]\n' "$0" >&2; exit 2 ;;
esac

log() { printf '[cutover] %s\n' "$*"; }
die() { printf '[cutover] ERROR: %s\n' "$*" >&2; exit 1; }
mask() {
  local s="$1"
  local n="${#s}"
  if [ "$n" -le 12 ]; then
    printf '****(len=%s)' "$n"
  else
    printf '%s****(len=%s)' "${s:0:10}" "$n"
  fi
}

usage() {
  cat <<'TXT'
VettedRoom Dodo Live cutover

  (no flag)      Interactive cutover: backup -> rewrite 4 Dodo vars ->
                 daemon-reload + restart -> verify -> auto-rollback on failure
  --dry-run      Validate inputs and print the plan. Writes nothing.
  --verify-only  Read-only: print the live/paddle status of both config probes.
  --rollback     Fast rollback: set CHECKOUT_PROVIDER=paddle, keep Live secrets.
  --restore      Restore the most recent pre-cutover override.conf backup.

Secrets are read from DODO_LIVE_API_KEY / DODO_LIVE_PRODUCT_ID /
DODO_LIVE_WEBHOOK_SECRET or prompted with echo disabled. They are NEVER
written into this script, a log file, or a shell command line.
TXT
}

# --------------------------------------------------------------------------
# Credentials
# --------------------------------------------------------------------------
KEY="${DODO_LIVE_API_KEY:-}"
PRODUCT="${DODO_LIVE_PRODUCT_ID:-}"
SECRET="${DODO_LIVE_WEBHOOK_SECRET:-}"

collect_secrets() {
  if [ -z "$KEY" ]; then
    printf 'Dodo Live API Key (dodo_live_...): ' >&2
    read -rs KEY || die 'cannot read API key (set DODO_LIVE_API_KEY=... instead)'
    printf '\n' >&2
  fi
  if [ -z "$PRODUCT" ]; then
    printf 'Dodo Live Product ID (pdt_...): ' >&2
    read -rs PRODUCT || die 'cannot read Product ID (set DODO_LIVE_PRODUCT_ID=... instead)'
    printf '\n' >&2
  fi
  if [ -z "$SECRET" ]; then
    printf 'Dodo Live Webhook Secret (whsec_...): ' >&2
    read -rs SECRET || die 'cannot read Webhook Secret (set DODO_LIVE_WEBHOOK_SECRET=... instead)'
    printf '\n' >&2
  fi
}

validate_secrets() {
  local re_key='^dodo_live_[A-Za-z0-9_.-]{8,}$'
  local re_prod='^pdt_[A-Za-z0-9_-]{1,64}$'
  local re_sec='^[A-Za-z0-9_+/=-]{16,}$'
  [[ "$KEY" =~ $re_key ]]     || die 'DODO_API_KEY must start with dodo_live_ (a dodo_test_ key can never switch the cashier)'
  [[ "$PRODUCT" =~ $re_prod ]] || die 'DODO_PRODUCT_ID must be pdt_... from the LIVE dashboard (test/live product IDs are NOT interchangeable)'
  [[ "$SECRET" =~ $re_sec ]]   || die 'DODO_WEBHOOK_SECRET looks malformed (expect whsec_... from the LIVE webhook endpoint)'
}

# --------------------------------------------------------------------------
# Override rewrite (idempotent; preserves PADDLE_* and file owner/mode)
# --------------------------------------------------------------------------
# argv: $1 = comma-separated keys to drop, $2.. = lines to insert into [Service]
# Placeholders {KEY} {PRODUCT} {SECRET} are substituted inside python, so the
# secrets never appear in the shell command line / process argv.
rewrite_override() {
  local drop="$1"; shift
  CUT_KEY="$KEY" CUT_PRODUCT="$PRODUCT" CUT_SECRET="$SECRET" \
  "$PYTHON_BIN" - "$OVERRIDE" "$drop" "$@" <<'PY'
import os, re, stat, sys

path = sys.argv[1]
keys = [k for k in sys.argv[2].split(",") if k]
add_lines = sys.argv[3:]
key = os.environ.get("CUT_KEY", "")
product = os.environ.get("CUT_PRODUCT", "")
secret = os.environ.get("CUT_SECRET", "")

with open(path, "r", encoding="utf-8") as fh:
    lines = fh.read().splitlines()

drop_re = re.compile(r"^\s*Environment\s*=\s*\"?(" + "|".join(map(re.escape, keys)) + r")\s*=")
paddle_re = re.compile(r"PADDLE_(API_KEY|PRICE_ID|CLIENT_SIDE_TOKEN|WEBHOOK_SECRET)\s*=")

paddle_before = sum(1 for ln in lines if paddle_re.search(ln))
kept = [ln for ln in lines if not drop_re.match(ln)]
paddle_after = sum(1 for ln in kept if paddle_re.search(ln))
if paddle_after < paddle_before:
    sys.stderr.write("REFUSING: PADDLE_* lines would be lost (rollback capability must survive)\n")
    sys.exit(3)

svc = next((i for i, ln in enumerate(kept) if ln.strip().lower() == "[service]"), None)
if svc is None:
    kept += ["", "[Service]"]
    svc = len(kept) - 1
    end = len(kept)
else:
    end = next((i for i in range(svc + 1, len(kept)) if kept[i].lstrip().startswith("[")), len(kept))

block = [
    ln.replace("{KEY}", key).replace("{PRODUCT}", product).replace("{SECRET}", secret)
    for ln in add_lines
]
kept[end:end] = block

st = os.stat(path)
tmp = path + ".cutover.tmp"
with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(kept) + "\n")
os.chmod(tmp, stat.S_IMODE(st.st_mode))
try:
    os.chown(tmp, st.st_uid, st.st_gid)  # keep root:root, same discipline as .env
except (AttributeError, OSError, NotImplementedError):
    pass
os.replace(tmp, path)
print("override rewritten: %d line(s) inserted into [Service]; PADDLE_* preserved" % len(block))
PY
}

# Pass "mark" to record this backup as THE pre-cutover state for --restore.
# The PID suffix prevents two backups within the same second from colliding.
backup_override() {
  mkdir -p "$BACKUP_DIR" || die "cannot create backup dir $BACKUP_DIR"
  chmod 700 "$BACKUP_DIR" 2>/dev/null || true   # no-op on non-POSIX filesystems
  local ts bak
  ts="$(date +%Y%m%d%H%M%S)"
  bak="$BACKUP_DIR/${UNIT}-${ts}-$$.override.conf"
  cp "$OVERRIDE" "$bak" || die "backup failed"
  chmod 600 "$bak" 2>/dev/null || true         # plaintext secrets: 0600 on Linux
  if [ "${1:-}" = "mark" ]; then
    printf '%s' "$bak" > "$BACKUP_DIR/LATEST"
  fi
  printf '%s' "$bak"
}

latest_backup() {
  local f=""
  if [ -f "$BACKUP_DIR/LATEST" ]; then
    f="$(cat "$BACKUP_DIR/LATEST")"
    [ -f "$f" ] || f=""
  fi
  if [ -z "$f" ]; then
    f="$(ls -1t "$BACKUP_DIR"/*.override.conf 2>/dev/null | head -1 || true)"
  fi
  [ -n "$f" ] || die "no override backup found in $BACKUP_DIR"
  printf '%s' "$f"
}

restore_file() {
  cp "$1" "$OVERRIDE" || die "restore failed"
  chmod 600 "$OVERRIDE" 2>/dev/null || true
}

# --------------------------------------------------------------------------
# Probes
# --------------------------------------------------------------------------
fetch() { "$CURL_BIN" -fsS --max-time 8 "$1"; }

probe_json() {
  BILLING_JSON="$(fetch "$BASE_URL/api/v1/billing/config")" || return 1
  DODO_JSON="$(fetch "$BASE_URL/api/v1/dodo/config")" || return 1
  return 0
}

show_status() {
  "$PYTHON_BIN" - "$BILLING_JSON" "$DODO_JSON" "$PUBLIC_URL" <<'PY'
import json, sys
b = json.loads(sys.argv[1]); d = json.loads(sys.argv[2]); pub = sys.argv[3]
fields = [
    ("billing.checkout_provider", b.get("checkout_provider")),
    ("billing.dodo_live_ready",   b.get("dodo_live_ready")),
    ("billing.checkout_enabled",  b.get("checkout_enabled")),
    ("billing.provider",          b.get("provider")),
    ("dodo.enabled",              d.get("enabled")),
    ("dodo.mode",                 d.get("mode")),
    ("dodo.key_kind",             d.get("key_kind")),
    ("dodo.webhook_configured",   d.get("webhook_configured")),
    ("dodo.webhook_secret_source", d.get("webhook_secret_source")),
    ("dodo.grant_tier_enabled",   d.get("grant_tier_enabled")),
]
for k, v in fields:
    print("  %-32s %s" % (k, json.dumps(v)))
live = (b.get("checkout_provider") == "dodo" and b.get("dodo_live_ready") is True
        and d.get("mode") == "live" and d.get("enabled") is True)
print("  VERDICT: %s" % ("LIVE CASHIER ACTIVE" if live else "NOT LIVE (cashier still on Paddle)"))
print("  Public re-check: curl -sS %s/api/v1/billing/config" % pub)
sys.exit(0 if live else 1)
PY
}

assert_live() {
  "$PYTHON_BIN" - "$BILLING_JSON" "$DODO_JSON" <<'PY'
import json, sys
b = json.loads(sys.argv[1]); d = json.loads(sys.argv[2])
checks = [
    ("billing.checkout_provider == dodo",        b.get("checkout_provider") == "dodo"),
    ("billing.dodo_live_ready == true",          b.get("dodo_live_ready") is True),
    ("billing.checkout_enabled == true",         b.get("checkout_enabled") is True),
    ("billing.provider == paddle (baseline)",    b.get("provider") == "paddle"),
    ("dodo.enabled == true",                     d.get("enabled") is True),
    ("dodo.mode == live",                        d.get("mode") == "live"),
    ("dodo.key_kind == live",                    d.get("key_kind") == "live"),
    ("dodo.webhook_configured == true",          d.get("webhook_configured") is True),
    ("dodo.webhook_secret_source != none",       d.get("webhook_secret_source") not in (None, "", "none")),
    ("dodo.grant_tier_enabled == false",         d.get("grant_tier_enabled") is False),
]
for name, ok in checks:
    print("  %s %s" % ("[OK]  " if ok else "[FAIL]", name))
bad = [n for n, ok in checks if not ok]
if bad:
    print("  RESULT: FAILED (%d check(s))" % len(bad))
    sys.exit(1)
print("  RESULT: LIVE CASHIER VERIFIED")
PY
}

wait_ready() {
  local i
  for ((i = 1; i <= WAIT_TRIES; i++)); do
    if fetch "$BASE_URL/health/ready" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}

restart_unit() {
  log "systemctl daemon-reload"
  "$SYSTEMCTL_BIN" daemon-reload
  log "systemctl restart $UNIT"
  "$SYSTEMCTL_BIN" restart "$UNIT"
}

rollback_to_backup() {
  local bak="$1"
  log "restoring pre-cutover override: $bak"
  restore_file "$bak"
  "$SYSTEMCTL_BIN" daemon-reload
  "$SYSTEMCTL_BIN" restart "$UNIT"
}

# --------------------------------------------------------------------------
# Modes
# --------------------------------------------------------------------------
case "$MODE" in
  help)
    usage
    exit 0
    ;;

  verify-only)
    probe_json || die "cannot read config probes from $BASE_URL"
    log "Current status (read-only, nothing changed):"
    if show_status; then
      log "STATUS: LIVE"
    else
      log "STATUS: NOT LIVE - the cutover has not taken effect yet"
      exit 1
    fi
    ;;

  dry-run)
    collect_secrets
    validate_secrets
    log "DRY RUN - no file is written, no service is restarted."
    log "  unit           : $UNIT"
    log "  override       : $OVERRIDE"
    log "  backup dir     : $BACKUP_DIR"
    log "  probe base     : $BASE_URL"
    log "  DODO_API_KEY          = $(mask "$KEY")"
    log "  DODO_PRODUCT_ID       = $(mask "$PRODUCT")"
    log "  DODO_WEBHOOK_SECRET   = $(mask "$SECRET")"
    log "  DODO_ENVIRONMENT      = live   <-- 4th variable, do not forget it"
    log "  CHECKOUT_PROVIDER     = auto (default, no 5th switch needed)"
    log "  PADDLE_* lines        = preserved for instant rollback"
    log "Would then: backup -> rewrite -> daemon-reload + restart -> verify (auto-rollback on failure)."
    ;;

  rollback)
    [ -w "$OVERRIDE" ] || die "$OVERRIDE is not writable; run this script with sudo"
    local_bak="$(backup_override)"
    log "Fast rollback: CHECKOUT_PROVIDER=paddle (Live credentials stay in place)."
    log "backup: $local_bak"
    rewrite_override "CHECKOUT_PROVIDER" \
      "Environment=CHECKOUT_PROVIDER=paddle" \
      "# Fast rollback: Dodo Live credentials remain; cashier returns to Paddle."
    restart_unit
    wait_ready || die "service did not become ready after rollback"
    probe_json || die "config probes unavailable after rollback"
    log "Post-rollback status:"
    show_status || true
    log "ROLLBACK DONE. /billing is back on Paddle Live."
    ;;

  restore)
    [ -w "$OVERRIDE" ] || die "$OVERRIDE is not writable; run this script with sudo"
    local_bak="$(latest_backup)"
    log "Full restore from: $local_bak"
    restore_file "$local_bak"
    restart_unit
    wait_ready || die "service did not become ready after restore"
    probe_json || die "config probes unavailable after restore"
    log "Post-restore status:"
    show_status || true
    log "RESTORE DONE."
    ;;

  apply)
    collect_secrets
    validate_secrets
    [ -w "$OVERRIDE" ] || die "$OVERRIDE is not writable; run this script with sudo"

    BAK="$(backup_override mark)"
    log "backup saved: $BAK (mode 600, plaintext secrets - do not commit or share)"
    log "Rewriting the 4 Dodo variables (PADDLE_* untouched)..."
    rewrite_override \
      "DODO_API_KEY,DODO_PRODUCT_ID,DODO_WEBHOOK_SECRET,DODO_ENVIRONMENT,CHECKOUT_PROVIDER" \
      "Environment=DODO_API_KEY={KEY}" \
      "Environment=DODO_PRODUCT_ID={PRODUCT}" \
      "Environment=DODO_WEBHOOK_SECRET={SECRET}" \
      "Environment=DODO_ENVIRONMENT=live" \
      "# CHECKOUT_PROVIDER=auto (default). Set to paddle for instant rollback."

    restart_unit

    if ! wait_ready; then
      rollback_to_backup "$BAK"
      die "service not ready after restart - CUTOVER ROLLED BACK"
    fi
    if ! probe_json; then
      rollback_to_backup "$BAK"
      die "config probes unavailable - CUTOVER ROLLED BACK"
    fi

    log "Verifying the live cashier:"
    if ! assert_live; then
      rollback_to_backup "$BAK"
      die "verification failed - CUTOVER ROLLED BACK to the pre-cutover override"
    fi

    log "DONE. The /billing primary button now opens the Dodo LIVE hosted cashier."
    log "Public re-check: curl -sS $PUBLIC_URL/api/v1/billing/config"
    log "Rollback any time: sudo $0 --rollback"
    ;;
esac
