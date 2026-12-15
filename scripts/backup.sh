#!/usr/bin/env bash
# =============================================================================
#  Vetted Room — nightly database backup
# =============================================================================
#  What it does
#    1. Reads DATABASE_URL from the app's .env and picks the right dump method:
#         postgresql+asyncpg://...  ->  pg_dump --format=custom
#         sqlite+aiosqlite:///...   ->  sqlite3 ".backup" (online, consistent)
#    2. Verifies the dump before it counts as a success
#         pg_restore --list / PRAGMA integrity_check
#    3. Archives .env separately — it holds KEK, and without KEK every issued
#       credential and every encrypted private key is unrecoverable. A database
#       dump alone is NOT a restorable backup.
#    4. Prunes anything older than RETENTION_DAYS (default 14)
#    5. Optionally copies offsite via rclone
#
#  Usage
#      sudo /opt/vettedroom/scripts/backup.sh              # normal run
#      sudo /opt/vettedroom/scripts/backup.sh --dry-run    # show what it would do
#
#  Exit codes
#      0 ok · 1 configuration error · 2 dump failed · 3 verification failed
#
#  Restore (see DEPLOY_mobile_zk_backup_1208.md for the full runbook)
#      /usr/lib/postgresql/15/bin/pg_restore --clean --if-exists --no-owner -d "$PG_URL" db-YYYYmmdd-HHMMSS.dump
#      gunzip -c db-YYYYmmdd-HHMMSS.dump.gz > vettedroom.db
# =============================================================================

set -Eeuo pipefail
umask 077

APP_DIR="${VR_APP_DIR:-/opt/vettedroom}"
BACKUP_ROOT="${VR_BACKUP_DIR:-/var/backups/vettedroom}"
RETENTION_DAYS="${VR_RETENTION_DAYS:-14}"
ENV_KEEP="${VR_ENV_KEEP:-10}"
LOG_FILE="${VR_LOG_FILE:-/var/log/vettedroom/backup.log}"
RCLONE_REMOTE="${VR_RCLONE_REMOTE:-}"
# PostgreSQL 15 client binaries (installed from PGDG postgresql-client-15).
# Absolute paths matter: the distro default client on PATH may be an older
# version and produce a dump that cannot be restored cleanly on PG 15.
PG_DUMP_BIN="${VR_PG_DUMP_BIN:-/usr/lib/postgresql/15/bin/pg_dump}"
PG_RESTORE_BIN="${VR_PG_RESTORE_BIN:-/usr/lib/postgresql/15/bin/pg_restore}"
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 1 ;;
  esac
done

STAMP="$(date +%Y%m%d-%H%M%S)"
DB_DIR="$BACKUP_ROOT/db"
ENV_DIR="$BACKUP_ROOT/env"

mkdir -p "$DB_DIR" "$ENV_DIR" "$(dirname "$LOG_FILE")"

log() {
  printf '%s  %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE" >&2
}
die() {
  log "FATAL: $1"
  exit "${2:-1}"
}

# Single instance: a slow dump must never overlap the next run.
if command -v flock >/dev/null 2>&1; then
  exec 9>"$BACKUP_ROOT/.lock"
  if ! flock -n 9; then
    log "another backup is still running; exiting"
    exit 0
  fi
fi

log "=== backup start (host=$(hostname) dry_run=$DRY_RUN) ==="

# ---------------------------------------------------------------------------
# 1. Read configuration
# ---------------------------------------------------------------------------
[[ -f "$APP_DIR/.env" ]] || die "missing $APP_DIR/.env" 1

DATABASE_URL="$(grep -E '^[[:space:]]*DATABASE_URL=' "$APP_DIR/.env" | head -n1 \
  | cut -d= -f2- | tr -d '\r' | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")"
[[ -n "$DATABASE_URL" ]] || die "DATABASE_URL is empty in $APP_DIR/.env" 1

case "$DATABASE_URL" in
  postgresql*|postgres*)
    ENGINE="postgres"
    PG_URL="$(printf '%s' "$DATABASE_URL" | sed -E 's#^postgres(ql)?\+[A-Za-z0-9_]+://#postgresql://#')"
    ;;
  sqlite*)
    ENGINE="sqlite"
    DB_PATH="${DATABASE_URL#*:///}"
    [[ "$DB_PATH" = /* ]] || DB_PATH="$APP_DIR/${DB_PATH#./}"
    [[ -f "$DB_PATH" ]] || die "sqlite database not found: $DB_PATH" 1
    ;;
  *)
    die "unsupported DATABASE_URL scheme: ${DATABASE_URL%%://*}" 1
    ;;
esac

log "engine=$ENGINE app_dir=$APP_DIR"

# ---------------------------------------------------------------------------
# 2. Dump
# ---------------------------------------------------------------------------
DUMP_NAME="db-$STAMP"
DUMP_PATH="$DB_DIR/$DUMP_NAME"
STATUS=0

backup_postgres() {
  local out="$DUMP_PATH.dump"
  if (( DRY_RUN )); then
    log "[dry-run] $PG_DUMP_BIN --format=custom -Z 6 -> $out"
    echo "$out"
    return 0
  fi
  [[ -x "$PG_DUMP_BIN" ]] || die "pg_dump not found at $PG_DUMP_BIN (install postgresql-client-15)" 2
  [[ -x "$PG_RESTORE_BIN" ]] || die "pg_restore not found at $PG_RESTORE_BIN (install postgresql-client-15)" 2
  log "$("$PG_DUMP_BIN" --version)"
  if ! "$PG_DUMP_BIN" --no-owner --no-privileges --format=custom -Z 6 \
        --file="$out" --dbname="$PG_URL" 2>>"$LOG_FILE"; then
    log "pg_dump failed"
    exit 2
  fi
  [[ -s "$out" ]] || die "pg_dump produced an empty file" 2

  # A dump that cannot even be listed is corrupt. Cheap and catches truncation.
  if ! "$PG_RESTORE_BIN" --list "$out" >/dev/null 2>>"$LOG_FILE"; then
    log "pg_restore --list rejected the dump (corrupt or truncated)"
    exit 3
  fi
  echo "$out"
}

backup_sqlite() {
  local raw="$DUMP_PATH.db"
  local out="$raw.gz"
  if (( DRY_RUN )); then
    log "[dry-run] sqlite3 .backup + integrity_check -> $out"
    echo "$out"
    return 0
  fi
  command -v sqlite3 >/dev/null 2>&1 || die "sqlite3 not installed (apt-get install -y sqlite3)" 2
  # .backup uses the online backup API: consistent even while uvicorn is writing
  # (which a plain cp of the .db file is not, when WAL is enabled).
  if ! sqlite3 "$DB_PATH" ".timeout 10000" ".backup '$raw'" 2>>"$LOG_FILE"; then
    log "sqlite .backup failed"
    exit 2
  fi
  [[ -s "$raw" ]] || die "sqlite backup produced an empty file" 2

  local check
  check="$(sqlite3 "$raw" 'PRAGMA integrity_check;' 2>>"$LOG_FILE" | head -n1)"
  if [[ "$check" != "ok" ]]; then
    log "PRAGMA integrity_check returned: $check"
    exit 3
  fi
  gzip -9 -f "$raw"
  echo "$out"
}

if [[ "$ENGINE" == "postgres" ]]; then
  ARTIFACT="$(backup_postgres)"
else
  ARTIFACT="$(backup_sqlite)"
fi

if (( ! DRY_RUN )); then
  SIZE_H="$(du -h "$ARTIFACT" | cut -f1)"
  log "dump ok: $(basename "$ARTIFACT") ($SIZE_H)"
  ( cd "$(dirname "$ARTIFACT")" && sha256sum "$(basename "$ARTIFACT")" ) >> "$DB_DIR/SHA256SUMS"
fi

# ---------------------------------------------------------------------------
# 3. .env (contains KEK — the dump is useless without it)
# ---------------------------------------------------------------------------
ENV_OUT="$ENV_DIR/vettedroom-$STAMP.env"
if (( DRY_RUN )); then
  log "[dry-run] copy .env -> $ENV_OUT (mode 600)"
else
  install -m 600 "$APP_DIR/.env" "$ENV_OUT"
  log "env snapshot: $(basename "$ENV_OUT")"
  ls -1t "$ENV_DIR"/vettedroom-*.env 2>/dev/null | tail -n +$((ENV_KEEP + 1)) \
    | while read -r old; do rm -f "$old"; log "pruned env $(basename "$old")"; done || true
fi

# ---------------------------------------------------------------------------
# 4. Prune
# ---------------------------------------------------------------------------
if (( DRY_RUN )); then
  log "[dry-run] would prune dumps older than ${RETENTION_DAYS}d"
else
  PRUNED="$(find "$DB_DIR" -maxdepth 1 -type f \( -name 'db-*.dump' -o -name 'db-*.db.gz' \) \
    -mtime +"$RETENTION_DAYS" -print -delete | wc -l | tr -d ' ')"
  log "pruned $PRUNED dump(s) older than ${RETENTION_DAYS}d"
fi

# ---------------------------------------------------------------------------
# 5. Offsite copy (optional)
# ---------------------------------------------------------------------------
if [[ -n "$RCLONE_REMOTE" ]]; then
  if command -v rclone >/dev/null 2>&1; then
    if (( DRY_RUN )); then
      log "[dry-run] rclone copy -> $RCLONE_REMOTE/$(date +%Y/%m)/"
    else
      if rclone copy "$ARTIFACT" "$RCLONE_REMOTE/$(date +%Y/%m)/" --no-traverse 2>>"$LOG_FILE"; then
        log "offsite copy ok: $RCLONE_REMOTE"
      else
        log "WARN offsite copy failed (local backup is still valid)"
        STATUS=4
      fi
    fi
  else
    log "WARN VR_RCLONE_REMOTE is set but rclone is not installed"
  fi
else
  log "offsite copy skipped (set VR_RCLONE_REMOTE to enable)"
fi

FREE="$(df -h "$BACKUP_ROOT" | awk 'NR==2 {print $4}')"
log "disk free on $BACKUP_ROOT: $FREE"
log "=== backup done (status=$STATUS) ==="
exit "$STATUS"
