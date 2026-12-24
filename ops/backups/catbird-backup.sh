#!/usr/bin/env bash
# Encrypted, off-server backups for the PostgreSQL databases on one Catbird host.
#
# For every database in the local PostgreSQL cluster (or the list in
# BACKUP_DATABASES) this writes a pg_dump custom-format archive to a private
# staging directory, checks it, and stores it in a restic repository. restic
# encrypts everything client side, compresses it and de-duplicates it against
# earlier days, so only changed data is uploaded. The cluster's roles and
# grants are stored too (pg_dumpall --globals-only, no role passwords).
#
# Optionally (BACKUP_JOURNAL_DIR set) it also takes a consistent copy of the
# mls-ds recovery-share erasure journal (the base file and its segments only,
# never other files in that directory, such as the KEK) into a SECOND restic repository with
# its own password, as docs/recovery-shares.md in mls-ds requires.
#
# Optionally (BACKUP_SQLITE_DIRS set) it also stores service directories that
# hold SQLite databases: each database is copied with SQLite's online backup
# API, so the service keeps running, and the other files are stored as they are.
#
# Then it applies the retention policy and prunes. See README.md.
#
# Usage: catbird-backup.sh [backup|files|sqlite|prune|check|verify]
#   backup  dump, upload extra dirs, and apply retention (default; what the timer runs)
#   files   upload BACKUP_EXTRA_DIRS only (no Postgres dump or prune)
#   sqlite  copy and upload BACKUP_SQLITE_DIRS only (no Postgres dump or prune)
#   journal copy and upload the recovery-share journal only (stops and starts
#           BACKUP_JOURNAL_STOP_UNIT for a few seconds; no prune)
#   prune   apply retention only
#   check   restic integrity check of a sample of the repository data
#   verify  restore the newest dump of every database into a scratch database,
#           compare table counts, then drop the scratch database; then restore
#           and check every SQLite database of BACKUP_SQLITE_DIRS
#   verify-sqlite  only the SQLite half of verify
#
# Configuration comes from the environment (the systemd unit loads
# /etc/catbird-backup/backup.env). Every variable is documented in
# backup.env.example.

set -Eeuo pipefail
umask 077

readonly SCRIPT_NAME="catbird-backup"
MODE="${1:-backup}"

log() { printf '%s %s: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SCRIPT_NAME" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# ---- configuration -------------------------------------------------------

: "${RESTIC_REPOSITORY:?set RESTIC_REPOSITORY (see backup.env.example)}"
if [[ -z "${RESTIC_PASSWORD:-}" && -z "${RESTIC_PASSWORD_FILE:-}" ]]; then
  die "set RESTIC_PASSWORD_FILE (or RESTIC_PASSWORD)"
fi

BACKUP_HOST_TAG="${BACKUP_HOST_TAG:-$(hostname -s)}"
BACKUP_STAGING_DIR="${BACKUP_STAGING_DIR:-/var/lib/catbird-backup/staging}"
# Space-separated list. Empty means every non-template database except "postgres".
BACKUP_DATABASES="${BACKUP_DATABASES:-}"
# Space-separated databases to leave out of automatic discovery.
BACKUP_EXCLUDE_DATABASES="${BACKUP_EXCLUDE_DATABASES:-}"
# How to reach PostgreSQL. The default runs the client tools as the local
# "postgres" OS user over the Unix socket (peer authentication), which is how a
# Debian/Ubuntu postgresql package is set up. For PostgreSQL in Docker set e.g.
#   BACKUP_PG_EXEC="docker exec -i -u postgres catbird-postgres"
BACKUP_PG_EXEC="${BACKUP_PG_EXEC:-runuser -u postgres --}"

KEEP_DAILY="${BACKUP_KEEP_DAILY:-7}"
KEEP_WEEKLY="${BACKUP_KEEP_WEEKLY:-4}"
KEEP_MONTHLY="${BACKUP_KEEP_MONTHLY:-0}"

# Optional mls-ds recovery-share erasure journal (see README.md).
BACKUP_JOURNAL_DIR="${BACKUP_JOURNAL_DIR:-}"
BACKUP_JOURNAL_STOP_UNIT="${BACKUP_JOURNAL_STOP_UNIT:-}"
# The base journal file (LABYRINTH_RECOVERY_SHARE_TOMBSTONE_FILE) in that
# directory. Only it and its `<base>.segment.<UUID>` files are copied.
BACKUP_JOURNAL_FILE="${BACKUP_JOURNAL_FILE:-recovery-share-tombstones.journal}"
JOURNAL_RESTIC_REPOSITORY="${JOURNAL_RESTIC_REPOSITORY:-}"
JOURNAL_RESTIC_PASSWORD_FILE="${JOURNAL_RESTIC_PASSWORD_FILE:-}"

# Optional space-separated host directories to back up into the primary restic
# repository under tag `catbird-files` (and `dir:<slug>`), separate from DB dumps.
BACKUP_EXTRA_DIRS="${BACKUP_EXTRA_DIRS:-}"

# Optional space-separated service directories that hold SQLite databases, stored
# under tag `catbird-sqlite` (and `dir:<slug>`). BACKUP_EXTRA_DIRS is not safe for
# those: it would copy a database file while the service is writing to it.
BACKUP_SQLITE_DIRS="${BACKUP_SQLITE_DIRS:-}"
# Space-separated shell patterns for files that must not be uploaded, such as
# keys. A pattern without a slash matches a file or directory name at any depth.
BACKUP_SQLITE_EXCLUDE="${BACKUP_SQLITE_EXCLUDE:-}"
# Refuse the staged copies if they would leave less free disk than this.
BACKUP_MIN_FREE_GIB="${BACKUP_MIN_FREE_GIB:-20}"

# Optional dead-man's-switch URL (for example a healthchecks.io check). The
# script pings URL/start, URL on success and URL/fail on failure.
BACKUP_HEALTHCHECK_URL="${BACKUP_HEALTHCHECK_URL:-}"

read -r -a PG_EXEC <<<"$BACKUP_PG_EXEC"

# Set to 0 by any journal step that fails; checked at the end of a backup.
JOURNAL_OK=1

ping_health() {
  [[ -n "$BACKUP_HEALTHCHECK_URL" ]] || return 0
  curl -fsS -m 10 --retry 3 -o /dev/null "${BACKUP_HEALTHCHECK_URL}${1:-}" || log "healthcheck ping failed (ignored)"
}

on_error() {
  local status=$?
  log "failed (exit $status) at line ${BASH_LINENO[0]}"
  ping_health /fail
  exit "$status"
}
trap on_error ERR

cleanup() { rm -rf -- "${STAGING_RUN:-}"; }
trap cleanup EXIT

require() { command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"; }

pg() { "${PG_EXEC[@]}" "$@"; }

psql_value() {
  # $1 database, $2 SQL. Prints the single unaligned result.
  pg psql -X -v ON_ERROR_STOP=1 -At -d "$1" -c "$2"
}

list_databases() {
  if [[ -n "$BACKUP_DATABASES" ]]; then
    tr ' ' '\n' <<<"$BACKUP_DATABASES" | sed '/^$/d'
    return
  fi
  local db skip excluded
  while IFS= read -r db; do
    skip=0
    for excluded in $BACKUP_EXCLUDE_DATABASES; do
      [[ "$db" == "$excluded" ]] && skip=1
    done
    # Scratch databases made by `verify` are never backed up.
    [[ "$db" == restore_check_* ]] && skip=1
    (( skip )) || printf '%s\n' "$db"
  done < <(psql_value postgres \
    "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate AND datname <> 'postgres' ORDER BY datname")
}

restic_db() { restic "$@"; }

restic_journal() {
  # Separate repository and password: the journal must be readable by fewer
  # people than the database dumps (mls-ds docs/recovery-shares.md).
  env -u RESTIC_PASSWORD \
    RESTIC_REPOSITORY="$JOURNAL_RESTIC_REPOSITORY" \
    RESTIC_PASSWORD_FILE="$JOURNAL_RESTIC_PASSWORD_FILE" \
    restic "$@"
}

# ---- backup ---------------------------------------------------------------

dump_database() {
  local db="$1" out="$STAGING_RUN/$1.dump"
  log "dumping $db"
  # -Fc: custom format, restorable with pg_restore (selective, parallel).
  # -Z0: no compression here; restic compresses and can then de-duplicate
  #      unchanged table data between days.
  pg pg_dump -Fc -Z0 --no-password -d "$db" >"$out"
  # A dump that pg_restore cannot list is not a backup. Only a complete,
  # readable file is handed to restic, so a failed dump never becomes a
  # snapshot.
  local tables
  tables="$(pg pg_restore --list <"$out" | grep -c ' TABLE DATA ' || true)"
  pg pg_restore --list <"$out" >/dev/null || die "pg_restore cannot read the dump of $db"
  log "$db: $(du -h "$out" | cut -f1) uncompressed, $tables tables with data"
  # --stdin-filename gives every snapshot of this database the same path
  # (/<db>.dump), which is what restore and verify ask for.
  restic_db backup --quiet \
    --host "$BACKUP_HOST_TAG" \
    --tag catbird-db --tag "db:$db" \
    --stdin --stdin-filename "$db.dump" <"$out"
  rm -f -- "$out"
}

dump_globals() {
  local out="$STAGING_RUN/globals.sql"
  log "dumping roles and grants"
  # --no-role-passwords: password hashes stay out of backups; set them again
  # from the secret store (Doppler) after a restore.
  pg pg_dumpall --globals-only --no-role-passwords >"$out"
  [[ -s "$out" ]] || die "globals dump is empty"
  restic_db backup --quiet --host "$BACKUP_HOST_TAG" --tag catbird-db --tag globals \
    --stdin --stdin-filename globals.sql <"$out"
  rm -f -- "$out"
}

# Prints, one per line, the journal files in BACKUP_JOURNAL_DIR: the base file
# and its segments, named `<base>.segment.<UUID>` as mls-ds
# server/docs/recovery-shares.md documents. Only these names are ever listed, so
# anything else in the directory (the recovery-share KEK, or a secret added
# later) is never copied. Fails if the base file is missing.
journal_files() {
  local dir="$1" base="$2" path name
  local uuid='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
  [[ -f "$dir/$base" && ! -L "$dir/$base" ]] || { log "journal file $dir/$base is missing"; return 1; }
  printf '%s\n' "$dir/$base"
  for path in "$dir/$base".segment.*; do
    [[ -e "$path" ]] || continue
    name="${path##*/}"
    [[ "$name" =~ ^"$base"\.segment\.${uuid}$ && -f "$path" && ! -L "$path" ]] || continue
    printf '%s\n' "$path"
  done
}

# Runs inside `if`, where `set -e` is off: every step checks for itself, and a
# failure returns 1 instead of ending the run, so the other stores still run.
backup_journal() {
  [[ -n "$JOURNAL_RESTIC_REPOSITORY" && -n "$JOURNAL_RESTIC_PASSWORD_FILE" ]] \
    || { log "BACKUP_JOURNAL_DIR is set but JOURNAL_RESTIC_REPOSITORY / JOURNAL_RESTIC_PASSWORD_FILE are not"; return 1; }
  [[ -n "$BACKUP_JOURNAL_STOP_UNIT" ]] \
    || { log "BACKUP_JOURNAL_STOP_UNIT must name the mls-ds unit: the journal is copied with its writer stopped"; return 1; }
  [[ -d "$BACKUP_JOURNAL_DIR" ]] || { log "journal directory $BACKUP_JOURNAL_DIR does not exist"; return 1; }

  # A fixed path, so every snapshot restores to the same place.
  local copy="$BACKUP_STAGING_DIR/recovery-journal" was_active=0 copied=0 restarted=1 count=0 file
  local -a files=()
  rm -rf -- "$copy"
  mkdir -p -- "$copy" || return 1
  chmod 0700 -- "$copy" || return 1

  # Only a running writer is stopped and started again: a service that someone
  # stopped on purpose stays stopped, and its journal is already at rest.
  if systemctl is-active --quiet "$BACKUP_JOURNAL_STOP_UNIT"; then
    was_active=1
    log "stopping $BACKUP_JOURNAL_STOP_UNIT for a consistent journal copy"
    if ! systemctl stop "$BACKUP_JOURNAL_STOP_UNIT"; then
      log "could not stop $BACKUP_JOURNAL_STOP_UNIT; journal not copied"
      systemctl start "$BACKUP_JOURNAL_STOP_UNIT" || log "ERROR: $BACKUP_JOURNAL_STOP_UNIT did not start again"
      rm -rf -- "$copy"
      return 1
    fi
  else
    log "$BACKUP_JOURNAL_STOP_UNIT is not running; copying its journal without stopping it"
  fi
  # Copy, then start the service again whatever happened to the copy.
  if mapfile -t files < <(journal_files "$BACKUP_JOURNAL_DIR" "$BACKUP_JOURNAL_FILE") \
    && (( ${#files[@]} > 0 )) && [[ "${files[0]}" == "$BACKUP_JOURNAL_DIR/$BACKUP_JOURNAL_FILE" ]]; then
    copied=1
    for file in "${files[@]}"; do
      if cp -p -- "$file" "$copy/"; then count=$((count + 1)); else copied=0; fi
    done
  fi
  if (( was_active )); then
    if systemctl start "$BACKUP_JOURNAL_STOP_UNIT"; then
      log "restarted $BACKUP_JOURNAL_STOP_UNIT"
    else
      restarted=0
      log "ERROR: $BACKUP_JOURNAL_STOP_UNIT did not start again after the journal copy"
    fi
  fi
  if (( ! copied )); then
    log "copying the journal files failed"; rm -rf -- "$copy"; return 1
  fi
  log "copied $count journal file(s): $BACKUP_JOURNAL_FILE and $((count - 1)) segment(s)"

  local uploaded=0
  if restic_journal backup --quiet --host "$BACKUP_HOST_TAG" --tag recovery-journal "$copy"; then uploaded=1; fi
  rm -rf -- "$copy"
  (( uploaded )) || { log "journal upload failed"; return 1; }
  (( restarted ))
}

backup_extra_dirs() {
  [[ -n "$BACKUP_EXTRA_DIRS" ]] || return 0
  local -a dirs=()
  local dir slug
  read -r -a dirs <<<"$BACKUP_EXTRA_DIRS"
  for dir in "${dirs[@]}"; do
    dir="${dir%/}"
    [[ -n "$dir" ]] || continue
    [[ -d "$dir" ]] || die "extra backup directory $dir does not exist"
    slug="${dir#/}"
    slug="${slug//\//-}"
    log "backing up directory $dir (tag dir:$slug)"
    restic_db backup --quiet \
      --host "$BACKUP_HOST_TAG" \
      --tag catbird-files --tag "dir:$slug" \
      "$dir"
  done
}

# Finds SQLite databases by their file header, not by name, and handles each one.
#   stage DIR COPY EXCLUDE_FILE  copy every database in DIR to COPY and list the
#                                live files in EXCLUDE_FILE for restic to skip
#   check COPY                   check every database in COPY; fails if any is bad
sqlite_tool() {
  python3 -I - "$@" <<'PY'
import fnmatch, os, shutil, sqlite3, sys
from urllib.parse import quote

MAGIC = b"SQLite format 3\0"
mode, root = sys.argv[1], sys.argv[2]
patterns = os.environ.get("BACKUP_SQLITE_EXCLUDE", "").split() if mode == "stage" else []


def excluded(path):
    return any(fnmatch.fnmatchcase(path if "/" in p else os.path.basename(path), p) for p in patterns)


def stop(error):
    raise error


def databases():
    for folder, names, files in os.walk(root, onerror=stop):
        names[:] = sorted(n for n in names if not excluded(os.path.join(folder, n)))
        for name in sorted(files):
            path = os.path.join(folder, name)
            if excluded(path) or os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as f:
                if f.read(16) == MAGIC:
                    yield path


def connect(path, options):
    return sqlite3.connect(f"file:{quote(path)}?{options}", uri=True, timeout=60)


def copy_database(path, target, options):
    source = connect(path, options)
    copy = sqlite3.connect(target)
    try:
        source.backup(copy)
    finally:
        copy.close()
        source.close()


def copy_idle_database(path, target):
    # SQLite cannot open a WAL database that no process has open when it may not
    # create the -shm file, which is so under ProtectHome=read-only. Without a -wal
    # file the database file is complete: read it as it is, and make sure that
    # nothing opened or changed it meanwhile.
    before = os.stat(path)
    if os.path.exists(path + "-wal") or os.path.exists(path + "-journal"):
        raise sqlite3.OperationalError("cannot be opened, and it is in use")
    if os.path.exists(target):
        os.unlink(target)
    copy_database(path, target, "immutable=1")
    after = os.stat(path)
    if os.path.exists(path + "-wal") or (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
        raise sqlite3.OperationalError("changed while it was copied")


def check(path, pragma):
    # immutable: do not create -wal/-shm files next to the copy.
    db = connect(path, "immutable=1")
    try:
        result = db.execute(f"PRAGMA {pragma}").fetchone()[0]
    finally:
        db.close()
    if result != "ok":
        raise sqlite3.DatabaseError(f"{pragma}: {result}")


def literal(path):
    return "".join("\\" + c if c in "\\*?[" else c for c in path).replace("$", "$$")


paths, bad = list(databases()), 0
size = sum(os.path.getsize(p + s) for p in paths for s in ("", "-wal") if os.path.exists(p + s))
if mode == "stage":
    copy_root, exclude_file = sys.argv[3], sys.argv[4]
    left = shutil.disk_usage(copy_root).free - size
    if left < float(os.environ["BACKUP_MIN_FREE_GIB"]) * 1024 ** 3:
        sys.exit(f"copying {size / 1024 ** 3:.1f} GiB of databases would leave only {left / 1024 ** 3:.1f} GiB free")
    with open(exclude_file, "w") as skip:
        for path in paths:
            target = os.path.join(copy_root, os.path.relpath(path, root))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            try:
                try:
                    copy_database(path, target, "mode=ro")
                except sqlite3.OperationalError:
                    copy_idle_database(path, target)
                check(target, "quick_check")
            except sqlite3.Error as error:
                if not os.path.exists(path):  # deleted by the service meanwhile
                    if os.path.exists(target):
                        os.unlink(target)
                    continue
                print(f"{path}: {error}", file=sys.stderr)
                bad += 1
            for suffix in ("", "-wal", "-shm", "-journal"):
                skip.write(literal(path) + suffix + "\n")
else:
    for path in paths:
        try:
            check(path, "integrity_check")
        except sqlite3.Error as error:
            print(f"{path}: {error}", file=sys.stderr)
            bad += 1
print(f"{len(paths)} SQLite databases, {size / 1024 ** 2:.0f} MiB, {bad} bad")
sys.exit(1 if bad else 0)
PY
}

sqlite_slug() {
  local slug="${1#/}"
  printf '%s' "${slug//\//-}"
}

# Directories from BACKUP_SQLITE_DIRS, one per line, without a trailing slash.
sqlite_dirs() { tr ' ' '\n' <<<"$BACKUP_SQLITE_DIRS" | sed -e 's:/*$::' -e '/^$/d'; }

backup_sqlite_dir() {
  # Runs inside `if`, where `set -e` is off: every step checks for itself.
  local dir="$1" slug copy skip summary pattern
  local -a patterns=() excludes=()
  [[ -d "$dir" ]] || { log "SQLite directory $dir does not exist"; return 1; }
  slug="$(sqlite_slug "$dir")"
  # A fixed path, so every snapshot of this directory restores to the same place.
  copy="$BACKUP_STAGING_DIR/sqlite/$slug"
  skip="$BACKUP_STAGING_DIR/sqlite-$slug.exclude"
  rm -rf -- "$copy"
  mkdir -p -- "$copy" || return 1
  # Databases first, other files after: a file that a copied row points to is
  # then at least as new as the row.
  summary="$(sqlite_tool stage "$dir" "$copy" "$skip")" \
    || { log "$dir: copying its databases failed ${summary:-}"; rm -rf -- "$copy" "$skip"; return 1; }
  log "$dir: $summary (tag dir:$slug)"
  read -r -a patterns <<<"$BACKUP_SQLITE_EXCLUDE"
  for pattern in "${patterns[@]}"; do excludes+=(--exclude "$pattern"); done
  local uploaded=0
  if restic_db backup --quiet --host "$BACKUP_HOST_TAG" \
    --tag catbird-sqlite --tag "dir:$slug" \
    --exclude-file "$skip" "${excludes[@]}" "$copy" "$dir"; then uploaded=1; fi
  rm -rf -- "$copy" "$skip"
  (( uploaded )) || { log "$dir: upload failed"; return 1; }
}

# Returns 1 if any directory failed, after trying all of them.
backup_sqlite_dirs() {
  local dir failures=0
  export BACKUP_SQLITE_EXCLUDE BACKUP_MIN_FREE_GIB
  while IFS= read -r dir; do
    if ! backup_sqlite_dir "$dir"; then failures=$((failures + 1)); fi
  done < <(sqlite_dirs)
  (( failures == 0 ))
}

run_sqlite() {
  mkdir -p -- "$BACKUP_STAGING_DIR"
  chmod 0700 -- "$BACKUP_STAGING_DIR"
  if ! backup_sqlite_dirs; then die "a SQLite directory was not backed up"; fi
}

apply_retention() {
  log "applying retention: $KEEP_DAILY daily, $KEEP_WEEKLY weekly, $KEEP_MONTHLY monthly"
  local keep=(--keep-daily "$KEEP_DAILY" --keep-weekly "$KEEP_WEEKLY")
  (( KEEP_MONTHLY > 0 )) && keep+=(--keep-monthly "$KEEP_MONTHLY")
  # A run that is killed while it holds a repository lock leaves the lock
  # behind, and `forget --prune` then refuses to run, every day, until someone
  # notices. `unlock` removes only stale locks (the process that made it is
  # gone, or it has not been refreshed for 30 minutes). A lock held by a live
  # restic stays, and the retention below still waits its turn behind it.
  restic_db unlock --quiet
  if [[ -n "$BACKUP_JOURNAL_DIR" ]]; then
    restic_journal unlock --quiet || { log "journal repository unlock failed"; JOURNAL_OK=0; }
  fi
  # --group-by host,tags keeps a separate history for each database.
  restic_db forget --quiet --host "$BACKUP_HOST_TAG" --tag catbird-db \
    --group-by host,tags "${keep[@]}" --prune
  if [[ -n "$BACKUP_EXTRA_DIRS" ]]; then
    restic_db forget --quiet --host "$BACKUP_HOST_TAG" --tag catbird-files \
      --group-by host,tags "${keep[@]}" --prune
  fi
  if [[ -n "$BACKUP_SQLITE_DIRS" ]]; then
    restic_db forget --quiet --host "$BACKUP_HOST_TAG" --tag catbird-sqlite \
      --group-by host,tags "${keep[@]}" --prune
  fi
  if [[ -n "$BACKUP_JOURNAL_DIR" ]]; then
    restic_journal forget --quiet --host "$BACKUP_HOST_TAG" --tag recovery-journal \
      --group-by host,tags "${keep[@]}" --prune \
      || { log "journal repository retention failed"; JOURNAL_OK=0; }
  fi
}

run_backup() {
  ping_health /start
  mkdir -p -- "$BACKUP_STAGING_DIR"
  chmod 0700 -- "$BACKUP_STAGING_DIR"
  STAGING_RUN="$(mktemp -d "$BACKUP_STAGING_DIR/run.XXXXXX")"
  # pg_dump runs as the postgres user and writes through our shell, so the
  # directory only needs to be ours.

  local dbs=() db
  mapfile -t dbs < <(list_databases)
  (( ${#dbs[@]} > 0 )) || die "no databases found to back up"
  log "databases: ${dbs[*]}"

  dump_globals
  for db in "${dbs[@]}"; do
    dump_database "$db"
  done
  # A journal failure must not keep the other stores from being backed up.
  if [[ -n "$BACKUP_JOURNAL_DIR" ]] && ! backup_journal; then JOURNAL_OK=0; fi
  backup_extra_dirs
  local sqlite_ok=1
  if ! backup_sqlite_dirs; then sqlite_ok=0; fi
  # Old snapshots must still age out on a night when one directory failed.
  apply_retention
  if (( ! sqlite_ok || ! JOURNAL_OK )); then
    ping_health /fail
    (( sqlite_ok )) || log "ERROR: a SQLite directory was not backed up"
    (( JOURNAL_OK )) || log "ERROR: the recovery-share journal was not backed up"
    die "backup incomplete"
  fi
  log "backup finished"
  ping_health
}

# ---- verify ---------------------------------------------------------------

run_verify() {
  mkdir -p -- "$BACKUP_STAGING_DIR"
  STAGING_RUN="$(mktemp -d "$BACKUP_STAGING_DIR/verify.XXXXXX")"
  local dbs=() db scratch expected actual failures=0
  mapfile -t dbs < <(list_databases)
  for db in "${dbs[@]}"; do
    scratch="restore_check_${db}"
    log "verifying newest backup of $db in scratch database $scratch"
    restic_db dump --host "$BACKUP_HOST_TAG" --tag "db:$db" latest "/$db.dump" >"$STAGING_RUN/$db.dump" \
      || { log "no restorable snapshot for $db"; failures=$((failures + 1)); continue; }
    expected="$(pg pg_restore --list <"$STAGING_RUN/$db.dump" | grep -c ' TABLE DATA ' || true)"
    pg dropdb --if-exists "$scratch"
    pg createdb "$scratch"
    # --no-owner/--no-privileges: the scratch copy need not recreate grants.
    if ! pg pg_restore --no-owner --no-privileges --exit-on-error -d "$scratch" <"$STAGING_RUN/$db.dump"; then
      log "restore of $db FAILED"
      failures=$((failures + 1))
    else
      actual="$(psql_value "$scratch" \
        "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')")"
      log "$db restored: $actual tables ($expected with data in the dump)"
    fi
    pg dropdb --if-exists "$scratch"
    rm -f -- "$STAGING_RUN/$db.dump"
  done
  if ! verify_sqlite_dirs; then failures=$((failures + 1)); fi
  (( failures == 0 )) || die "$failures database(s) failed verification"
  log "verify finished: every database restored"
}

verify_sqlite_dirs() {
  local dir slug copy scratch summary failures=0
  while IFS= read -r dir; do
    slug="$(sqlite_slug "$dir")"
    copy="$BACKUP_STAGING_DIR/sqlite/$slug"
    scratch="$BACKUP_STAGING_DIR/verify-sqlite"
    summary=""
    rm -rf -- "$scratch"
    log "verifying newest backup of the databases in $dir"
    # Only the databases: the other files are plain copies that `check` covers.
    if restic_db restore latest --quiet --host "$BACKUP_HOST_TAG" --tag "catbird-sqlite,dir:$slug" \
        --include "$copy" --target "$scratch" \
      && [[ -d "$scratch$copy" ]] && summary="$(sqlite_tool check "$scratch$copy")"; then
      log "$dir restored: $summary"
    else
      log "restore of $dir FAILED ${summary:-}"
      failures=$((failures + 1))
    fi
    rm -rf -- "$scratch"
  done < <(sqlite_dirs)
  (( failures == 0 ))
}

# ---- main -----------------------------------------------------------------

require restic
[[ -z "$BACKUP_SQLITE_DIRS" ]] || require python3
case "$MODE" in
  backup) run_backup ;;
  files)  backup_extra_dirs ;;
  sqlite) run_sqlite ;;
  journal)
    [[ -n "$BACKUP_JOURNAL_DIR" ]] || die "BACKUP_JOURNAL_DIR is not set"
    mkdir -p -- "$BACKUP_STAGING_DIR"; chmod 0700 -- "$BACKUP_STAGING_DIR"
    if ! backup_journal; then die "the recovery-share journal was not backed up"; fi
    log "journal backup finished" ;;
  prune)  apply_retention ;;
  check)  restic_db check --read-data-subset=5% ;;
  verify) run_verify ;;
  verify-sqlite)
    if ! verify_sqlite_dirs; then die "a SQLite directory failed verification"; fi
    log "verify finished: every SQLite directory restored" ;;
  *) die "unknown mode: $MODE (use backup, files, sqlite, journal, prune, check, verify or verify-sqlite)" ;;
esac
