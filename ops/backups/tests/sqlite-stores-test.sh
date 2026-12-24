#!/usr/bin/env bash
# Backs up a sample service directory while a writer is busy in it, restores it
# from a local restic repository and compares. Needs restic and python3 only.
set -Eeuo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
writer=""
trap '[[ -z "$writer" ]] || kill "$writer" 2>/dev/null || true; rm -rf -- "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

data="$work/data"
mkdir -p "$data/accounts/ab/did:plc:one" "$data/blobs/x" "$data/secrets"
echo blob >"$data/blobs/x/blob1"
echo sealed >"$data/secrets/wrap.key"
python3 - "$data" <<'PY'
import sqlite3, sys
for name in ("service.sqlite", "accounts/ab/did:plc:one/repo.db", "accounts/ab/did:plc:one/odd [name] $HOME*.db"):
    db = sqlite3.connect(f"{sys.argv[1]}/{name}")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE a (n INTEGER)")
    db.execute("CREATE TABLE b (n INTEGER)")
    db.commit()
PY
# Each transaction adds one row to both tables, so a torn copy shows up as
# different counts. The connection stays open: rows live in the -wal file.
python3 - "$data/accounts/ab/did:plc:one/repo.db" <<'PY' &
import sqlite3, sys, time
db = sqlite3.connect(sys.argv[1], timeout=30)
n = 0
while True:
    with db:
        db.execute("INSERT INTO a VALUES (?)", (n,))
        db.execute("INSERT INTO b VALUES (?)", (n,))
    n += 1
    time.sleep(0.001)
PY
writer=$!
sleep 1

export RESTIC_REPOSITORY="$work/repo" RESTIC_PASSWORD=test RESTIC_CACHE_DIR="$work/cache"
export BACKUP_HOST_TAG=test BACKUP_STAGING_DIR="$work/staging" BACKUP_MIN_FREE_GIB=0
export BACKUP_SQLITE_DIRS="$data/" BACKUP_SQLITE_EXCLUDE="secrets"
restic init --quiet
bash "$here/catbird-backup.sh" sqlite
bash "$here/catbird-backup.sh" verify-sqlite
kill -0 "$writer" || fail "the writer was disturbed"

restic restore latest --quiet --tag catbird-sqlite --target "$work/out"
slug="${data#/}"
staged="$work/out$BACKUP_STAGING_DIR/sqlite/${slug//\//-}"
[[ "$(cat "$work/out$data/blobs/x/blob1")" == blob ]] || fail "blob missing"
[[ ! -e "$work/out$data/secrets" ]] || fail "excluded directory was uploaded"
[[ -z "$(find "$work/out$data" -name '*.db*' -o -name '*.sqlite*')" ]] || fail "a live database file was uploaded"
[[ "$(find "$staged" -type f | wc -l)" == 3 ]] || fail "expected 3 database copies"
python3 - "$staged/accounts/ab/did:plc:one/repo.db" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
a, b = (db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in "ab")
assert a == b and a > 0, (a, b)
print(f"restored {a} rows in both tables")
PY
[[ -z "$(ls "$BACKUP_STAGING_DIR/sqlite")" ]] || fail "staged copies were left behind"

# A damaged database must fail the run, and so must too little free disk.
before="$(restic snapshots --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
if BACKUP_MIN_FREE_GIB=99999999 bash "$here/catbird-backup.sh" sqlite 2>/dev/null; then fail "ignored low disk"; fi
python3 - "$data/service.sqlite" <<'PY'
import sys
open(sys.argv[1], "wb").write(b"SQLite format 3\0" + b"\xff" * 8000)
PY
if bash "$here/catbird-backup.sh" sqlite 2>/dev/null; then fail "ignored a damaged database"; fi
after="$(restic snapshots --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
[[ "$before" == "$after" ]] || fail "a failed run made a snapshot"
echo "PASS"
