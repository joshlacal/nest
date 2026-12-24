#!/usr/bin/env bash
# Backs up a sample recovery-share journal directory that also holds a fake KEK,
# an unrelated file and look-alike names, restores it from a local restic
# repository and checks that only the journal and its segments were stored, and
# that the writer was stopped and started around the copy. A fake systemctl
# stands in for the service and a fake Postgres for the dumps. Needs restic only.
set -Eeuo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

base=recovery-share-tombstones.journal
seg1="$base.segment.0b6f6a52-7c55-4d7e-9c43-5d1f0f2e8a11"
seg2="$base.segment.f1e2d3c4-b5a6-4789-8abc-def012345678"
dir="$work/catbird-mls"
mkdir -p "$dir"
printf 'v1 header\nerasure 1\n' >"$dir/$base"
printf 'segment-v2 one\n' >"$dir/$seg1"
printf 'segment-v2 two (header only)\n' >"$dir/$seg2"
head -c 32 /dev/urandom >"$dir/recovery-share.kek"          # fake key: must never be stored
echo unrelated >"$dir/notes.txt"
echo nope >"$dir/$base.segment.not-a-uuid"
echo nope >"$dir/$seg1.tmp"
echo nope >"$dir/other.journal.segment.0b6f6a52-7c55-4d7e-9c43-5d1f0f2e8a11"
ln -s "$dir/recovery-share.kek" "$dir/$base.segment.aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
chmod 0600 "$dir"/*

# Fake systemctl: the unit is "active" while $work/active exists.
mkdir -p "$work/bin"
cat >"$work/bin/systemctl" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$work/calls"
case "\$1" in
  is-active) [[ -e "$work/active" ]] ;;
  stop) rm -f "$work/active" ;;
  start) [[ -z "\${FAKE_START_FAILS:-}" ]] || exit 1; touch "$work/active" ;;
esac
EOF
# Fake Postgres for a full run: one database, one table.
cat >"$work/bin/fakepg" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  pg_dump) echo "fake dump" ;;
  pg_restore) cat >/dev/null; echo "1; 0 0 TABLE DATA public t owner" ;;
  pg_dumpall) echo "CREATE ROLE fake;" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$work/bin/systemctl" "$work/bin/fakepg"
export PATH="$work/bin:$PATH"

export RESTIC_REPOSITORY="$work/repo" RESTIC_PASSWORD=db-test RESTIC_CACHE_DIR="$work/cache"
export JOURNAL_RESTIC_REPOSITORY="$work/journal-repo" JOURNAL_RESTIC_PASSWORD_FILE="$work/journal-pw"
echo journal-test >"$JOURNAL_RESTIC_PASSWORD_FILE"
export BACKUP_HOST_TAG=test BACKUP_STAGING_DIR="$work/staging"
export BACKUP_JOURNAL_DIR="$dir" BACKUP_JOURNAL_STOP_UNIT=fake-mls.service
restic init --quiet
RESTIC_REPOSITORY="$JOURNAL_RESTIC_REPOSITORY" RESTIC_PASSWORD_FILE="$JOURNAL_RESTIC_PASSWORD_FILE" \
  restic init --quiet
journal() { env -u RESTIC_PASSWORD RESTIC_REPOSITORY="$JOURNAL_RESTIC_REPOSITORY" \
  RESTIC_PASSWORD_FILE="$JOURNAL_RESTIC_PASSWORD_FILE" restic "$@"; }

# 1. Running service: stopped, copied, started; only the three journal files stored.
touch "$work/active"; : >"$work/calls"
bash "$here/catbird-backup.sh" journal
[[ "$(tr '\n' ' ' <"$work/calls")" == "is-active --quiet fake-mls.service stop fake-mls.service start fake-mls.service " ]] \
  || fail "unexpected systemctl calls: $(cat "$work/calls")"
[[ -e "$work/active" ]] || fail "service was not started again"
journal restore latest --quiet --tag recovery-journal --target "$work/out"
stored="$work/out$BACKUP_STAGING_DIR/recovery-journal"
[[ "$(cd "$stored" && ls -A | sort | tr '\n' ' ')" == "$base $seg1 $seg2 " ]] \
  || fail "stored files: $(cd "$stored" && ls -A | tr '\n' ' ')"
for f in "$base" "$seg1" "$seg2"; do cmp -s "$dir/$f" "$stored/$f" || fail "$f differs"; done
[[ "$(stat -c %a "$stored/$base")" == 600 ]] || fail "mode not kept"
[[ -z "$(find "$work/out" -name '*.kek' -o -name notes.txt)" ]] || fail "the KEK or an unrelated file was stored"
journal ls latest | grep -q kek && fail "KEK listed in the snapshot"
[[ -z "$(ls -A "$BACKUP_STAGING_DIR/recovery-journal" 2>/dev/null)" ]] || fail "staged copy left behind"
[[ "$(restic snapshots --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin) or []))')" == 0 ]] \
  || fail "journal went into the database repository"

# 2. A stopped service is neither stopped nor started, and its journal is still copied.
rm -f "$work/active"; : >"$work/calls"
bash "$here/catbird-backup.sh" journal
[[ "$(cat "$work/calls")" == "is-active --quiet fake-mls.service" ]] || fail "touched a stopped service: $(cat "$work/calls")"
[[ ! -e "$work/active" ]] || fail "started a service that was stopped"

# 3. Missing journal: the run fails, and the service is started again.
touch "$work/active"; : >"$work/calls"
if BACKUP_JOURNAL_FILE=missing.journal bash "$here/catbird-backup.sh" journal 2>/dev/null; then fail "missing journal passed"; fi
[[ -e "$work/active" ]] || fail "service left stopped after a failed copy"

# 4. Service does not start again: the run fails.
touch "$work/active"
if FAKE_START_FAILS=1 bash "$here/catbird-backup.sh" journal 2>/dev/null; then fail "failed start passed"; fi

# 5. Full run with a broken journal: Postgres, other directories and retention
#    still run, and the run ends as failed.
touch "$work/active"; mkdir -p "$work/extra"; echo keep >"$work/extra/file"
if BACKUP_JOURNAL_FILE=missing.journal BACKUP_DATABASES=fakedb BACKUP_PG_EXEC="$work/bin/fakepg" \
    BACKUP_EXTRA_DIRS="$work/extra" bash "$here/catbird-backup.sh" backup 2>"$work/log"; then
  fail "a run with a broken journal passed"
fi
grep -q 'recovery-share journal was not backed up' "$work/log" || fail "no journal error in the log"
grep -q 'applying retention' "$work/log" || fail "retention was skipped"
tags="$(restic snapshots --json | python3 -c 'import json,sys; print(" ".join(sorted({t for s in json.load(sys.stdin) for t in s["tags"]})))')"
[[ "$tags" == *db:fakedb* && "$tags" == *catbird-files* ]] || fail "other stores skipped: $tags"
[[ -e "$work/active" ]] || fail "service left stopped"
echo "PASS"
