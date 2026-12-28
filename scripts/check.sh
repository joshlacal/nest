#!/usr/bin/env bash
# Jujutsu-compatible local pre-push verification for nest (catbird/ & circle-appview/).
# Runs secret scanning on local changes, sibling provenance verification, formatting,
# clippy, and cargo-audit (honoring each service's .cargo/audit.toml).
# Never invokes mutating git commands and requires no Git commit hooks.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$repo_root"

target="${1:-all}"
case "$target" in
  all) services=(catbird circle-appview) ;;
  catbird|circle-appview) services=("$target") ;;
  *) printf 'usage: %s [all|catbird|circle-appview]\n' "$0" >&2; exit 2 ;;
esac
if (( $# > 1 )); then
  printf 'usage: %s [all|catbird|circle-appview]\n' "$0" >&2
  exit 2
fi

step() {
  printf '\n==> %s\n' "$1"
}

require_tool() {
  local cmd=$1 hint=$2
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'check FAILED: missing required tool `%s` (%s)\n' "$cmd" "$hint" >&2
    exit 1
  fi
}

scan_local_changes() {
  require_tool gitleaks "brew install gitleaks"
  if [[ -d "$repo_root/.jj" ]]; then
    # Read-only Jujutsu diff of all mutable changes relative to trunk().
    jj diff --git -r 'trunk()..@' | gitleaks stdin --no-banner --redact
  elif [[ -e "$repo_root/.git" ]]; then
    # Read-only Git inspection fallback for non-jj checkouts.
    {
      git diff HEAD
      while IFS= read -r -d '' untracked; do
        printf '+++ b/%s\n' "$untracked"
        cat -- "$untracked"
        printf '\n'
      done < <(git ls-files --others --exclude-standard -z)
    } | gitleaks stdin --no-banner --redact
  else
    gitleaks dir --no-banner --redact "$repo_root"
  fi
}

step "Scanning local changes for hardcoded secrets (gitleaks)"
scan_local_changes

step "Verifying canonical sibling provenance ($target)"
./scripts/check-canonical-sibling-provenance.sh "$target"

require_tool cargo-audit "cargo install cargo-audit --locked"

for service in "${services[@]}"; do
  step "Checking $service (fmt, clippy, cargo-audit)"
  (
    cd "$repo_root/$service"
    cargo fmt -- --check
    cargo clippy --locked
    cargo audit
  )
done

printf '\nnest pre-push checks passed (%s).\n' "$target"
