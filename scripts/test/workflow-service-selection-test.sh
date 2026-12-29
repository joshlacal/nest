#!/usr/bin/env bash
# Replay Resolve services (nest-ci.yml) and Detect affected services
# (release-binaries.yml) against isolated Git fixtures and verify that:
# - Every pull request (including single-service and docs-only PRs) runs both
#   required service test jobs and both required build jobs with their existing names.
# - Path optimization applies only to push events (and explicit workflow_dispatch /
#   workflow_call inputs), where it cannot omit required PR checks.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
nest_ci="$repo/.github/workflows/nest-ci.yml"
release_wf="$repo/.github/workflows/release-binaries.yml"

fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT

# Extract a step's `run: |` block scalar from a workflow file without third-party YAML deps.
extract_step_run() {
  local workflow=$1 step_name=$2 out_file=$3
  python3 - "$workflow" "$step_name" "$out_file" <<'PY'
import sys

workflow_path, target_step, out_path = sys.argv[1:4]
lines = open(workflow_path, encoding="utf-8").read().splitlines()

in_step = False
step_indent = None
run_indent = None
body = []

for line in lines:
    stripped = line.lstrip(" ")
    indent = len(line) - len(stripped)

    if not in_step:
        if stripped == f"- name: {target_step}":
            in_step = True
            step_indent = indent
        continue

    if run_indent is None:
        if stripped.startswith("- ") and indent <= step_indent:
            break
        if stripped == "run: |":
            run_indent = indent
        continue

    if stripped == "":
        body.append("")
        continue

    if indent <= run_indent:
        break

    body.append(line[run_indent + 2 :])

if not body:
    sys.stderr.write(f"failed to extract run block for step {target_step!r} in {workflow_path}\n")
    sys.exit(1)

with open(out_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(body).rstrip("\n") + "\n")
PY
}

# Verify structural workflow invariants (triggers, required check job names, reusable workflow, validation).
python3 - "$nest_ci" "$release_wf" <<'PY'
import re
import sys

nest_ci = open(sys.argv[1], encoding="utf-8").read()
release_wf = open(sys.argv[2], encoding="utf-8").read()

def assert_contains(text, needle, label):
    if needle not in text:
        sys.stderr.write(f"missing expected {label}: {needle!r}\n")
        sys.exit(1)

def assert_not_contains(text, needle, label):
    if needle in text:
        sys.stderr.write(f"unexpected {label}: {needle!r}\n")
        sys.exit(1)

# nest-ci.yml invariants
on_block_ci = nest_ci.split("\npermissions:", 1)[0]
assert_contains(on_block_ci, "\n  pull_request:", "nest-ci pull_request trigger")
assert_contains(on_block_ci, "\n  workflow_dispatch:", "nest-ci workflow_dispatch trigger")
assert_contains(on_block_ci, "\n  workflow_call:", "nest-ci workflow_call trigger")
assert_not_contains(on_block_ci, "\n  push:", "nest-ci push trigger")

changes_block_ci = nest_ci.split("\n  changes:", 1)[1].split("\n  static-checks:", 1)[0]
assert_not_contains(changes_block_ci, "actions/checkout@", "checkout in nest-ci changes job")

assert_contains(nest_ci, "\n  static-checks:\n    name: Static checks\n", "nest-ci static-checks job")
assert_contains(nest_ci, 'rustfmt --edition 2021 --check "${rust_files[@]}"', "nest-ci rustfmt validation")
assert_contains(nest_ci, 'shellcheck "${shell_scripts[@]}"', "nest-ci shellcheck validation")
assert_contains(nest_ci, "\n  test:\n    name: ${{ matrix.service }}\n", "nest-ci required check job name")
assert_contains(nest_ci, "run: cargo clippy --locked --all-targets -- -D warnings", "nest-ci cargo clippy validation")
assert_contains(nest_ci, "run: cargo test --locked --no-fail-fast", "nest-ci cargo test validation")
assert_contains(
    nest_ci,
    "run: cargo test --locked --test push_session_signout -- --include-ignored",
    "nest-ci disposable postgres/redis test validation",
)

# release-binaries.yml invariants
on_block_rel = release_wf.split("\npermissions:", 1)[0]
assert_contains(on_block_rel, "\n  pull_request:", "release-binaries pull_request trigger")
assert_contains(on_block_rel, "\n  push:\n    branches: [main]", "release-binaries main push trigger")
assert_contains(on_block_rel, "\n  workflow_dispatch:", "release-binaries workflow_dispatch trigger")

changes_block_rel = release_wf.split("\n  changes:", 1)[1].split("\n  ci:", 1)[0]
assert_contains(changes_block_rel, "if: github.event_name == 'push'", "push-only checkout in release-binaries changes job")

assert_contains(
    release_wf,
    "\n  ci:\n    name: CI\n    needs: changes\n    if: github.event_name != 'pull_request' && needs.changes.outputs.has_changes == 'true'\n    uses: ./.github/workflows/nest-ci.yml\n",
    "reusable nest-ci workflow call for releases",
)
assert_contains(release_wf, "\n  build:\n    name: Build ${{ matrix.service }}\n", "release-binaries required check job name")
assert_contains(
    release_wf,
    'run: cargo build --release --locked --bin "${{ matrix.service }}"',
    "release-binaries release build validation",
)
assert_contains(
    release_wf,
    "\n  publish:\n    name: Attest and publish ${{ matrix.service }}\n    needs: [changes, ci, build]\n    if: github.event_name != 'pull_request' && github.ref == 'refs/heads/main' && needs.changes.outputs.has_changes == 'true'\n",
    "release-binaries publish gating on CI and build",
)
PY

resolve_script="$fixture/resolve-services.sh"
detect_script="$fixture/detect-affected-services.sh"
extract_step_run "$nest_ci" "Resolve services" "$resolve_script"
extract_step_run "$release_wf" "Detect affected services" "$detect_script"

# Build a temporary Git repo with isolated commits for every change shape.
git_repo="$fixture/repo"
mkdir -p "$git_repo"
git -C "$git_repo" init -q -b main
git -C "$git_repo" config user.name "Test"
git -C "$git_repo" config user.email "test@example.com"

mkdir -p "$git_repo/catbird/src" "$git_repo/circle-appview/src" "$git_repo/scripts" "$git_repo/.github/workflows"
printf 'fn main() {}\n' > "$git_repo/catbird/src/main.rs"
printf 'fn main() {}\n' > "$git_repo/circle-appview/src/main.rs"
printf 'PETREL_COMMIT=abc\n' > "$git_repo/scripts/canonical-sibling-provenance.conf"
printf '#!/usr/bin/env bash\n' > "$git_repo/scripts/check-canonical-sibling-provenance.sh"
printf 'name: ci\n' > "$git_repo/.github/workflows/nest-ci.yml"
printf '# nest\n' > "$git_repo/README.md"
git -C "$git_repo" add .
git -C "$git_repo" commit -q -m "base"
base_sha=$(git -C "$git_repo" rev-parse HEAD)

make_commit() {
  local branch=$1 file=$2 content=$3
  git -C "$git_repo" checkout -q -B "$branch" "$base_sha"
  mkdir -p "$(dirname "$git_repo/$file")"
  printf '%s\n' "$content" > "$git_repo/$file"
  git -C "$git_repo" add "$file"
  git -C "$git_repo" commit -q -m "$branch"
  git -C "$git_repo" rev-parse HEAD
}

catbird_only_sha=$(make_commit "catbird-only" "catbird/src/main.rs" "// gateway-only change")
circle_only_sha=$(make_commit "circle-only" "circle-appview/src/main.rs" "// circle-only change")
docs_only_sha=$(make_commit "docs-only" "README.md" "# updated docs")
provenance_conf_sha=$(make_commit "provenance-conf" "scripts/canonical-sibling-provenance.conf" "PETREL_COMMIT=def")
provenance_script_sha=$(make_commit "provenance-script" "scripts/check-canonical-sibling-provenance.sh" "#!/usr/bin/env bash\n# updated")
workflow_sha=$(make_commit "workflow-change" ".github/workflows/nest-ci.yml" "name: ci-updated")

git -C "$git_repo" checkout -q -B "both-services" "$base_sha"
printf '// both\n' >> "$git_repo/catbird/src/main.rs"
printf '// both\n' >> "$git_repo/circle-appview/src/main.rs"
git -C "$git_repo" add catbird/src/main.rs circle-appview/src/main.rs
git -C "$git_repo" commit -q -m "both-services"
both_sha=$(git -C "$git_repo" rev-parse HEAD)

assert_step() {
  local label=$1 script=$2 want_services=$3 want_has_changes=$4
  shift 4
  local out_file="$fixture/github_output"
  : > "$out_file"
  (
    cd "$git_repo"
    env -i PATH="$PATH" GITHUB_OUTPUT="$out_file" "$@" sh "$script"
  )
  local got_services got_has_changes
  got_services=$(awk -F= '$1 == "services" {print $2}' "$out_file")
  got_has_changes=$(awk -F= '$1 == "has_changes" {print $2}' "$out_file")
  if [ "$got_services" != "$want_services" ] || [ "$got_has_changes" != "$want_has_changes" ]; then
    printf 'FAIL [%s]: expected services=%s has_changes=%s, got services=%s has_changes=%s\n' \
      "$label" "$want_services" "$want_has_changes" "$got_services" "$got_has_changes" >&2
    exit 1
  fi
}

both='["catbird","circle-appview"]'

# 1. Pull requests MUST always run both services (required checks never omitted).
for case_spec in \
  "pr-gateway-only:$catbird_only_sha" \
  "pr-circle-only:$circle_only_sha" \
  "pr-docs-only:$docs_only_sha" \
  "pr-both-services:$both_sha"; do
  name=${case_spec%%:*}
  head_sha=${case_spec#*:}
  assert_step "nest-ci/$name" "$resolve_script" "$both" "true" \
    EVENT_NAME=pull_request INPUT_SERVICES="" BASE_SHA="$base_sha" HEAD_SHA="$head_sha"
  assert_step "release-binaries/$name" "$detect_script" "$both" "true" \
    EVENT_NAME=pull_request INPUT_SERVICES="" PR_BASE_SHA="$base_sha" PR_HEAD_SHA="$head_sha" \
    PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$head_sha"
done

# 2. Push to main applies path optimization (cannot skip required PR checks).
assert_step "release-binaries/push-gateway-only" "$detect_script" '["catbird"]' "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$catbird_only_sha"
assert_step "release-binaries/push-circle-only" "$detect_script" '["circle-appview"]' "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$circle_only_sha"
assert_step "release-binaries/push-docs-only" "$detect_script" '[]' "false" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$docs_only_sha"
assert_step "release-binaries/push-both-services" "$detect_script" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$both_sha"
assert_step "release-binaries/push-provenance-conf" "$detect_script" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$provenance_conf_sha"
assert_step "release-binaries/push-provenance-script" "$detect_script" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$provenance_script_sha"
assert_step "release-binaries/push-workflow-change" "$detect_script" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$workflow_sha"
assert_step "release-binaries/push-zero-sha-fallback" "$detect_script" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="0000000000000000000000000000000000000000" PUSH_AFTER_SHA="$catbird_only_sha"
assert_step "release-binaries/push-missing-sha-fallback" "$detect_script" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="" PUSH_AFTER_SHA="$catbird_only_sha"

# 3. workflow_call passes through the caller's service selection for releases.
assert_step "nest-ci/workflow-call-catbird" "$resolve_script" '["catbird"]' "true" \
  EVENT_NAME=workflow_call INPUT_SERVICES='["catbird"]'
assert_step "nest-ci/workflow-call-circle" "$resolve_script" '["circle-appview"]' "true" \
  EVENT_NAME=workflow_call INPUT_SERVICES='["circle-appview"]'
assert_step "nest-ci/workflow-call-both" "$resolve_script" "$both" "true" \
  EVENT_NAME=workflow_call INPUT_SERVICES="$both"
assert_step "nest-ci/workflow-call-empty" "$resolve_script" '[]' "false" \
  EVENT_NAME=workflow_call INPUT_SERVICES='[]'
assert_step "nest-ci/workflow-call-default" "$resolve_script" "$both" "true" \
  EVENT_NAME=workflow_call INPUT_SERVICES=""

# 4. workflow_dispatch respects explicit service choices on both workflows.
for wf_spec in "nest-ci:$resolve_script" "release-binaries:$detect_script"; do
  wf_name=${wf_spec%%:*}
  wf_script=${wf_spec#*:}
  assert_step "$wf_name/dispatch-all" "$wf_script" "$both" "true" \
    EVENT_NAME=workflow_dispatch INPUT_SERVICES="all"
  assert_step "$wf_name/dispatch-default" "$wf_script" "$both" "true" \
    EVENT_NAME=workflow_dispatch INPUT_SERVICES=""
  assert_step "$wf_name/dispatch-catbird" "$wf_script" '["catbird"]' "true" \
    EVENT_NAME=workflow_dispatch INPUT_SERVICES="catbird"
  assert_step "$wf_name/dispatch-circle" "$wf_script" '["circle-appview"]' "true" \
    EVENT_NAME=workflow_dispatch INPUT_SERVICES="circle-appview"
done

printf 'workflow service selection tests passed\n'
