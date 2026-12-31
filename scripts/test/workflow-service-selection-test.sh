#!/usr/bin/env bash
# Replay Resolve services (nest-ci.yml) and Detect affected services
# (release-binaries.yml) against isolated Git fixtures and verify that:
# - Every pull request (including single-service and docs-only PRs) runs both
#   required service test jobs and both required build jobs with their exact
#   unprefixed names (catbird, circle-appview, Build catbird, Build circle-appview).
# - Main-branch pushes and manual dispatches run direct, unprefixed real test
#   and build jobs via shared composite actions (emitting exact check names
#   catbird + Build catbird and/or circle-appview + Build circle-appview for
#   deployment verifier compatibility) and gate publish on those real checks.
# - Path optimization applies only to push events (and explicit workflow_dispatch
#   inputs), where it cannot omit required PR checks.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
nest_ci="$repo/.github/workflows/nest-ci.yml"
release_wf="$repo/.github/workflows/release-binaries.yml"
intel_e2e_wf="$repo/.github/workflows/catbird-intel-e2e.yml"
service_test_action="$repo/.github/actions/nest-service-test/action.yml"
static_checks_action="$repo/.github/actions/nest-static-checks/action.yml"

fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT

# Validate YAML syntax when ruby is available (standard library on ubuntu-latest/macOS).
if command -v ruby >/dev/null 2>&1; then
  ruby -ryaml -e 'ARGV.each { |f| YAML.load_file(f) }' \
    "$nest_ci" "$release_wf" "$intel_e2e_wf" "$service_test_action" "$static_checks_action"
fi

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

# Verify structural workflow invariants (triggers, exact unprefixed check job names,
# shared composite actions, permission boundaries, and publish gating).
python3 - "$nest_ci" "$release_wf" "$intel_e2e_wf" "$service_test_action" "$static_checks_action" <<'PY'
import re
import sys

nest_ci = open(sys.argv[1], encoding="utf-8").read()
release_wf = open(sys.argv[2], encoding="utf-8").read()
intel_e2e_wf = open(sys.argv[3], encoding="utf-8").read()
service_action = open(sys.argv[4], encoding="utf-8").read()
static_action = open(sys.argv[5], encoding="utf-8").read()

def assert_contains(text, needle, label):
    if needle not in text:
        sys.stderr.write(f"missing expected {label}: {needle!r}\n")
        sys.exit(1)

def assert_not_contains(text, needle, label):
    if needle in text:
        sys.stderr.write(f"unexpected {label}: {needle!r}\n")
        sys.exit(1)

def split_jobs(wf_text):
    jobs_section = wf_text.split("\njobs:\n", 1)[1]
    jobs = {}
    current_id = None
    buf = []
    for line in jobs_section.splitlines():
        m = re.match(r"^  ([a-zA-Z0-9_-]+):\s*$", line)
        if m:
            if current_id is not None:
                jobs[current_id] = "\n".join(buf)
            current_id = m.group(1)
            buf = [line]
        elif current_id is not None:
            buf.append(line)
    if current_id is not None:
        jobs[current_id] = "\n".join(buf)
    return jobs

# 1. Shared composite actions
assert_contains(static_action, "using: composite", "nest-static-checks composite runner")
assert_contains(static_action, "find catbird circle-appview nest-security", "static-checks nest-security rustfmt scope")
assert_contains(static_action, 'rustfmt --edition 2021 --check "${rust_files[@]}"', "static-checks rustfmt validation")
assert_contains(static_action, 'shellcheck "${shell_scripts[@]}"', "static-checks shellcheck validation")
assert_contains(static_action, "run: scripts/test/workflow-service-selection-test.sh", "static-checks workflow selection test")

assert_contains(service_action, "using: composite", "nest-service-test composite runner")
assert_contains(service_action, 'nest/scripts/check-canonical-sibling-provenance.sh "$SERVICE"', "service-test provenance validation")
assert_contains(service_action, "run: cargo clippy --locked --all-targets -- -D warnings", "service-test cargo clippy validation")
assert_contains(service_action, "run: cargo test --locked --no-fail-fast", "service-test cargo test validation")
assert_contains(
    service_action,
    "run: cargo test --locked --test push_session_signout -- --include-ignored",
    "service-test disposable postgres/redis test validation",
)

# 2. nest-ci.yml invariants
on_block_ci = nest_ci.split("\npermissions:", 1)[0]
assert_contains(on_block_ci, "\n  pull_request:", "nest-ci pull_request trigger")
assert_contains(on_block_ci, "\n  workflow_dispatch:", "nest-ci workflow_dispatch trigger")
assert_not_contains(on_block_ci, "\n  push:", "nest-ci push trigger")
assert_not_contains(on_block_ci, "\n  workflow_call:", "nest-ci workflow_call trigger")
assert_contains(nest_ci, "\npermissions:\n  contents: read\n", "nest-ci read-only workflow permissions")

ci_jobs = split_jobs(nest_ci)
assert_not_contains(ci_jobs["changes"], "actions/checkout@", "checkout in nest-ci changes job")
assert_contains(ci_jobs["static-checks"], "\n    name: Static checks\n", "nest-ci static-checks job name")
assert_contains(ci_jobs["static-checks"], "uses: ./.github/actions/nest-static-checks", "nest-ci shared static-checks action")
assert_contains(ci_jobs["nest-security"], "\n    name: nest-security\n", "nest-ci nest-security job name")
assert_contains(
    ci_jobs["nest-security"],
    "toolchain: ${{ steps.rust-toolchain.outputs.channel }}",
    "nest-ci nest-security pinned toolchain",
)
assert_contains(
    ci_jobs["nest-security"],
    "working-directory: nest-security",
    "nest-ci nest-security working directory",
)
assert_contains(
    ci_jobs["nest-security"],
    "cargo clippy --locked --all-targets -- -D warnings",
    "nest-ci nest-security default clippy",
)
assert_contains(
    ci_jobs["nest-security"],
    "cargo test --locked\n",
    "nest-ci nest-security default test",
)
assert_contains(
    ci_jobs["nest-security"],
    "cargo clippy --locked --all-targets --features dashmap -- -D warnings",
    "nest-ci nest-security dashmap clippy",
)
assert_contains(
    ci_jobs["nest-security"],
    "cargo test --locked --features dashmap",
    "nest-ci nest-security dashmap test",
)
assert_contains(ci_jobs["ci-gate"], "nest-security,", "nest-ci gate needs nest-security")
assert_contains(
    ci_jobs["ci-gate"],
    "NEST_SECURITY_RESULT: ${{ needs.nest-security.result }}",
    "nest-ci gate captures nest-security result",
)
assert_contains(
    ci_jobs["ci-gate"],
    'if [ "$NEST_SECURITY_RESULT" != "success" ]; then',
    "nest-ci gate enforces nest-security success",
)
assert_contains(ci_jobs["test"], "\n    name: ${{ matrix.service }}\n", "nest-ci unprefixed service check job name")
assert_contains(ci_jobs["test"], "uses: ./nest/.github/actions/nest-service-test", "nest-ci shared service-test action")
assert_not_contains(ci_jobs["test"], "\n    uses:", "reusable workflow call in nest-ci test job")
assert_contains(
    ci_jobs["dockerfile-changes"],
    "catbird_dockerfile:\n              - 'catbird/Dockerfile'\n              - 'nest-security/**'",
    "nest-ci catbird dockerfile filter includes nest-security/**",
)
assert_contains(
    ci_jobs["dockerfile-changes"],
    "circle_appview_dockerfile:\n              - 'circle-appview/Dockerfile'\n              - 'nest-security/**'",
    "nest-ci circle-appview dockerfile filter includes nest-security/**",
)

# 3. release-binaries.yml invariants
on_block_rel = release_wf.split("\npermissions:", 1)[0]
assert_contains(on_block_rel, "\n  pull_request:", "release-binaries pull_request trigger")
assert_contains(on_block_rel, "\n  push:\n    branches: [main]", "release-binaries main push trigger")
assert_contains(on_block_rel, "\n  workflow_dispatch:", "release-binaries workflow_dispatch trigger")
assert_contains(release_wf, "\npermissions:\n  contents: read\n", "release-binaries read-only workflow permissions")

# Ensure no reusable workflow calls exist in release-binaries.yml (which would emit prefixed names like "CI / catbird").
assert_not_contains(release_wf, "uses: ./.github/workflows/", "reusable workflow call in release-binaries.yml")

rel_jobs = split_jobs(release_wf)
for job_id, job_body in rel_jobs.items():
    assert_not_contains(job_body, "\n    uses:", f"job-level reusable workflow call in release-binaries {job_id}")

assert_contains(rel_jobs["changes"], "if: github.event_name == 'push'", "push-only checkout in release-binaries changes job")

assert_contains(rel_jobs["static-checks"], "\n    name: Release static checks\n", "release-binaries static-checks job name")
assert_contains(rel_jobs["static-checks"], "\n    if: github.event_name != 'pull_request'\n", "release-binaries static-checks non-PR guard")
assert_contains(rel_jobs["static-checks"], "uses: ./.github/actions/nest-static-checks", "release-binaries shared static-checks action")

assert_contains(rel_jobs["test"], "\n    name: ${{ matrix.service }}\n", "release-binaries exact unprefixed main test check name")
assert_contains(rel_jobs["test"], "\n    needs: changes\n", "release-binaries test needs changes")
assert_contains(
    rel_jobs["test"],
    "\n    if: github.event_name != 'pull_request' && needs.changes.outputs.has_changes == 'true'\n",
    "release-binaries test non-PR guard",
)
assert_contains(rel_jobs["test"], "image: postgres:16", "release-binaries test postgres service")
assert_contains(rel_jobs["test"], "image: redis:7", "release-binaries test redis service")
assert_contains(rel_jobs["test"], "uses: ./nest/.github/actions/nest-service-test", "release-binaries shared service-test action")

assert_contains(rel_jobs["build"], "\n    name: Build ${{ matrix.service }}\n", "release-binaries exact unprefixed build check name")
assert_contains(
    rel_jobs["build"],
    'run: cargo build --release --locked --bin "${{ matrix.service }}"',
    "release-binaries release build validation",
)

# Permission boundary: only publish may request write permissions.
for ro_job in ("changes", "static-checks", "test", "build"):
    assert_not_contains(rel_jobs[ro_job], "packages: write", f"packages: write in {ro_job}")
    assert_not_contains(rel_jobs[ro_job], "id-token: write", f"id-token: write in {ro_job}")
    assert_not_contains(rel_jobs[ro_job], "attestations: write", f"attestations: write in {ro_job}")

assert_contains(
    rel_jobs["publish"],
    "\n    name: Attest and publish ${{ matrix.service }}\n    needs: [changes, static-checks, test, build]\n    if: github.event_name != 'pull_request' && github.ref == 'refs/heads/main' && needs.changes.outputs.has_changes == 'true'\n",
    "release-binaries publish gating on real tests, static checks, and builds",
)
assert_contains(rel_jobs["publish"], "packages: write", "publish packages: write permission")
assert_contains(rel_jobs["publish"], "id-token: write", "publish id-token: write permission")
assert_contains(rel_jobs["publish"], "attestations: write", "publish attestations: write permission")

# 4. catbird-intel-e2e.yml invariants (gated mandatory private Intel E2E workflow)
on_block_intel = intel_e2e_wf.split("\npermissions:", 1)[0]
assert_contains(on_block_intel, "\n  pull_request:", "catbird-intel-e2e pull_request trigger")
assert_contains(on_block_intel, "\n  push:\n    branches: [main]", "catbird-intel-e2e main push trigger")
assert_contains(on_block_intel, "\n  workflow_dispatch:", "catbird-intel-e2e workflow_dispatch trigger")
assert_contains(intel_e2e_wf, "\npermissions:\n  contents: read\n", "catbird-intel-e2e read-only permissions")
assert_contains(intel_e2e_wf, 'CATBIRD_REQUIRE_INTEL_E2E: "1"', "catbird-intel-e2e mandatory strict E2E env")

intel_jobs = split_jobs(intel_e2e_wf)
assert_contains(
    intel_jobs["intel-e2e"],
    "vars.CATBIRD_INTEL_E2E_ENABLED == 'true'",
    "catbird-intel-e2e provisioned variable gate",
)
assert_contains(
    intel_jobs["intel-e2e"],
    "github.event.pull_request.head.repo.full_name == github.repository",
    "catbird-intel-e2e same-repo PR guard",
)
assert_contains(
    intel_jobs["intel-e2e"],
    "persist-credentials: false",
    "catbird-intel-e2e checkout persist-credentials: false",
)
assert_contains(
    intel_jobs["intel-e2e"],
    "run: cargo test --locked --test intel_xrpc_proxy_tests intel_proxy_end_to_end_live_es256_jwt_verified_by_catbird_intel -- --exact",
    "catbird-intel-e2e exact live E2E test invocation",
)
PY

resolve_script="$fixture/resolve-services.sh"
detect_script="$fixture/detect-affected-services.sh"
intel_token_script="$fixture/require-intel-token.sh"
extract_step_run "$nest_ci" "Resolve services" "$resolve_script"
extract_step_run "$release_wf" "Detect affected services" "$detect_script"
extract_step_run "$intel_e2e_wf" "Require catbird-intel access token" "$intel_token_script"

# Build a temporary Git repo with isolated commits for every change shape.
git_repo="$fixture/repo"
mkdir -p "$git_repo"
git -C "$git_repo" init -q -b main
git -C "$git_repo" config user.name "Test"
git -C "$git_repo" config user.email "test@example.com"

mkdir -p \
  "$git_repo/catbird/src" \
  "$git_repo/circle-appview/src" \
  "$git_repo/nest-security/src" \
  "$git_repo/scripts" \
  "$git_repo/.github/workflows" \
  "$git_repo/.github/actions/nest-service-test"
printf 'fn main() {}\n' > "$git_repo/catbird/src/main.rs"
printf 'fn main() {}\n' > "$git_repo/circle-appview/src/main.rs"
printf 'pub fn marker() {}\n' > "$git_repo/nest-security/src/lib.rs"
printf 'PETREL_COMMIT=abc\n' > "$git_repo/scripts/canonical-sibling-provenance.conf"
printf '#!/usr/bin/env bash\n' > "$git_repo/scripts/check-canonical-sibling-provenance.sh"
printf 'name: ci\n' > "$git_repo/.github/workflows/nest-ci.yml"
printf 'name: test\n' > "$git_repo/.github/actions/nest-service-test/action.yml"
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
nest_security_only_sha=$(make_commit "nest-security-only" "nest-security/src/lib.rs" "// shared security crate change")
docs_only_sha=$(make_commit "docs-only" "README.md" "# updated docs")
provenance_conf_sha=$(make_commit "provenance-conf" "scripts/canonical-sibling-provenance.conf" "PETREL_COMMIT=def")
provenance_script_sha=$(make_commit "provenance-script" "scripts/check-canonical-sibling-provenance.sh" "#!/usr/bin/env bash\n# updated")
toolchain_toml_sha=$(make_commit "toolchain-toml" "rust-toolchain.toml" '[toolchain]\nchannel = "1.97.1"')
toolchain_script_sha=$(make_commit "toolchain-script" "scripts/check-rust-toolchain.sh" "#!/usr/bin/env bash\n# updated")
workflow_sha=$(make_commit "workflow-change" ".github/workflows/nest-ci.yml" "name: ci-updated")
action_sha=$(make_commit "action-change" ".github/actions/nest-service-test/action.yml" "name: test-updated")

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

# Verify exact unprefixed check names emitted by release-binaries.yml on main
# commits match the deployment verifier contract:
#   - catbird published       => exact check names "catbird" and "Build catbird"
#   - circle-appview published => exact check names "circle-appview" and "Build circle-appview"
#   - no reusable-workflow prefix like "CI / catbird"
assert_main_check_names() {
  local label=$1 want_services=$2 want_has_changes=$3
  shift 3
  local out_file="$fixture/github_output"
  : > "$out_file"
  (
    cd "$git_repo"
    env -i PATH="$PATH" GITHUB_OUTPUT="$out_file" "$@" sh "$detect_script"
  )
  local got_services got_has_changes
  got_services=$(awk -F= '$1 == "services" {print $2}' "$out_file")
  got_has_changes=$(awk -F= '$1 == "has_changes" {print $2}' "$out_file")
  if [ "$got_services" != "$want_services" ] || [ "$got_has_changes" != "$want_has_changes" ]; then
    printf 'FAIL [%s]: expected services=%s has_changes=%s, got services=%s has_changes=%s\n' \
      "$label" "$want_services" "$want_has_changes" "$got_services" "$got_has_changes" >&2
    exit 1
  fi

  python3 - "$release_wf" "$label" "$got_services" "$got_has_changes" <<'PY'
import json
import re
import sys

wf_path, label, services_json, has_changes = sys.argv[1:5]
wf_text = open(wf_path, encoding="utf-8").read()
services = json.loads(services_json)

jobs_section = wf_text.split("\njobs:\n", 1)[1]
jobs = {}
current_id = None
buf = []
for line in jobs_section.splitlines():
    m = re.match(r"^  ([a-zA-Z0-9_-]+):\s*$", line)
    if m:
        if current_id is not None:
            jobs[current_id] = "\n".join(buf)
        current_id = m.group(1)
        buf = [line]
    elif current_id is not None:
        buf.append(line)
if current_id is not None:
    jobs[current_id] = "\n".join(buf)

def job_name_template(job_id):
    body = jobs[job_id]
    if "\n    uses:" in body:
        raise AssertionError(f"{label}: job {job_id} calls a reusable workflow and would emit prefixed check names")
    m = re.search(r"^\s{4}name:\s*(.+?)\s*$", body, re.MULTILINE)
    return m.group(1) if m else job_id

emitted = set()
if has_changes == "true":
    for svc in services:
        for job_id in ("test", "build"):
            name = job_name_template(job_id).replace("${{ matrix.service }}", svc)
            emitted.add(name)

for name in emitted:
    if " / " in name:
        raise AssertionError(f"{label}: emitted prefixed check name {name!r}")

expected = set()
for svc in services:
    expected.add(svc)
    expected.add(f"Build {svc}")

if emitted != expected:
    raise AssertionError(f"{label}: expected exact main check names {sorted(expected)}, got {sorted(emitted)}")
PY
}

both='["catbird","circle-appview"]'

# 1. Pull requests MUST always run both services (required checks never omitted).
for case_spec in \
  "pr-gateway-only:$catbird_only_sha" \
  "pr-circle-only:$circle_only_sha" \
  "pr-nest-security-only:$nest_security_only_sha" \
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

# 2. Push to main applies path optimization and emits exact unprefixed check names
#    required by the deployment verifier (catbird + Build catbird, circle-appview + Build circle-appview).
assert_main_check_names "release-binaries/push-gateway-only" '["catbird"]' "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$catbird_only_sha"
assert_main_check_names "release-binaries/push-circle-only" '["circle-appview"]' "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$circle_only_sha"
assert_main_check_names "release-binaries/push-docs-only" '[]' "false" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$docs_only_sha"
assert_main_check_names "release-binaries/push-both-services" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$both_sha"
assert_main_check_names "release-binaries/push-nest-security-only" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$nest_security_only_sha"
assert_main_check_names "release-binaries/push-provenance-conf" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$provenance_conf_sha"
assert_main_check_names "release-binaries/push-provenance-script" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$provenance_script_sha"
assert_main_check_names "release-binaries/push-toolchain-toml" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$toolchain_toml_sha"
assert_main_check_names "release-binaries/push-toolchain-script" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$toolchain_script_sha"
assert_main_check_names "release-binaries/push-workflow-change" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$workflow_sha"
assert_main_check_names "release-binaries/push-action-change" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="$base_sha" PUSH_AFTER_SHA="$action_sha"
assert_main_check_names "release-binaries/push-zero-sha-fallback" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="0000000000000000000000000000000000000000" PUSH_AFTER_SHA="$catbird_only_sha"
assert_main_check_names "release-binaries/push-missing-sha-fallback" "$both" "true" \
  EVENT_NAME=push INPUT_SERVICES="" PUSH_BEFORE_SHA="" PUSH_AFTER_SHA="$catbird_only_sha"

# 3. workflow_dispatch respects explicit service choices and manual all-service fallback
#    while emitting exact unprefixed check names on release-binaries.yml.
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

assert_main_check_names "release-binaries/dispatch-all-checks" "$both" "true" \
  EVENT_NAME=workflow_dispatch INPUT_SERVICES="all"
assert_main_check_names "release-binaries/dispatch-default-checks" "$both" "true" \
  EVENT_NAME=workflow_dispatch INPUT_SERVICES=""
assert_main_check_names "release-binaries/dispatch-catbird-checks" '["catbird"]' "true" \
  EVENT_NAME=workflow_dispatch INPUT_SERVICES="catbird"
assert_main_check_names "release-binaries/dispatch-circle-checks" '["circle-appview"]' "true" \
  EVENT_NAME=workflow_dispatch INPUT_SERVICES="circle-appview"

# 4. catbird-intel-e2e.yml token gate MUST fail closed when unset and pass when set.
summary_file="$fixture/intel_step_summary"
: > "$summary_file"
if env -i PATH="$PATH" GITHUB_STEP_SUMMARY="$summary_file" CATBIRD_INTEL_READ_TOKEN="" sh "$intel_token_script" >/dev/null 2>&1; then
  printf 'FAIL [catbird-intel-e2e/missing-token]: expected non-zero exit when CATBIRD_INTEL_READ_TOKEN is unset\n' >&2
  exit 1
fi
grep -q "failed closed" "$summary_file"
env -i PATH="$PATH" GITHUB_STEP_SUMMARY="$summary_file" CATBIRD_INTEL_READ_TOKEN="dummy-token" sh "$intel_token_script"

printf 'workflow service selection and exact main check name tests passed\n'
