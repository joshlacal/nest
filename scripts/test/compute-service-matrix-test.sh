#!/usr/bin/env bash
# Exercise scripts/compute-service-matrix.sh across single-service, shared,
# and documentation-only inputs for pull_request, push, and workflow_dispatch.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
script="$repo/scripts/compute-service-matrix.sh"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

assert_output() {
  local label=$1
  local mode=$2
  local expected=$3
  local out="$tmpdir/github_output"
  : > "$out"

  if [ "$mode" = "with-dockerfiles" ]; then
    GITHUB_OUTPUT="$out" "$script" --with-dockerfiles
  else
    GITHUB_OUTPUT="$out" "$script"
  fi

  local actual
  actual=$(cat "$out")
  if [ "$actual" != "$expected" ]; then
    printf 'FAIL [%s]:\nexpected:\n%s\nactual:\n%s\n' "$label" "$expected" "$actual" >&2
    exit 1
  fi
}

# --- pull_request: always retains both service rows for every PR ---

# Gateway-only PR (release-binaries mode)
EVENT_NAME=pull_request SHARED=false CATBIRD=true CIRCLE_APPVIEW=false \
  assert_output "pr/gateway-only/release" default \
$'services=["catbird","circle-appview"]\nhas_services=true'

# Gateway-only PR (nest-ci mode, with Dockerfile unchanged)
EVENT_NAME=pull_request SHARED=false CATBIRD=true CIRCLE_APPVIEW=false \
  CATBIRD_DOCKERFILE=false CIRCLE_APPVIEW_DOCKERFILE=false \
  assert_output "pr/gateway-only/ci" with-dockerfiles \
$'services=["catbird","circle-appview"]\nhas_services=true\ndockerfiles=[]\nhas_dockerfiles=false'

# Gateway-only PR (nest-ci mode, with gateway Dockerfile changed)
EVENT_NAME=pull_request SHARED=false CATBIRD=true CIRCLE_APPVIEW=false \
  CATBIRD_DOCKERFILE=true CIRCLE_APPVIEW_DOCKERFILE=false \
  assert_output "pr/gateway-only-dockerfile/ci" with-dockerfiles \
$'services=["catbird","circle-appview"]\nhas_services=true\ndockerfiles=["catbird"]\nhas_dockerfiles=true'

# Circle-only PR (release-binaries mode)
EVENT_NAME=pull_request SHARED=false CATBIRD=false CIRCLE_APPVIEW=true \
  assert_output "pr/circle-only/release" default \
$'services=["catbird","circle-appview"]\nhas_services=true'

# Circle-only PR (nest-ci mode, with Circle Dockerfile changed)
EVENT_NAME=pull_request SHARED=false CATBIRD=false CIRCLE_APPVIEW=true \
  CATBIRD_DOCKERFILE=false CIRCLE_APPVIEW_DOCKERFILE=true \
  assert_output "pr/circle-only-dockerfile/ci" with-dockerfiles \
$'services=["catbird","circle-appview"]\nhas_services=true\ndockerfiles=["circle-appview"]\nhas_dockerfiles=true'

# Shared change PR (both modes)
EVENT_NAME=pull_request SHARED=true CATBIRD=false CIRCLE_APPVIEW=false \
  assert_output "pr/shared/release" default \
$'services=["catbird","circle-appview"]\nhas_services=true'

EVENT_NAME=pull_request SHARED=true CATBIRD=false CIRCLE_APPVIEW=false \
  CATBIRD_DOCKERFILE=false CIRCLE_APPVIEW_DOCKERFILE=false \
  assert_output "pr/shared/ci" with-dockerfiles \
$'services=["catbird","circle-appview"]\nhas_services=true\ndockerfiles=[]\nhas_dockerfiles=false'

# Documentation-only PR (both modes: still retains both service rows)
EVENT_NAME=pull_request SHARED=false CATBIRD=false CIRCLE_APPVIEW=false \
  assert_output "pr/docs-only/release" default \
$'services=["catbird","circle-appview"]\nhas_services=true'

EVENT_NAME=pull_request SHARED=false CATBIRD=false CIRCLE_APPVIEW=false \
  CATBIRD_DOCKERFILE=false CIRCLE_APPVIEW_DOCKERFILE=false \
  assert_output "pr/docs-only/ci" with-dockerfiles \
$'services=["catbird","circle-appview"]\nhas_services=true\ndockerfiles=[]\nhas_dockerfiles=false'

# --- push (non-PR): path-based matrix narrowing applies ---

# Gateway-only push
EVENT_NAME=push SHARED=false CATBIRD=true CIRCLE_APPVIEW=false \
  assert_output "push/gateway-only/release" default \
$'services=["catbird"]\nhas_services=true'

EVENT_NAME=push SHARED=false CATBIRD=true CIRCLE_APPVIEW=false \
  CATBIRD_DOCKERFILE=true CIRCLE_APPVIEW_DOCKERFILE=false \
  assert_output "push/gateway-only/ci" with-dockerfiles \
$'services=["catbird"]\nhas_services=true\ndockerfiles=["catbird"]\nhas_dockerfiles=true'

# Circle-only push
EVENT_NAME=push SHARED=false CATBIRD=false CIRCLE_APPVIEW=true \
  assert_output "push/circle-only/release" default \
$'services=["circle-appview"]\nhas_services=true'

EVENT_NAME=push SHARED=false CATBIRD=false CIRCLE_APPVIEW=true \
  CATBIRD_DOCKERFILE=false CIRCLE_APPVIEW_DOCKERFILE=true \
  assert_output "push/circle-only/ci" with-dockerfiles \
$'services=["circle-appview"]\nhas_services=true\ndockerfiles=["circle-appview"]\nhas_dockerfiles=true'

# Both services push
EVENT_NAME=push SHARED=false CATBIRD=true CIRCLE_APPVIEW=true \
  assert_output "push/both-services/release" default \
$'services=["catbird","circle-appview"]\nhas_services=true'

# Shared change push
EVENT_NAME=push SHARED=true CATBIRD=false CIRCLE_APPVIEW=false \
  assert_output "push/shared/release" default \
$'services=["catbird","circle-appview"]\nhas_services=true'

EVENT_NAME=push SHARED=true CATBIRD=false CIRCLE_APPVIEW=false \
  CATBIRD_DOCKERFILE=false CIRCLE_APPVIEW_DOCKERFILE=false \
  assert_output "push/shared/ci" with-dockerfiles \
$'services=["catbird","circle-appview"]\nhas_services=true\ndockerfiles=[]\nhas_dockerfiles=false'

# Documentation-only / non-service push
EVENT_NAME=push SHARED=false CATBIRD=false CIRCLE_APPVIEW=false \
  assert_output "push/docs-only/release" default \
$'services=[]\nhas_services=false'

EVENT_NAME=push SHARED=false CATBIRD=false CIRCLE_APPVIEW=false \
  CATBIRD_DOCKERFILE=false CIRCLE_APPVIEW_DOCKERFILE=false \
  assert_output "push/docs-only/ci" with-dockerfiles \
$'services=[]\nhas_services=false\ndockerfiles=[]\nhas_dockerfiles=false'

# --- workflow_dispatch: always runs full matrix ---

EVENT_NAME=workflow_dispatch SHARED="" CATBIRD="" CIRCLE_APPVIEW="" \
  assert_output "workflow_dispatch/release" default \
$'services=["catbird","circle-appview"]\nhas_services=true'

EVENT_NAME=workflow_dispatch SHARED="" CATBIRD="" CIRCLE_APPVIEW="" \
  CATBIRD_DOCKERFILE="" CIRCLE_APPVIEW_DOCKERFILE="" \
  assert_output "workflow_dispatch/ci" with-dockerfiles \
$'services=["catbird","circle-appview"]\nhas_services=true\ndockerfiles=["catbird","circle-appview"]\nhas_dockerfiles=true'

# Unknown flag rejected
if GITHUB_OUTPUT="$tmpdir/github_output" "$script" --bogus >/dev/null 2>&1; then
  printf 'FAIL [unknown-flag]: expected non-zero exit\n' >&2
  exit 1
fi

printf 'compute service matrix tests passed\n'
