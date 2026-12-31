#!/usr/bin/env bash
# Verify that rust-toolchain.toml, service Cargo.toml manifests, release
# workflow container tags, and service Dockerfiles all pin the same Rust version.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
toolchain_file="$repo_root/rust-toolchain.toml"

fail() {
  printf 'rust toolchain parity check FAILED: %s\n' "$*" >&2
  exit 1
}

[[ -f "$toolchain_file" ]] || fail "missing $toolchain_file"

expected=$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$toolchain_file" | head -n1)
if [[ ! "$expected" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  fail "rust-toolchain.toml channel must be a pinned X.Y.Z version (found: '${expected:-<missing>}')"
fi

check_cargo_rust_version() {
  local rel=$1
  local file="$repo_root/$rel"
  [[ -f "$file" ]] || fail "missing $rel"
  local actual
  actual=$(sed -nE 's/^[[:space:]]*rust-version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$file" | head -n1)
  if [[ "$actual" != "$expected" ]]; then
    fail "$rel rust-version mismatch: expected $expected (from rust-toolchain.toml), found '${actual:-<missing>}'"
  fi
  printf '  %s rust-version = %s\n' "$rel" "$actual"
}

matches_expected_image() {
  local actual=$1
  local expected_tag=$2
  if [[ "$actual" == "$expected_tag" ]]; then
    return 0
  fi
  if [[ "$actual" == "${expected_tag}@sha256:"* ]]; then
    local digest=${actual#"${expected_tag}@sha256:"}
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]]
    return
  fi
  return 1
}

check_dockerfile() {
  local rel=$1
  local file="$repo_root/$rel"
  [[ -f "$file" ]] || fail "missing $rel"
  local expected_tag="rust:${expected}-slim-bookworm"
  local from_lines
  from_lines=$(grep -E '^[[:space:]]*FROM[[:space:]]+rust:' "$file" || true)
  if [[ -z "$from_lines" ]]; then
    fail "$rel is missing a FROM rust:<version> builder stage"
  fi
  local matched_image=""
  while IFS= read -r line; do
    local image
    image=$(awk '{print $2}' <<<"$line")
    if ! matches_expected_image "$image" "$expected_tag"; then
      fail "$rel builder image mismatch: expected $expected_tag (or with valid @sha256 digest, from rust-toolchain.toml), found '$image'"
    fi
    matched_image=$image
  done <<<"$from_lines"
  printf '  %s FROM %s\n' "$rel" "$matched_image"
}

check_release_workflow() {
  local rel=$1
  local file="$repo_root/$rel"
  [[ -f "$file" ]] || fail "missing $rel"
  local expected_container="rust:${expected}-bookworm"
  local container_lines
  container_lines=$(grep -E '^[[:space:]]*container:[[:space:]]*rust:' "$file" || true)
  if [[ -z "$container_lines" ]]; then
    fail "$rel is missing a container: rust:<version>-bookworm entry"
  fi
  local matched_image=""
  while IFS= read -r line; do
    local image
    image=$(sed -nE 's/^[[:space:]]*container:[[:space:]]*([^[:space:]#]+).*/\1/p' <<<"$line")
    if ! matches_expected_image "$image" "$expected_container"; then
      fail "$rel container image mismatch: expected $expected_container (or with valid @sha256 digest, from rust-toolchain.toml), found '$image'"
    fi
    matched_image=$image
  done <<<"$container_lines"
  printf '  %s container: %s\n' "$rel" "$matched_image"
}

printf 'Checking Rust toolchain parity (rust-toolchain.toml channel = %s)\n' "$expected"
check_cargo_rust_version catbird/Cargo.toml
check_cargo_rust_version circle-appview/Cargo.toml
check_cargo_rust_version nest-security/Cargo.toml
check_release_workflow .github/workflows/release-binaries.yml
check_dockerfile catbird/Dockerfile
check_dockerfile circle-appview/Dockerfile
printf 'rust toolchain parity verified\n'
