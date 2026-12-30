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
  while IFS= read -r line; do
    local image
    image=$(awk '{print $2}' <<<"$line")
    if [[ "$image" != "$expected_tag" ]]; then
      fail "$rel builder image mismatch: expected $expected_tag (from rust-toolchain.toml), found '$image'"
    fi
  done <<<"$from_lines"
  printf '  %s FROM %s\n' "$rel" "$expected_tag"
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
  while IFS= read -r line; do
    local image
    image=$(sed -nE 's/^[[:space:]]*container:[[:space:]]*([^[:space:]#]+).*/\1/p' <<<"$line")
    if [[ "$image" != "$expected_container" ]]; then
      fail "$rel container image mismatch: expected $expected_container (from rust-toolchain.toml), found '$image'"
    fi
  done <<<"$container_lines"
  printf '  %s container: %s\n' "$rel" "$expected_container"
}

printf 'Checking Rust toolchain parity (rust-toolchain.toml channel = %s)\n' "$expected"
check_cargo_rust_version catbird/Cargo.toml
check_cargo_rust_version circle-appview/Cargo.toml
check_cargo_rust_version nest-security/Cargo.toml
check_release_workflow .github/workflows/release-binaries.yml
check_dockerfile catbird/Dockerfile
check_dockerfile circle-appview/Dockerfile
printf 'rust toolchain parity verified\n'
