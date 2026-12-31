#!/usr/bin/env bash
# Exercise the Rust toolchain parity guard against isolated fixture copies.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT

mkdir -p "$fixture/scripts" "$fixture/catbird" "$fixture/circle-appview" "$fixture/nest-security" "$fixture/.github/workflows"
cp "$repo/rust-toolchain.toml" "$fixture/rust-toolchain.toml"
cp "$repo/scripts/check-rust-toolchain.sh" "$fixture/scripts/check-rust-toolchain.sh"
cp "$repo/catbird/Cargo.toml" "$fixture/catbird/Cargo.toml"
cp "$repo/circle-appview/Cargo.toml" "$fixture/circle-appview/Cargo.toml"
cp "$repo/nest-security/Cargo.toml" "$fixture/nest-security/Cargo.toml"
cp "$repo/catbird/Dockerfile" "$fixture/catbird/Dockerfile"
cp "$repo/circle-appview/Dockerfile" "$fixture/circle-appview/Dockerfile"
cp "$repo/.github/workflows/release-binaries.yml" "$fixture/.github/workflows/release-binaries.yml"

verify="$fixture/scripts/check-rust-toolchain.sh"
# Positive fixture: repository baseline with pinned @sha256 digests
"$verify" >/dev/null

# Positive fixture: exact expected tags without @sha256 digests
sed -E 's/@sha256:[0-9a-f]{64}//' "$repo/catbird/Dockerfile" >"$fixture/catbird/Dockerfile"
sed -E 's/@sha256:[0-9a-f]{64}//' "$repo/circle-appview/Dockerfile" >"$fixture/circle-appview/Dockerfile"
sed -E 's/(container:[[:space:]]*rust:[^[:space:]#@]+)@sha256:[0-9a-f]{64}/\1/' \
  "$repo/.github/workflows/release-binaries.yml" >"$fixture/.github/workflows/release-binaries.yml"
"$verify" >/dev/null
cp "$repo/catbird/Dockerfile" "$fixture/catbird/Dockerfile"
cp "$repo/circle-appview/Dockerfile" "$fixture/circle-appview/Dockerfile"
cp "$repo/.github/workflows/release-binaries.yml" "$fixture/.github/workflows/release-binaries.yml"

expect_failure() {
  local reason=$1
  if "$verify" >"$fixture/stdout" 2>"$fixture/stderr"; then
    printf 'expected toolchain parity failure: %s\n' "$reason" >&2
    exit 1
  fi
  grep -Fq "$reason" "$fixture/stderr" || {
    printf 'missing expected error "%s"; got:\n' "$reason" >&2
    cat "$fixture/stderr" >&2
    exit 1
  }
}

sed 's/rust:1\.97\.1-slim-bookworm/rust:1.100.0-slim-bookworm/' "$repo/catbird/Dockerfile" >"$fixture/catbird/Dockerfile"
expect_failure 'catbird/Dockerfile builder image mismatch'
cp "$repo/catbird/Dockerfile" "$fixture/catbird/Dockerfile"

sed 's/rust:1\.97\.1-slim-bookworm/rust:1.90-slim-bookworm/' "$repo/circle-appview/Dockerfile" >"$fixture/circle-appview/Dockerfile"
expect_failure 'circle-appview/Dockerfile builder image mismatch'
cp "$repo/circle-appview/Dockerfile" "$fixture/circle-appview/Dockerfile"

sed -E 's/@sha256:[0-9a-f]{64}/@sha256:not-a-valid-digest/' "$repo/catbird/Dockerfile" >"$fixture/catbird/Dockerfile"
expect_failure 'catbird/Dockerfile builder image mismatch'
cp "$repo/catbird/Dockerfile" "$fixture/catbird/Dockerfile"

sed -E 's/@sha256:[0-9a-f]{64}/@sha256:2775a09d/' "$repo/circle-appview/Dockerfile" >"$fixture/circle-appview/Dockerfile"
expect_failure 'circle-appview/Dockerfile builder image mismatch'
cp "$repo/circle-appview/Dockerfile" "$fixture/circle-appview/Dockerfile"

sed 's/rust:1\.97\.1-bookworm/rust:1.96.0-bookworm/' "$repo/.github/workflows/release-binaries.yml" >"$fixture/.github/workflows/release-binaries.yml"
expect_failure '.github/workflows/release-binaries.yml container image mismatch'
cp "$repo/.github/workflows/release-binaries.yml" "$fixture/.github/workflows/release-binaries.yml"

sed -E 's/(container:[[:space:]]*rust:[^[:space:]#@]+)@sha256:[0-9a-f]{64}/\1@sha256:deadbeef/' \
  "$repo/.github/workflows/release-binaries.yml" >"$fixture/.github/workflows/release-binaries.yml"
expect_failure '.github/workflows/release-binaries.yml container image mismatch'
cp "$repo/.github/workflows/release-binaries.yml" "$fixture/.github/workflows/release-binaries.yml"

sed 's/rust-version = "1\.97\.1"/rust-version = "1.96.0"/' "$repo/catbird/Cargo.toml" >"$fixture/catbird/Cargo.toml"
expect_failure 'catbird/Cargo.toml rust-version mismatch'
cp "$repo/catbird/Cargo.toml" "$fixture/catbird/Cargo.toml"

sed 's/rust-version = "1\.97\.1"/rust-version = "1.96.0"/' "$repo/circle-appview/Cargo.toml" >"$fixture/circle-appview/Cargo.toml"
expect_failure 'circle-appview/Cargo.toml rust-version mismatch'
cp "$repo/circle-appview/Cargo.toml" "$fixture/circle-appview/Cargo.toml"

sed 's/rust-version = "1\.97\.1"/rust-version = "1.96.0"/' "$repo/nest-security/Cargo.toml" >"$fixture/nest-security/Cargo.toml"
expect_failure 'nest-security/Cargo.toml rust-version mismatch'
cp "$repo/nest-security/Cargo.toml" "$fixture/nest-security/Cargo.toml"

printf 'rust toolchain parity guard test passed\n'
