#!/usr/bin/env bash
# Exercise the release check against isolated service manifests beside the pinned SDKs.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir "$fixture/nest"
cp -R "$repo/scripts" "$fixture/nest/"
mkdir -p "$fixture/nest/nest-security/src"
cp "$repo/nest-security/Cargo.toml" "$fixture/nest/nest-security/"
touch "$fixture/nest/nest-security/src/lib.rs"
for service in catbird circle-appview; do
  mkdir -p "$fixture/nest/$service/src"
  cp "$repo/$service/"Cargo.{toml,lock} "$fixture/nest/$service/"
  touch "$fixture/nest/$service/src/main.rs"
done
chat_defs=blue/catbird/chat/blue.catbird.chat.defs.json
mirror="$fixture/nest/catbird/lexicon/$chat_defs"
mkdir -p "$(dirname "$mirror")"
cp "$repo/catbird/lexicon/$chat_defs" "$mirror"
ln -s "$repo/../Petrel" "$fixture/Petrel"
ln -s "$repo/../PetrelCatbird" "$fixture/PetrelCatbird"
manifest="$fixture/nest/scripts/canonical-sibling-provenance.conf"
verify="$fixture/nest/scripts/check-canonical-sibling-provenance.sh"

"$verify"
expect_failure() {
  local reason=$1
  shift
  if "$verify" "$@" >"$fixture/stdout" 2>"$fixture/stderr"; then
    printf 'expected provenance failure: %s\n' "$reason" >&2; exit 1
  fi
  grep -Fq "$reason" "$fixture/stderr" || { cat "$fixture/stderr" >&2; exit 1; }
}
printf '\n' >>"$mirror"
expect_failure 'chat definitions differ from pinned PetrelCatbird' catbird
cp "$repo/catbird/lexicon/$chat_defs" "$mirror"
expect_failure 'usage:' --manifest /tmp/untrusted
for pair in 'PETREL_COMMIT Petrel' 'PETREL_CATBIRD_COMMIT PetrelCatbird'; do
  read -r key name <<< "$pair"
  sed "s/^${key}=.*/${key}=0000000000000000000000000000000000000000/" "$repo/scripts/canonical-sibling-provenance.conf" >"$manifest"
  expect_failure "$name provenance mismatch"
done
cp "$repo/scripts/canonical-sibling-provenance.conf" "$manifest"
for service in catbird circle-appview; do
  printf '\n' >>"$fixture/nest/$service/Cargo.lock"
  expect_failure "$service/Cargo.lock provenance mismatch" "$service"
  cp "$repo/$service/Cargo.lock" "$fixture/nest/$service/Cargo.lock"
done
ln -s "$repo/../PetrelCatbird" "$fixture/PetrelCatbird-alt"
sed 's#../../PetrelCatbird/rust#../../PetrelCatbird-alt/rust#g' "$repo/catbird/Cargo.toml" >"$fixture/nest/catbird/Cargo.toml"
expect_failure 'outside its pinned sibling' catbird
printf 'canonical sibling provenance guard test passed\n'
