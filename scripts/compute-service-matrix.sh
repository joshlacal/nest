#!/usr/bin/env bash
# Compute GitHub Actions service (and optional Dockerfile) matrices from
# event metadata and dorny/paths-filter outputs.
#
# Pull requests always retain both services so branch-protection required
# checks (catbird, circle-appview, Build catbird, Build circle-appview) run
# with full validation on every PR. Path-based narrowing applies only to
# non-PR events (such as push to main).
set -euo pipefail

include_dockerfiles=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --with-dockerfiles)
      include_dockerfiles=true
      ;;
    *)
      printf 'usage: %s [--with-dockerfiles]\n' "$0" >&2
      exit 2
      ;;
  esac
  shift
done

: "${GITHUB_OUTPUT:?GITHUB_OUTPUT must be set}"

event_name="${EVENT_NAME:-}"
shared="${SHARED:-}"
catbird="${CATBIRD:-}"
circle_appview="${CIRCLE_APPVIEW:-}"
catbird_dockerfile="${CATBIRD_DOCKERFILE:-}"
circle_appview_dockerfile="${CIRCLE_APPVIEW_DOCKERFILE:-}"

services=()
if [ "$event_name" = "pull_request" ] || [ "$event_name" = "workflow_dispatch" ] || [ "$shared" = "true" ]; then
  services=(catbird circle-appview)
else
  if [ "$catbird" = "true" ]; then
    services+=(catbird)
  fi
  if [ "$circle_appview" = "true" ]; then
    services+=(circle-appview)
  fi
fi

if [ "${#services[@]}" -gt 0 ]; then
  services_json=$(printf '%s\n' "${services[@]}" | jq -R . | jq -sc .)
  has_services=true
else
  services_json='[]'
  has_services=false
fi

if [ "$include_dockerfiles" = "true" ]; then
  dockerfiles=()
  if [ "$event_name" = "workflow_dispatch" ]; then
    dockerfiles=(catbird circle-appview)
  else
    if [ "$catbird_dockerfile" = "true" ]; then
      dockerfiles+=(catbird)
    fi
    if [ "$circle_appview_dockerfile" = "true" ]; then
      dockerfiles+=(circle-appview)
    fi
  fi

  if [ "${#dockerfiles[@]}" -gt 0 ]; then
    dockerfiles_json=$(printf '%s\n' "${dockerfiles[@]}" | jq -R . | jq -sc .)
    has_dockerfiles=true
  else
    dockerfiles_json='[]'
    has_dockerfiles=false
  fi

  {
    echo "services=$services_json"
    echo "has_services=$has_services"
    echo "dockerfiles=$dockerfiles_json"
    echo "has_dockerfiles=$has_dockerfiles"
  } >> "$GITHUB_OUTPUT"
else
  {
    echo "services=$services_json"
    echo "has_services=$has_services"
  } >> "$GITHUB_OUTPUT"
fi
