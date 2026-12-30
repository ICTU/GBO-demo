#!/usr/bin/env bash
# Creates the Docker networks the AppHost isolates services on, next to
# Aspire's own network. Run by the AppHost; a network that exists is kept.
#
#   aspire/scripts/networks.sh <network>...
#
# The AppHost publishes a service's port through one of its networks with
# gw-priority, which Docker Engine 28 (API 1.48) introduced.
set -euo pipefail

api=$(docker version --format '{{.Server.APIVersion}}') || {
  echo "cannot reach the Docker daemon" >&2
  exit 1
}
if [ "${api%%.*}" -eq 1 ] && [ "${api#*.}" -lt 48 ]; then
  echo "Docker Engine 28 or newer is needed (API 1.48; this one is $api)" >&2
  exit 1
fi

for network in "$@"; do
  if docker network inspect "$network" >/dev/null 2>&1; then
    echo "-> $network exists"
  else
    docker network create "$network" >/dev/null
    echo "-> created $network"
  fi
done
