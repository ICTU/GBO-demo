#!/usr/bin/env bash
# Wipes the local FSC network: its certificates, contracts and databases.
# Stop the AppHost first. The next `aspire run` bootstraps it from scratch.
#
#   aspire/scripts/fsc-clean.sh
#
# The certificates are written by containers as root or uid 10001, which the
# host user cannot delete without sudo under rootful or rootless Docker, so
# they are deleted from a container of the pki-tools image that wrote them.
set -euo pipefail

cd "$(dirname "$0")/../.."

volume=gbo-fsc-postgres-data

# New certificates with the old database break every FSC call: the contracts in
# it name the old ones. So nothing is removed while a container still uses the
# volume, and the volume goes first.
in_use=$({
  docker ps -aq --filter label=com.docker.compose.project=gbo-demo-aspire
  docker ps -aq --filter "volume=$volume"
} | sort -u)
if [ -n "$in_use" ]; then
  echo "ERROR: containers of the AppHost still exist; nothing was removed." >&2
  echo "Stop the AppHost and wait until this prints nothing (aspire stop returns before they are gone):" >&2
  echo "  docker ps -aq --filter label=com.docker.compose.project=gbo-demo-aspire" >&2
  docker ps -a --filter "volume=$volume" --format '  uses the database volume: {{.Names}} ({{.Status}})' >&2
  exit 1
fi

# Contracts and peer state live in the FSC Postgres volume.
if [ -n "$(docker volume ls -q --filter "name=^${volume}\$")" ]; then
  docker volume rm "$volume" >/dev/null
  echo "-> removed the FSC database volume"
fi

files=(
  fsc-infra/pki/ca/*.pem fsc-infra/pki/ca/*.csr
  fsc-infra/directory-peer/pki/org/*.pem fsc-infra/directory-peer/pki/internal/*.pem
  fsc-infra/directory-ui/pki/org/*.pem
  fsc-infra/orgs/*/pki/org/*.pem fsc-infra/orgs/*/pki/internal/*.pem
  services/openftv-pdp/certs/*.pem
)
existing=()
for f in "${files[@]}"; do
  [ -e "$f" ] && existing+=("$f")
done
if [ "${#existing[@]}" -gt 0 ]; then
  docker run --rm --pull=never -v "$PWD:/work" -w /work gbo-demo/pki-tools:local rm -f "${existing[@]}"
  echo "-> removed ${#existing[@]} certificate files"
fi
