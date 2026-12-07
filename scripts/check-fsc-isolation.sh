#!/usr/bin/env bash
# Proves on a running stack that every FSC listener answers only on the
# network of the Inway that publishes it (#700, docs/fsc-service-isolation.md).
#
# For each listener below it connects to the container's address on every
# network the container is on, from a throwaway container on that network.
# The port must be open on the listed Inway networks and closed on all the
# others. A service that is not running (another profile) is skipped.
#
# Needs a running stack, docker and the gbo-demo/pki-tools:local image that
# the fsc seed targets build. Run from anywhere: make check-fsc-isolation.
set -euo pipefail
cd "$(dirname "$0")/.."

FSC_PROJECT_NAME="${FSC_PROJECT_NAME:-fsc-infra}"
PROBE_IMAGE="${PROBE_IMAGE:-gbo-demo/pki-tools:local}"

# service | port | Inway networks that may reach it
LISTENERS="
consent-register|4012|cr-inway-services
consent-portal-backend|4013|cr-inway-services
data-usage-index|4019|cr-inway-services
data-usage-index|4020|cr-inway-services
bron-sidecar|4011|bd-inway-services
lvg-sidecar|4011|bd-inway-services
brp-sidecar|4011|bd-inway-services brp-inway-services
logboek-levering-bd|4018|bd-inway-services
logboek-levering-lvg|4018|bd-inway-services
logboek-levering-brp|4018|brp-inway-services
graphql-server|4100|bd-inway-services
brp-graphql-server|4101|bd-inway-services
"

failures=0
checked=0
while IFS='|' read -r service port allowed; do
  [ -n "$service" ] || continue
  container=$(docker compose ps -q "$service" 2>/dev/null || true)
  if [ -z "$container" ]; then
    echo "skip  $service: not running"
    continue
  fi
  while read -r network ip; do
    [ -n "$network" ] && [ -n "$ip" ] || continue
    key="${network#"${FSC_PROJECT_NAME}"_}"
    want=closed
    for a in $allowed; do [ "$key" = "$a" ] && want=open; done
    if docker run --rm --network "$network" --entrypoint bash "$PROBE_IMAGE" \
        -c "timeout 3 bash -c '</dev/tcp/$ip/$port'" >/dev/null 2>&1; then
      got=open
    else
      got=closed
    fi
    checked=$((checked + 1))
    if [ "$got" = "$want" ]; then
      printf 'ok    %-24s :%s %-6s on %s\n' "$service" "$port" "$got" "$network"
    else
      printf 'FAIL  %-24s :%s %-6s on %s (want %s)\n' "$service" "$port" "$got" "$network" "$want"
      failures=$((failures + 1))
    fi
  done < <(docker inspect "$container" \
    --format '{{range $n, $e := .NetworkSettings.Networks}}{{$n}} {{$e.IPAddress}}{{"\n"}}{{end}}')
done <<<"$LISTENERS"

echo "$checked probes, $failures failed"
[ "$failures" -eq 0 ]
