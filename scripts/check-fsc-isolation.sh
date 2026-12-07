#!/usr/bin/env bash
# Proves on a running stack that every FSC listener answers only on the
# network of the Inway that publishes it, and that the source APIs answer
# only on sources, not on backend where the service providers are (#700,
# REQ-81, docs/fsc-service-isolation.md).
#
# For each listener below it connects to the container's address on every
# network the container is on, from a throwaway container on that network.
# The port must be open on the listed networks and closed on all the others.
# Then, from every network of the service provider backends, it tries each
# source API and FSC listener by name: none may answer. A service that is not
# running (another profile) is skipped.
#
# Needs a running stack, docker and the gbo-demo/pki-tools:local image that
# the fsc seed targets build. Run from anywhere: make check-fsc-isolation.
set -euo pipefail
cd "$(dirname "$0")/.."

PROBE_IMAGE="${PROBE_IMAGE:-gbo-demo/pki-tools:local}"

# service | port | networks that may reach it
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
graphql-server|4000|sources bd-inway-services
brp-graphql-server|4001|sources bd-inway-services
lvg-graphql-server|4008|sources
"
# The API port of a graphql-server with a metadata listener binds to every
# interface, so its Inway's network reaches it too; an Inway forwards only to
# the endpoints its Controller registered (docs/fsc-service-isolation.md).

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
    want=closed
    for a in $allowed; do
      case "$network" in *_"$a") want=open ;; esac
    done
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

# The consumer's view: from every network a service provider backend is on,
# no source API, sidecar or FSC listener answers, by service name or by alias.
CONSUMERS="dienstverlener-backend ir-backend integrator-backend"
TARGETS="graphql-server:4000 brp-graphql-server:4001 lvg-graphql-server:4008
bron-sidecar:4011 brp-sidecar:4011 lvg-sidecar:4011
consent-register:4012 consent-portal-backend:4013
data-usage-index:4019 data-usage-index:4020
logboek-levering-bd:4018 logboek-levering-brp:4018 logboek-levering-lvg:4018
graphql-server.bd-inway:4100 consent-register.cr-inway:4012"
for consumer in $CONSUMERS; do
  container=$(docker compose ps -q "$consumer" 2>/dev/null || true)
  [ -n "$container" ] || { echo "skip  $consumer: not running"; continue; }
  for network in $(docker inspect "$container" \
      --format '{{range $n, $e := .NetworkSettings.Networks}}{{$n}} {{end}}'); do
    probe=""
    for target in $TARGETS; do
      probe="$probe timeout 3 bash -c '</dev/tcp/${target%:*}/${target#*:}' 2>/dev/null && echo $target;"
    done
    open=$(docker run --rm --network "$network" --entrypoint bash "$PROBE_IMAGE" -c "$probe" 2>/dev/null || true)
    checked=$((checked + 1))
    if [ -z "$open" ]; then
      printf 'ok    %-24s reaches none of them on %s\n' "$consumer" "$network"
    else
      printf 'FAIL  %-24s reaches %s on %s\n' "$consumer" "$(echo $open)" "$network"
      failures=$((failures + 1))
    fi
  done
done

echo "$checked probes, $failures failed"
[ "$failures" -eq 0 ]
