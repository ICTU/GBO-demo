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
# source API and FSC listener by name, and each published host port of a
# source API through the network's gateway: none may answer. A service that is
# not running (another profile) is skipped.
#
# A Docker or Compose error, or a probe container that does not run, fails the
# check; so does a run in which no probe ran. Exit status: 0 isolated, 1 a
# listener is reachable where it must not be, 2 the check could not run.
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

CONSUMERS="dienstverlener-backend ir-backend integrator-backend"
TARGETS="graphql-server:4000 brp-graphql-server:4001 lvg-graphql-server:4008
bron-sidecar:4011 brp-sidecar:4011 lvg-sidecar:4011
consent-register:4012 consent-portal-backend:4013
data-usage-index:4019 data-usage-index:4020
logboek-levering-bd:4018 logboek-levering-brp:4018 logboek-levering-lvg:4018
graphql-server.bd-inway:4100 consent-register.cr-inway:4012"
# Source APIs whose port the stack publishes on the Docker host.
PUBLISHED_SOURCES="graphql-server brp-graphql-server lvg-graphql-server"

die() {
  echo "ERROR $*" >&2
  exit 2
}

# container_of SERVICE: the container id, or nothing when it is not running.
# A Compose error stops the check rather than reading as "not running".
container_of() {
  docker compose ps -q "$1" || die "docker compose ps $1 failed"
}

# probe NETWORK HOST:PORT...: from a throwaway container on NETWORK, prints
# "open HOST:PORT" or "closed HOST:PORT" for each target. Fails when the probe
# container does not run or does not answer for every target, so a Docker
# error never reads as a closed port.
probe() {
  local network=$1
  shift
  local script="" out
  for target in "$@"; do
    script+="if timeout 3 bash -c '</dev/tcp/${target%:*}/${target##*:}' 2>/dev/null; then echo 'open $target'; else echo 'closed $target'; fi;"
  done
  out=$(docker run --rm --network "$network" --entrypoint bash "$PROBE_IMAGE" -c "$script") ||
    die "probe container on $network did not run"
  [ "$(grep -cE '^(open|closed) ' <<<"$out")" -eq "$#" ] ||
    die "probe on $network answered for fewer targets than asked: $out"
  printf '%s\n' "$out"
}

docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon"
docker image inspect "$PROBE_IMAGE" >/dev/null 2>&1 ||
  die "probe image $PROBE_IMAGE is missing; run make fsc-up or set PROBE_IMAGE"

failures=0
checked=0
while IFS='|' read -r service port allowed; do
  [ -n "$service" ] || continue
  container=$(container_of "$service")
  if [ -z "$container" ]; then
    echo "skip  $service: not running"
    continue
  fi
  networks=$(docker inspect "$container" \
    --format '{{range $n, $e := .NetworkSettings.Networks}}{{$n}} {{$e.IPAddress}}{{"\n"}}{{end}}') ||
    die "docker inspect $service failed"
  while read -r network ip; do
    [ -n "$network" ] && [ -n "$ip" ] || continue
    want=closed
    for a in $allowed; do
      case "$network" in *_"$a") want=open ;; esac
    done
    got=$(probe "$network" "$ip:$port") || exit 2
    got=${got%% *}
    checked=$((checked + 1))
    if [ "$got" = "$want" ]; then
      printf 'ok    %-24s :%s %-6s on %s\n' "$service" "$port" "$got" "$network"
    else
      printf 'FAIL  %-24s :%s %-6s on %s (want %s)\n' "$service" "$port" "$got" "$network" "$want"
      failures=$((failures + 1))
    fi
  done <<<"$networks"
done <<<"$LISTENERS"

# Published host ports of the source APIs, as HOST_PORT values.
host_ports=""
for service in $PUBLISHED_SOURCES; do
  container=$(container_of "$service")
  [ -n "$container" ] || continue
  ports=$(docker inspect "$container" \
    --format '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{.HostPort}} {{end}}{{end}}') ||
    die "docker inspect $service failed"
  for p in $ports; do
    case " $host_ports " in *" $p "*) ;; *) host_ports="$host_ports $p" ;; esac
  done
done

# The consumer's view: from every network a service provider backend is on,
# no source API, sidecar or FSC listener answers, by service name or by alias,
# and no published source API port answers through the network's gateway.
for consumer in $CONSUMERS; do
  container=$(container_of "$consumer")
  [ -n "$container" ] || { echo "skip  $consumer: not running"; continue; }
  networks=$(docker inspect "$container" \
    --format '{{range $n, $e := .NetworkSettings.Networks}}{{$n}} {{end}}') ||
    die "docker inspect $consumer failed"
  for network in $networks; do
    gateway=$(docker network inspect "$network" \
      --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}') ||
      die "docker network inspect $network failed"
    targets=$TARGETS
    for g in $gateway; do
      for p in $host_ports; do targets="$targets $g:$p"; done
    done
    # shellcheck disable=SC2086 # one target per word
    result=$(probe "$network" $targets) || exit 2
    open=$(awk '$1 == "open" { print $2 }' <<<"$result")
    checked=$((checked + 1))
    if [ -z "$open" ]; then
      printf 'ok    %-24s reaches none of them on %s (%s targets)\n' "$consumer" "$network" \
        "$(wc -l <<<"$result" | tr -d ' ')"
    else
      printf 'FAIL  %-24s reaches %s on %s\n' "$consumer" "$(echo $open)" "$network"
      failures=$((failures + 1))
    fi
  done
done

echo "$checked probes, $failures failed"
[ "$checked" -gt 0 ] || die "no probe ran; is the stack up?"
[ "$failures" -eq 0 ]
