#!/usr/bin/env bash
# Proves on a running AppHost that every FSC listener answers only on the
# network of the Inway that publishes it, and that the source APIs and the
# delivery logbooks' write APIs answer only on their own organisation's source
# network: not on Aspire's network, which every container is on, and not on a
# network another organisation is on (REQ-81,
# docs/fsc-service-isolation.md). The same for the APIs that have no login of
# their own: the DvTP onboarding register, with its admin forms, and the
# internal APIs of the credential issuer and the test relying party.
#
# For each listener below it connects to the container's address on every
# network the container is on, from a throwaway container on that network.
# The port must be open on the listed networks and closed on all the others,
# and the container must be on every listed network.
# Then it checks that the source APIs publish their port on the host's
# loopback address only. From every network of the service provider backends
# it tries each of these listeners by name: none may answer. Last,
# from every network of each source organisation's containers, it tries the
# source APIs and delivery logbooks of the other organisations: none may
# answer. A service that is not running (another profile) is skipped.
#
# A Docker error, or a probe container that does not run, fails the
# check; so does a run in which no probe ran. Exit status: 0 isolated, 1 a
# listener is reachable where it must not be or missing where it must answer,
# 2 the check could not run.
#
# Needs a running AppHost (aspire run, in aspire/), docker and the
# gbo-demo/pki-tools:local image that the AppHost builds. Run from anywhere.
set -euo pipefail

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
graphql-server|4000|bd-source
brp-graphql-server|4001|brp-source
lvg-graphql-server|4008|lvg-source
logboek-levering-bd|4016|bd-source
logboek-levering-brp|4016|brp-source
logboek-levering-lvg|4016|lvg-source
dvtp-onboarding-register|4015|dvtp-onboarding
eudi-credential-issuer|8081|eudi-internal
test-relying-party|8081|eudi-internal
test-pid-source|8080|eudi-internal
"

CONSUMERS="dienstverlener-backend ir-backend integrator-backend"
TARGETS="graphql-server:4000 brp-graphql-server:4001 lvg-graphql-server:4008
bron-sidecar:4011 brp-sidecar:4011 lvg-sidecar:4011
consent-register:4012 consent-portal-backend:4013
data-usage-index:4019 data-usage-index:4020
logboek-levering-bd:4018 logboek-levering-brp:4018 logboek-levering-lvg:4018
logboek-levering-bd:4016 logboek-levering-brp:4016 logboek-levering-lvg:4016
graphql-server.bd-inway:4100 consent-register.cr-inway:4012
dvtp-onboarding-register:4015 dvtp-onboarding-register.dvtp-onboarding:4015
eudi-credential-issuer:8081 eudi-credential-issuer.eudi-internal:8081
test-relying-party:8081 test-relying-party.eudi-internal:8081
test-pid-source:8080 test-pid-source.eudi-internal:8080"
# Source APIs, which may publish their port on the host's loopback address
# only: on any other address it reaches the container from every network
# through the host. Aspire publishes them for its health checks and for the
# developer portal, which runs on the host.
SOURCE_APIS="graphql-server brp-graphql-server lvg-graphql-server"

die() {
  echo "ERROR $*" >&2
  exit 2
}

# container_of SERVICE: the container id, or nothing when it is not running.
# The AppHost puts these labels on every container. A Docker error stops the
# check rather than reading as "not running".
container_of() {
  docker ps -q --filter label=com.docker.compose.project=gbo-demo-aspire \
    --filter "label=com.docker.compose.service=$1" || die "docker ps for $1 failed"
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
  die "probe image $PROBE_IMAGE is missing; start the AppHost or set PROBE_IMAGE"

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
  # A listed network the container is not on has no probe above, while the
  # Inway there cannot reach the listener.
  for a in $allowed; do
    grep -qE "_$a [0-9a-f]" <<<"$networks" && continue
    checked=$((checked + 1))
    failures=$((failures + 1))
    printf 'FAIL  %-24s :%s is not on %s\n' "$service" "$port" "$a"
  done
done <<<"$LISTENERS"

# organisation | its containers | what only its own containers may reach.
# bd-inway also publishes RvIG's and LVG's services (the onboarding proof), so
# their sidecars and delivery logbooks share bd-inway-services: only the FSC
# listeners there may answer, and those only the Inway uses.
ORGANISATIONS="
bd|graphql-server bron-sidecar logboek-levering-bd|graphql-server:4000 graphql-server.bd-source:4000 graphql-server.bd-inway:4000 logboek-levering-bd:4016 logboek-levering-bd.bd-source:4016 logboek-levering-bd.bd-inway:4016
brp|brp-graphql-server brp-sidecar logboek-levering-brp|brp-graphql-server:4001 brp-graphql-server.brp-source:4001 brp-graphql-server.bd-inway:4001 logboek-levering-brp:4016 logboek-levering-brp.brp-source:4016 logboek-levering-brp.brp-inway:4016
lvg|lvg-graphql-server lvg-sidecar logboek-levering-lvg|lvg-graphql-server:4008 lvg-graphql-server.lvg-source:4008 logboek-levering-lvg:4016 logboek-levering-lvg.lvg-source:4016 logboek-levering-lvg.bd-inway:4016
"

for service in $SOURCE_APIS; do
  container=$(container_of "$service")
  [ -n "$container" ] || continue
  published=$(docker inspect "$container" \
    --format '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{end}}') ||
    die "docker inspect $service failed"
  reachable=""
  for address in $published; do
    case "$address" in 127.0.0.1:* | ::1:*) ;; *) reachable="$reachable $address" ;; esac
  done
  checked=$((checked + 1))
  if [ -z "$reachable" ]; then
    printf 'ok    %-24s publishes no port beyond loopback\n' "$service"
  else
    printf 'FAIL  %-24s publishes%s on the host\n' "$service" "$reachable"
    failures=$((failures + 1))
  fi
done

# The consumer's view: from every network a service provider backend is on,
# no source API, sidecar or FSC listener answers, by service name or by alias.
for consumer in $CONSUMERS; do
  container=$(container_of "$consumer")
  [ -n "$container" ] || { echo "skip  $consumer: not running"; continue; }
  networks=$(docker inspect "$container" \
    --format '{{range $n, $e := .NetworkSettings.Networks}}{{$n}} {{end}}') ||
    die "docker inspect $consumer failed"
  for network in $networks; do
    # shellcheck disable=SC2086 # one target per word
    result=$(probe "$network" $TARGETS) || exit 2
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

# Between the source organisations: from every network one organisation's
# containers are on, nothing of another organisation answers.
while IFS='|' read -r org members _; do
  [ -n "$org" ] || continue
  others=$(awk -F'|' -v o="$org" 'NF == 3 && $1 != o { print $3 }' <<<"$ORGANISATIONS")
  networks=""
  for member in $members; do
    container=$(container_of "$member")
    [ -n "$container" ] || continue
    member_networks=$(docker inspect "$container" \
      --format '{{range $n, $e := .NetworkSettings.Networks}}{{$n}} {{end}}') ||
      die "docker inspect $member failed"
    for n in $member_networks; do
      case " $networks " in *" $n "*) ;; *) networks="$networks $n" ;; esac
    done
  done
  [ -n "$networks" ] || { echo "skip  $org: not running"; continue; }
  for network in $networks; do
    # shellcheck disable=SC2086 # one target per word
    result=$(probe "$network" $others) || exit 2
    open=$(awk '$1 == "open" { print $2 }' <<<"$result")
    checked=$((checked + 1))
    if [ -z "$open" ]; then
      printf 'ok    %-24s reaches no other source on %s\n' "$org" "$network"
    else
      printf 'FAIL  %-24s reaches %s on %s\n' "$org" "$(echo $open)" "$network"
      failures=$((failures + 1))
    fi
  done
done <<<"$ORGANISATIONS"

echo "$checked probes, $failures failed"
[ "$checked" -gt 0 ] || die "no probe ran; is the stack up?"
[ "$failures" -eq 0 ]
