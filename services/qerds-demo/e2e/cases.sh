#!/usr/bin/env bash
# Plays the cases of README.md on the running servers, through the pages a
# person uses. Run it while the AppHost runs with the profile qerds. It stops
# and starts the access points and leaves its messages in the mailboxes.
set -euo pipefail

cd "$(dirname "$0")/../../.."
container() { docker ps -aq --filter label=com.docker.compose.project=gbo-demo-aspire --filter "label=com.docker.compose.service=$1" | head -1; }
address() { docker port "$(container "$1")" 8080/tcp | head -1 | sed 's/.*:/http:\/\/localhost:/'; }
stop() { for name in "$@"; do docker stop -t 5 "$(container "${name}")" >/dev/null; done; }
start() { for name in "$@"; do docker start "$(container "${name}")" >/dev/null; done; }
sender="$(address qerds-sender)"
wallet="$(address business-wallet-demo)"
failed=0

pass() { echo "ok      $1"; }
fail() {
  echo "FAILED  $1"
  failed=1
}
check() { # <name> <command...>
  if "${@:2}"; then pass "$1"; else fail "$1"; fi
}
within() { # <seconds> <command...>
  local end=$((SECONDS + $1))
  until "${@:2}"; do
    ((SECONDS < end)) || return 1
    sleep 2
  done
}

# The lines on the sender's page, last one first: "outcome|to|from".
lines() { { curl -fsS "${sender}/" | tr '\n' ' '; echo; } | sed 's/<li/\n<li/g' |
  sed -nE 's/^<li class[^>]*><strong>([^<]*)<\/strong> <span>Aan (.*), op [^V]*Van: ([^<]*)\.<\/span>.*/\1|\2|\3/p'; }
send() { # <company> [impostor]: leaves a new line on the page
  local before
  before="$(lines | wc -l)"
  curl -fsS -o /dev/null --data-urlencode "recipient=$1" -d "sender=${2:-authority}" "${sender}/messages"
  [[ "$(lines | wc -l)" == $((before + 1)) ]] || { fail "a message to $1 is on the sender's page"; exit 1; }
}
outcome() { # <expected> <pattern of the line>: of the last message that fits
  [[ "$(lines | grep -m1 -E "$2" | cut -d'|' -f1)" == "$1" ]]
}
# Fails when the mailbox cannot be read: that is not an empty one.
messages() { # <company>
  local page
  page="$(curl -fsS "${wallet}/companies/$1")"
  [[ "${page}" == *'Postbus voor aangetekende berichten'* && "${page}" != *'De postbus is nu niet bereikbaar'* ]] || return 1
  grep -oE "/companies/$1/messages/[^\"]+" <<<"${page}" || true
}
count() {
  local found
  found="$(messages "$1")" || return 1
  grep -c . <<<"${found}" || true
}
has() {
  local n
  n="$(count "$1")" && [[ "${n}" == "$2" ]]
}
stays() { # <company> <count>: also after the mailbox had time to collect
  local i
  for i in 1 2 3 4; do
    has "$1" "$2" || return 1
    sleep 4
  done
}
document() { curl -fsS "${wallet}$1"; }
healthy() { docker exec "$(container "$1")" wget --spider -q "http://$1.qerds:8080/healthz" 2>/dev/null; }
serving() { docker exec "$(container "$1")" curl -fs -o /dev/null "http://$1.qerds:8080/domibus/services/wsplugin?wsdl" 2>/dev/null; }

# Between lose_receipts and keep_receipts the authority reaches the company
# side through lost-receipt.conf.
authority_hosts() { docker exec -u 0 "$(container qerds-authority-access-point)" sh -c "$1"; }
proxy=
lose_receipts() {
  proxy="$(docker run -d --rm --network gbo-demo-aspire_qerds \
    -v "${PWD}/services/qerds-demo/e2e/lost-receipt.conf:/etc/nginx/conf.d/default.conf:ro" nginx:1.27-alpine)"
  authority_hosts "cp /etc/hosts /tmp/hosts; echo '$(docker inspect "${proxy}" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}') qerds-company-access-point.qerds' >>/etc/hosts"
  sleep 35 # Java remembers an address for 30 seconds
}
keep_receipts() {
  [[ -n "${proxy}" ]] || return 0
  docker rm -f "${proxy}" >/dev/null
  proxy=
  authority_hosts '[ ! -f /tmp/hosts ] || { cat /tmp/hosts >/etc/hosts; rm /tmp/hosts; }'
}
# Leaves everything running, also when a case ends the script.
restore() {
  keep_receipts || true
  start qerds-company-access-point qerds-mailbox
}
trap restore EXIT

installatie='Installatietechniek.*\|Testoverheid$' beheer='Beheer.*\|Testoverheid$' handelshuis='Handelshuis.*\|Testoverheid$'
impostor='\|Onbekende afzender'

(cd aspire && aspire resource qerds-impostor-access-point start --non-interactive >/dev/null)
within 240 serving qerds-impostor-access-point || fail "the impostor's access point starts"
sleep 15 # the sender loads the agreement into it

echo "-- 1. A decision arrives"
before=$(count installatie)
send NLNHR.00000001
check "the sender sees a receipt" within 120 outcome Ontvangen "${installatie}"
check "it is in the mailbox" within 60 has installatie $((before + 1))
opened="$(messages installatie | head -1)"
check "it is the decision for this company" grep -qa 'Voorbeeld Installatietechniek' <(document "${opened}")

echo "-- 5. A company nobody knows"
send NLNHR.99999999
check "it is not delivered, for that reason" outcome 'Niet bezorgd: onbekend bedrijf' 'NLNHR.99999999'

echo "-- 2. An unknown sender with the authority's name"
handelshuis_before=$(count handelshuis)
send NLNHR.00000002 impostor
check "the sender gets no receipt" within 120 outcome 'Wordt opnieuw geprobeerd' "${impostor}"
check "nothing is in the mailbox" stays handelshuis "${handelshuis_before}"

echo "-- 7. The same message comes in twice, as its first receipt got lost"
before=$(count beheer)
lose_receipts
send NLNHR.00000003
check "the sender tries again without a receipt" within 120 outcome 'Wordt opnieuw geprobeerd' "${beheer}"
check "the message is already in the mailbox" within 60 has beheer $((before + 1))
check "and the sender still has no receipt" outcome 'Wordt opnieuw geprobeerd' "${beheer}"
keep_receipts
check "the second one is received" within 240 outcome Ontvangen "${beheer}"
check "it is in the mailbox once" stays beheer $((before + 1))

echo "-- 3. The company side is down for a while"
kept="$(document "${opened}" | sha256sum)"
stop qerds-company-access-point qerds-mailbox
send NLNHR.00000002
check "the sender sees that it is tried again" within 120 outcome 'Wordt opnieuw geprobeerd' "${handelshuis}"
start qerds-company-access-point qerds-mailbox
# Starting takes minutes; the sender gives up after about six attempts.
check "it is delivered after all" within 600 outcome Ontvangen "${handelshuis}"
check "it is in the mailbox, and the impostor's is not" within 30 has handelshuis $((handelshuis_before + 1))

echo "-- 6. An opened message after a restart"
check "it is still there, unchanged" test "$(document "${opened}" | sha256sum)" = "${kept}"

echo "-- 4. The company side stays down"
before=$(count installatie)
stop qerds-company-access-point
send NLNHR.00000001
check "it is not delivered" within 900 outcome 'Niet bezorgd' "${installatie}"
start qerds-company-access-point
within 600 healthy qerds-mailbox || fail "the company side starts again"
check "it does not arrive later" stays installatie "${before}"
echo "-- 2, in the end"
check "the impostor's message is not delivered" within 600 outcome 'Niet bezorgd' "${impostor}"
check "nothing of the impostor is in the mailbox" stays handelshuis $((handelshuis_before + 1))

exit "${failed}"
