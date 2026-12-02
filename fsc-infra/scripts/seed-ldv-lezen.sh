#!/usr/bin/env bash
# seed-ldv-lezen — publish the read API of logbooks over FSC and connect
# the consent register to it.
#
# Each peer publishes the read listener (4018) of a logbook as a service
# behind its own Inway, and the register's peer (...0700) connects to it; a
# grant link on cr-outway lets the register address it by name. The
# delivery logbooks give the uses of a consent (#686); the main logbooks of
# the sources and the logbooks of the service providers give the reason of
# each use, the chain the register follows over dpl.read.nextLogbookId:
#
#   ldv-lezen-bd               ...0200  bd-inway   logboek-levering-bd:4018
#   ldv-lezen-lvg              ...0200  bd-inway   logboek-levering-lvg:4018
#   ldv-lezen-brp              ...0400  brp-inway  logboek-levering-brp:4018
#   ldv-lezen-bd-verwerkingen  ...0200  bd-inway   logboek-bd:4018
#   ldv-lezen-lvg-verwerkingen ...0200  bd-inway   logboek-lvg:4018
#   ldv-lezen-brp-verwerkingen ...0400  brp-inway  logboek-brp:4018
#   ldv-lezen-hbv              ...0300  hv-inway   logboek-afnemer:4018
#   ldv-lezen-ir               ...1000  ir-inway   logboek-ir:4018
#
# The Managers sign the connection only for a peer the onboarding register
# admits to them; ...0700 is listed for ...0200, ...0300, ...0400 and
# ...1000. The Inway then puts every read to the PDP (LDV_READ_FSC).
#
# Parameterised and idempotent like seed-bri-contract.sh, which does the
# work. Set SERVICES to seed a subset.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FSC_INFRA_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

SERVICES="${SERVICES:-ldv-lezen-bd ldv-lezen-lvg ldv-lezen-brp ldv-lezen-bd-verwerkingen ldv-lezen-lvg-verwerkingen ldv-lezen-brp-verwerkingen ldv-lezen-hbv ldv-lezen-ir}"

# service | endpoint | Inway | provider peer | Controller | Manager | internal certs dir
provider() {
  case "$1" in
    ldv-lezen-bd) echo "http://logboek-levering-bd:4018|https://bd-inway:443|99999999900000000200|https://bd-controller:9444|https://bd-manager:9443|orgs/belastingdienst-mock/pki/internal" ;;
    ldv-lezen-lvg) echo "http://logboek-levering-lvg:4018|https://bd-inway:443|99999999900000000200|https://bd-controller:9444|https://bd-manager:9443|orgs/belastingdienst-mock/pki/internal" ;;
    ldv-lezen-brp) echo "http://logboek-levering-brp:4018|https://brp-inway:443|99999999900000000400|https://brp-controller:9444|https://brp-manager:9443|orgs/brp-mock/pki/internal" ;;
    ldv-lezen-bd-verwerkingen) echo "http://logboek-bd:4018|https://bd-inway:443|99999999900000000200|https://bd-controller:9444|https://bd-manager:9443|orgs/belastingdienst-mock/pki/internal" ;;
    ldv-lezen-lvg-verwerkingen) echo "http://logboek-lvg:4018|https://bd-inway:443|99999999900000000200|https://bd-controller:9444|https://bd-manager:9443|orgs/belastingdienst-mock/pki/internal" ;;
    ldv-lezen-brp-verwerkingen) echo "http://logboek-brp:4018|https://brp-inway:443|99999999900000000400|https://brp-controller:9444|https://brp-manager:9443|orgs/brp-mock/pki/internal" ;;
    ldv-lezen-hbv) echo "http://logboek-afnemer:4018|https://hv-inway:443|99999999900000000300|https://hv-controller:9444|https://hv-manager:9443|orgs/hypotheekverlener-mock/pki/internal" ;;
    ldv-lezen-ir) echo "http://logboek-ir:4018|https://ir-inway:443|99999999900000001000|https://ir-controller:9444|https://ir-manager:9443|orgs/installatieregister/pki/internal" ;;
    *) echo "unknown service: $1" >&2; return 1 ;;
  esac
}

for service in $SERVICES; do
  IFS='|' read -r endpoint inway peer controller manager internal_dir <<<"$(provider "$service")"
  echo "── $service on $peer ──"
  SERVICE_NAME="$service" \
  SERVICE_ENDPOINT_URL="$endpoint" \
  SERVICE_INWAY_ADDRESS="$inway" \
  PROVIDER_PEER_ID="$peer" \
  PROVIDER_CONTROLLER_URL="$controller" \
  PROVIDER_MANAGER_URL="$manager" \
  PROVIDER_INTERNAL_DIR="$FSC_INFRA_DIR/$internal_dir" \
  CONSUMER_PEER_ID=99999999900000000700 \
  CONSUMER_MANAGER_URL=https://cr-manager:9443 \
  CONSUMER_INTERNAL_DIR="$FSC_INFRA_DIR/orgs/consent-register/pki/internal" \
  CONSUMER_ORG_CERT="$FSC_INFRA_DIR/orgs/consent-register/pki/org/consent-register.pem" \
  CONSUMER_CONTROLLER_DB=fsc_cr_controller \
  GRANT_LINK_PATH="/$service" \
  OUTWAY_NAME=CrOutway-01 \
    bash "$SCRIPT_DIR/seed-bri-contract.sh"
done
