#!/usr/bin/env bash

# Build the smallest useful CI matrices for a set of changed paths. Paths are
# read one per line from stdin. Keep dependency fan-out here explicit: a
# sibling module or build input should trigger every consumer that can be
# affected by it.

set -euo pipefail

output_file="${GITHUB_OUTPUT:-}"
changed_files=()
while IFS= read -r changed; do
  [[ -n "${changed}" ]] && changed_files+=("${changed}")
done

matches_any() {
  local changed pattern

  for changed in "${changed_files[@]}"; do
    for pattern in "$@"; do
      # shellcheck disable=SC2254 # patterns are intentionally expanded by case
      case "${changed}" in
        ${pattern}) return 0 ;;
      esac
    done
  done

  return 1
}

append_unique() {
  local json="$1"
  local value="$2"
  jq -c --arg value "${value}" \
    'if index($value) then . else . + [$value] end' <<<"${json}"
}

go='[]'
frontend='[]'
docker='[]'

ci_changed=false
if matches_any '.github/workflows/ci.yml' '.github/scripts/ci-plan.sh'; then
  ci_changed=true
fi

while read -r service; do
  [[ -n "${service}" ]] || continue

  if [[ "${ci_changed}" == true ]] ||
    matches_any "services/${service}/*" '.golangci.yml'; then
    go="$(append_unique "${go}" "${service}")"
  fi
done <<'SERVICES'
asi-authorization-server
asi-discovery-stub
asi-mapping
asi-provider
bron-sidecar
brp-graphql-server
bsnk-mock
business-wallet-demo
consent-portal-backend
consent-register
data-usage-index
dev-portal-backend
dienstverlener-backend
dvtp-onboarding-register
eudi-adapter
eudi-credential-issuer
eudi-wallet-verifier
ftv-graphql-mapper
graphql-server
ldv-client
ldv-logboek
lvg-graphql-server
oid4vc-kit
openftv-pdp/logtee
qerds-demo
qtsp-reference
source-registry
test-pid-source
test-relying-party
SERVICES

# These services use local replace directives. A change to a sibling module
# must exercise the consumers as well as the module itself.
if matches_any 'services/ldv-client/*'; then
  for service in bron-sidecar brp-graphql-server consent-portal-backend \
    consent-register dienstverlener-backend eudi-adapter graphql-server \
    ldv-logboek lvg-graphql-server; do
    go="$(append_unique "${go}" "${service}")"
  done
fi

# The register in registers/ is read by the logbooks, the consent register
# and the developer portal; their tests load it.
if matches_any 'registers/*'; then
  for service in ldv-logboek consent-register dev-portal-backend; do
    go="$(append_unique "${go}" "${service}")"
  done
fi

if matches_any 'services/ftv-graphql-mapper/*'; then
  go="$(append_unique "${go}" 'bron-sidecar')"
fi

if matches_any 'services/asi-mapping/*' 'services/source-registry/*'; then
  for service in eudi-adapter asi-provider; do
    go="$(append_unique "${go}" "${service}")"
  done
fi

# The companies of the business wallet demo are those of the source.
if matches_any 'services/graphql-server/mockdata/*'; then
  go="$(append_unique "${go}" 'business-wallet-demo')"
fi

# The registered delivery test has a mailbox for each of those companies.
if matches_any 'services/business-wallet-demo/internal/demo/*'; then
  go="$(append_unique "${go}" 'qerds-demo')"
fi

# The test PID stub's tests read the BRP mock persons.
if matches_any 'services/brp-graphql-server/mockdata/*'; then
  go="$(append_unique "${go}" 'test-pid-source')"
fi

# The credential issuer's tests issue the test PID as an mdoc from the
# testdata of the stub and the adapter.
if matches_any 'services/test-pid-source/testdata/*' 'services/eudi-adapter/testdata/*'; then
  go="$(append_unique "${go}" 'eudi-credential-issuer')"
fi

if matches_any 'services/oid4vc-kit/*'; then
  for service in business-wallet-demo eudi-adapter eudi-credential-issuer \
    eudi-wallet-verifier test-relying-party; do
    go="$(append_unique "${go}" "${service}")"
  done
fi

# The source metadata schemas, GBO's attribute catalogue and the published
# source metadata documents are read by the tests of the modules that
# validate source metadata.
if matches_any 'schemas/gbo-*.schema.json' 'schemas/asi-attributes.json' \
  'services/brp-graphql-server/config/*' 'services/graphql-server/config/*'; then
  for service in asi-mapping eudi-adapter asi-provider; do
    go="$(append_unique "${go}" "${service}")"
  done
fi

# The end-to-end tests of the reference QTSP and the authorization server
# build and run the ASIP (the QTSP's also the authorization server and the
# DIP stub); the ASIP reads the BRP's published metadata, checked against the
# attribute catalogue.
if matches_any 'services/asi-authorization-server/*' 'services/asi-provider/*' \
  'services/asi-discovery-stub/*' 'services/asi-mapping/*' \
  'services/source-registry/*' 'services/brp-graphql-server/config/*' \
  'schemas/asi-attributes.json'; then
  for service in qtsp-reference asi-authorization-server; do
    go="$(append_unique "${go}" "${service}")"
  done
fi

# The BRP mock's tests hold its asi mapping against the rule that grants the
# ASIP its fields.
if matches_any 'policies/gbo/rules/asi/*'; then
  go="$(append_unique "${go}" 'brp-graphql-server')"
fi

while read -r app; do
  [[ -n "${app}" ]] || continue

  if [[ "${ci_changed}" == true ]] || matches_any "${app}/*"; then
    frontend="$(append_unique "${frontend}" "${app}")"
  fi
done <<'APPS'
developer-portal
landing-page
dienstverlener-mock
keyper-mock
toestemmingsportaal-frontend
APPS

while read -r service; do
  [[ -n "${service}" ]] || continue

  if [[ "${ci_changed}" == true ]] || matches_any "services/${service}/*"; then
    docker="$(append_unique "${docker}" "${service}")"
  fi
done <<'IMAGES'
asi-authorization-server
asi-discovery-stub
asi-provider
data-usage-index
dev-portal-backend
dvtp-onboarding-register
eudi-adapter
bron-sidecar
graphql-server
ldv-logboek
lvg-graphql-server
openftv-pdp
qtsp-reference
IMAGES

if matches_any 'services/ldv-client/*'; then
  for service in bron-sidecar eudi-adapter graphql-server ldv-logboek \
    lvg-graphql-server; do
    docker="$(append_unique "${docker}" "${service}")"
  done
fi

if matches_any 'services/asi-mapping/*' 'services/source-registry/*'; then
  for service in eudi-adapter asi-provider; do
    docker="$(append_unique "${docker}" "${service}")"
  done
fi

# The ASIP's image carries GBO's attribute catalogue.
if matches_any 'schemas/asi-attributes.json'; then
  docker="$(append_unique "${docker}" 'asi-provider')"
fi

if matches_any 'services/oid4vc-kit/*'; then
  docker="$(append_unique "${docker}" 'eudi-adapter')"
fi

if matches_any 'services/ftv-graphql-mapper/*'; then
  docker="$(append_unique "${docker}" 'bron-sidecar')"
  docker="$(append_unique "${docker}" 'openftv-pdp')"
fi

if matches_any 'policies/*'; then
  docker="$(append_unique "${docker}" 'dev-portal-backend')"
  docker="$(append_unique "${docker}" 'openftv-pdp')"
fi

if matches_any 'schemas/pdp-mirror/*' 'aspire/apphost.go'; then
  docker="$(append_unique "${docker}" 'openftv-pdp')"
fi

# The logbook image carries the register, for instances without a mount.
if matches_any 'registers/verwerkingsactiviteiten.json'; then
  docker="$(append_unique "${docker}" 'ldv-logboek')"
fi

# A root .dockerignore change affects each image built with the repository as
# its context. Service-specific contexts do not read this file.
if matches_any '.dockerignore'; then
  for service in eudi-adapter asi-provider bron-sidecar graphql-server \
    ldv-logboek lvg-graphql-server openftv-pdp; do
    docker="$(append_unique "${docker}" "${service}")"
  done
fi

source_registry=false
if [[ "${ci_changed}" == true ]] || matches_any 'services/eudi-adapter/*' 'services/source-registry/*'; then
  source_registry=true
fi

conformance=false
if [[ "${ci_changed}" == true ]] || matches_any \
  'conformance/*' \
  'services/asi-authorization-server/*' \
  'services/asi-provider/*' \
  'services/qtsp-reference/*' \
  'services/eudi-credential-issuer/*' \
  'services/oid4vc-kit/*' \
  '.golangci.yml'; then
  conformance=true
fi

rego=false
if [[ "${ci_changed}" == true ]] || matches_any \
  'policies/*' \
  'schemas/pdp-mirror/*' \
  'services/dev-portal-backend/rules.json' \
  'services/ftv-graphql-mapper/*' \
  'scripts/gen-rules-json.sh' \
  'scripts/gen-graphql-pins.sh' \
  'scripts/gen-fsc-peers.sh' \
  'scripts/check-fsc-peers.sh' \
  'fsc-infra/peers.txt' \
  'fsc-infra/pki/bootstrap-peer.sh' \
  'services/dvtp-onboarding-register/config/demo.json'; then
  rego=true
fi

schema_drift=false
if [[ "${ci_changed}" == true ]] || matches_any \
  'schemas/pdp-mirror/*' \
  'services/ftv-graphql-mapper/*' \
  'services/graphql-server/*' \
  'services/brp-graphql-server/*' \
  'services/lvg-graphql-server/*' \
  'scripts/check-schema-drift.sh'; then
  schema_drift=true
fi

image_manifest=false
if [[ "${ci_changed}" == true ]] || matches_any \
  '.github/scripts/image-manifest.sh' \
  '*/Dockerfile'; then
  image_manifest=true
fi

chart=false
if [[ "${ci_changed}" == true ]] || matches_any 'deploy/helm/gbo-app/*'; then
  chart=true
fi

credential_issuer_db=false
if [[ "${ci_changed}" == true ]] || matches_any 'services/eudi-credential-issuer/*'; then
  credential_issuer_db=true
fi

credential_issuer_interop=false
if [[ "${ci_changed}" == true ]] || matches_any 'services/eudi-credential-issuer/*' 'services/oid4vc-kit/*'; then
  credential_issuer_interop=true
fi

scripts=false
if [[ "${ci_changed}" == true ]] || matches_any \
  'scripts/seed-openftv-manager.py' \
  'scripts/test_seed_openftv_manager.py'; then
  scripts=true
fi

apphost=false
if [[ "${ci_changed}" == true ]] || matches_any \
  'aspire/*.go' \
  'aspire/go.mod' \
  'aspire/aspire.config.json'; then
  apphost=true
fi

result="$({
  printf 'go=%s\n' "${go}"
  printf 'frontend=%s\n' "${frontend}"
  printf 'docker=%s\n' "${docker}"
  printf 'conformance=%s\n' "${conformance}"
  printf 'source_registry=%s\n' "${source_registry}"
  printf 'credential_issuer_db=%s\n' "${credential_issuer_db}"
  printf 'credential_issuer_interop=%s\n' "${credential_issuer_interop}"
  printf 'rego=%s\n' "${rego}"
  printf 'schema_drift=%s\n' "${schema_drift}"
  printf 'image_manifest=%s\n' "${image_manifest}"
  printf 'chart=%s\n' "${chart}"
  printf 'scripts=%s\n' "${scripts}"
  printf 'apphost=%s\n' "${apphost}"
})"

if [[ -n "${output_file}" ]]; then
  printf '%s\n' "${result}" >>"${output_file}"
else
  printf '%s\n' "${result}"
fi
