#!/usr/bin/env bash

# Emits the full set of images this repository publishes, each with a tag
# derived from its build inputs rather than from a commit or a release.
#
# Identical inputs produce an identical tag, so an image that has already
# been built is found in the registry and promoted to the release version
# instead of being rebuilt. That makes a release a retag of bits that
# were already built and tested on main, and it means correctness no
# longer depends on the previous release tag being complete.

set -euo pipefail
shopt -s nullglob

cd "$(git rev-parse --show-toplevel)"

output_file="${GITHUB_OUTPUT:-}"

images='[]'
covered_paths=()

# Hash every input that can change the built image: the tracked tree
# under the build context, the Dockerfile, and the build parameters
# themselves. git ls-files -s carries mode and blob id per path, so
# content changes and mode changes both land in the hash. Submodules
# appear as their gitlink commit, which is exactly the right identity.
content_tag() {
  local salt="$1"
  shift

  local entries
  entries="$(git ls-files -s -- "$@")"

  if [[ -z "${entries}" ]]; then
    echo "No tracked files under: $*" >&2
    exit 1
  fi

  printf 'ctx-%s\n' "$(
    printf '%s\n%s\n' "${salt}" "${entries}" |
      git hash-object --stdin |
      cut -c1-16
  )"
}

while IFS='|' read -r service context dockerfile paths platforms \
  submodules cache_scope; do
  [[ -n "${service}" ]] || continue

  if [[ ! -f "${dockerfile}" ]]; then
    echo "Image '${service}' refers to ${dockerfile}, which is missing." >&2
    exit 1
  fi

  read -ra hash_paths <<<"${paths}"

  salt="${service}|${context}|${dockerfile}|${platforms}"
  ctx_tag="$(content_tag "${salt}" "${hash_paths[@]}")"

  # Keyed on the Dockerfile's directory, not the context: eudi-issuance-server
  # builds the nl-wallet submodule from a Dockerfile that lives elsewhere.
  dockerfile_dir="${dockerfile%/Dockerfile}"
  covered_paths+=("${dockerfile_dir#./}")

  images="$(
    jq -c \
      --arg service "${service}" \
      --arg context "${context}" \
      --arg dockerfile "${dockerfile}" \
      --arg platforms "${platforms}" \
      --arg submodules "${submodules}" \
      --arg cache_scope "${cache_scope}" \
      --arg ctx_tag "${ctx_tag}" \
      '. + [{
        service: $service,
        context: $context,
        dockerfile: $dockerfile,
        platforms: $platforms,
        submodules: $submodules,
        cache_scope: $cache_scope,
        ctx_tag: $ctx_tag
      }]' <<<"${images}"
  )"
done <<'IMAGES'
asi-authorization-server|./services/asi-authorization-server|./services/asi-authorization-server/Dockerfile|services/asi-authorization-server|linux/amd64|false|asi-authorization-server
asi-provider|.|./services/asi-provider/Dockerfile|.dockerignore services/asi-provider services/asi-mapping services/source-registry schemas/asi-attributes.json|linux/amd64|false|asi-provider
asi-discovery-stub|./services/asi-discovery-stub|./services/asi-discovery-stub/Dockerfile|services/asi-discovery-stub|linux/amd64|false|asi-discovery-stub
bron-sidecar|.|./services/bron-sidecar/Dockerfile|.dockerignore services/bron-sidecar services/ldv-client services/ftv-graphql-mapper|linux/amd64|false|bron-sidecar
brp-graphql-server|.|./services/brp-graphql-server/Dockerfile|.dockerignore services/brp-graphql-server services/ldv-client|linux/amd64|false|brp-graphql-server
bsnk-mock|./services/bsnk-mock|./services/bsnk-mock/Dockerfile|services/bsnk-mock|linux/amd64|false|bsnk-mock
consent-portal-backend|.|./services/consent-portal-backend/Dockerfile|.dockerignore services/consent-portal-backend services/ldv-client|linux/amd64|false|consent-portal-backend
consent-register|.|./services/consent-register/Dockerfile|.dockerignore services/consent-register services/ldv-client|linux/amd64|false|consent-register
data-usage-index|./services/data-usage-index|./services/data-usage-index/Dockerfile|services/data-usage-index|linux/amd64|false|data-usage-index
verwerkingsactiviteitenregister|./services/verwerkingsactiviteitenregister|./services/verwerkingsactiviteitenregister/Dockerfile|services/verwerkingsactiviteitenregister|linux/amd64|false|verwerkingsactiviteitenregister
dev-portal-backend|.|./services/dev-portal-backend/Dockerfile|services/dev-portal-backend policies|linux/amd64|false|dev-portal-backend
developer-portal|./developer-portal|./developer-portal/Dockerfile|developer-portal|linux/amd64|false|developer-portal
dienstverlener-backend|.|./services/dienstverlener-backend/Dockerfile|.dockerignore services/dienstverlener-backend services/ldv-client|linux/amd64|false|dienstverlener-backend
dienstverlener-mock|./dienstverlener-mock|./dienstverlener-mock/Dockerfile|dienstverlener-mock|linux/amd64|false|dienstverlener-mock
keyper-mock|./keyper-mock|./keyper-mock/Dockerfile|keyper-mock|linux/amd64|false|keyper-mock
dvtp-onboarding-register|./services/dvtp-onboarding-register|./services/dvtp-onboarding-register/Dockerfile|services/dvtp-onboarding-register|linux/amd64|false|dvtp-onboarding-register
eudi-adapter|.|./services/eudi-adapter/Dockerfile|.dockerignore services/eudi-adapter services/ldv-client services/asi-mapping services/source-registry services/oid4vc-kit|linux/amd64|false|eudi-adapter
eudi-credential-issuer|.|./services/eudi-credential-issuer/Dockerfile|.dockerignore services/eudi-credential-issuer services/oid4vc-kit|linux/amd64|false|eudi-credential-issuer
eudi-wallet-verifier|.|./services/eudi-wallet-verifier/Dockerfile|.dockerignore services/eudi-wallet-verifier services/oid4vc-kit|linux/amd64|false|eudi-wallet-verifier
test-pid-source|./services/test-pid-source|./services/test-pid-source/Dockerfile|services/test-pid-source|linux/amd64|false|test-pid-source
graphql-server|.|./services/graphql-server/Dockerfile|.dockerignore services/graphql-server services/ldv-client|linux/amd64|false|graphql-server
lvg-graphql-server|.|./services/lvg-graphql-server/Dockerfile|.dockerignore services/lvg-graphql-server services/ldv-client|linux/amd64|false|lvg-graphql-server
ldv-logboek|.|./services/ldv-logboek/Dockerfile|.dockerignore services/ldv-logboek services/ldv-client|linux/amd64|false|ldv-logboek
landing-page|./landing-page|./landing-page/Dockerfile|landing-page|linux/amd64|false|landing-page
openftv-pdp|.|./services/openftv-pdp/Dockerfile|.dockerignore services/openftv-pdp services/ftv-graphql-mapper schemas/pdp-mirror policies|linux/amd64|false|openftv-pdp
qtsp-reference|./services/qtsp-reference|./services/qtsp-reference/Dockerfile|services/qtsp-reference|linux/amd64|false|qtsp-reference
toestemmingsportaal-frontend|./toestemmingsportaal-frontend|./toestemmingsportaal-frontend/Dockerfile|toestemmingsportaal-frontend|linux/amd64|false|toestemmingsportaal-frontend
eudi-issuance-server|./vendor/nl-wallet|./services/eudi-issuance-server/Dockerfile|vendor/nl-wallet services/eudi-issuance-server/Dockerfile|linux/amd64|recursive|eudi-issuance-server-amd64
asi-wallet-verifier|./vendor/nl-wallet|./services/asi-wallet-verifier/Dockerfile|vendor/nl-wallet services/asi-wallet-verifier/Dockerfile|linux/amd64|recursive|asi-wallet-verifier-amd64
IMAGES

# Every image the tree can build is either published above or listed here
# as deliberately unpublished. Without this a new service would be left
# out of every release, silently and permanently. The own credential issuer
# is built and tested locally until it replaces eudi-issuance-server (#614);
# test-pid-source is its local test fixture; eudi-wallet-verifier is the
# EUDI-wallet login of the authorization server, local until #639 is live;
# test-relying-party is a demo tool of the developer portal (#737).
while read -r unpublished; do
  covered_paths+=("${unpublished}")
done <<'UNPUBLISHED'
services/eudi-credential-issuer
services/eudi-wallet-verifier
services/test-pid-source
services/test-relying-party
UNPUBLISHED

for dockerfile in */Dockerfile services/*/Dockerfile; do
  image_path="${dockerfile%/Dockerfile}"

  for covered in "${covered_paths[@]}"; do
    if [[ "${covered}" == "${image_path}" ]]; then
      continue 2
    fi
  done

  echo "${image_path} builds an image that nothing publishes." >&2
  echo "Add it to the IMAGES table or to the UNPUBLISHED list." >&2
  exit 1
done

result="$(
  printf 'images=%s\n' "${images}"
  printf 'image_count=%s\n' "$(jq 'length' <<<"${images}")"
)"

if [[ -n "${output_file}" ]]; then
  printf '%s\n' "${result}" >>"${output_file}"
else
  printf '%s\n' "${result}"
fi
