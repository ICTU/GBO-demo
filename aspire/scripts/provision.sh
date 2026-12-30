#!/usr/bin/env bash
# One-off provisioning on the host, for the EUDI and ASI setups. These were
# Makefile targets; the steps that every run needs (the
# development certificates of the demo sources, the QTSP issuance
# certificates, the ASIP seal and QTSP certificates) run from the AppHost.
#
#   aspire/scripts/provision.sh <step> [NAME=value ...]
#
# Steps:
#   trust-list-signer                  LoTE scheme root and list signer
#   publish-trust-lists                sign and publish the four LoTE lists      (EUDI_TRUST_PUBLIC_URL)
#   development-registrar-root         registrar root for WRPRCs, created once
#   wallet-registration                WRPAC + WRPRC of one source               (SOURCE_ID, KVK_NUMBER the first time)
#   demo-wallet-registrations          wallet-registration of the three demo sources
#   test-pid                           test PID provider of the issuer            (ISSUER_PUBLIC_URL)
#   qtsp-wallet-registration           the reference QTSP as provider of the issuer
#   test-relying-parties               the two parties of the test relying party  (EUDI_TRUST_PUBLIC_URL)
#   asi-eudi-wallet-verifier           wallet verifier of the ASI route           (EUDI_TRUST_PUBLIC_URL)
#   business-wallet                    test register of the business wallet demo
#
# Signing runs here, with go run, so no CA or signer key ever enters a
# container. Settings come from NAME=value arguments or the environment;
# the defaults match apphost.go (Gbo:SecretsDir and friends), and the public
# URLs default to the AppHost's parameters (aspire secret get).
set -euo pipefail

cd "$(dirname "$0")/../.."
repo="$PWD"
self="$repo/aspire/scripts/provision.sh"

step="${1:-}"
[ -n "$step" ] || { sed -n '2,24p' "$self" | sed 's/^# \{0,1\}//'; exit 2; }
shift
for assignment in "$@"; do
  case "$assignment" in
    *=*) export "${assignment?}" ;;
    *) echo "ERROR: expected NAME=value, got $assignment" >&2; exit 2 ;;
  esac
done

# A parameter of the AppHost (aspire secret get), empty when it has none.
apphost_parameter() {
  (cd "$repo/aspire" && aspire secret get "Parameters:$1" --non-interactive 2>/dev/null | tail -1) || true
}
# The Go commands read them from the environment too.
if [ -z "${EUDI_TRUST_PUBLIC_URL:-}" ]; then EUDI_TRUST_PUBLIC_URL=$(apphost_parameter eudi-trust-public-url); fi
if [ -z "${ISSUER_PUBLIC_URL:-}" ]; then ISSUER_PUBLIC_URL=$(apphost_parameter issuer-public-url); fi
export EUDI_TRUST_PUBLIC_URL ISSUER_PUBLIC_URL

SECRETS_DIR="${ONBOARDING_SECRETS_DIR:-$repo/.local/secrets}"
PUBLIC_CERTIFICATES_DIR="${ONBOARDING_PUBLIC_CERTIFICATES_DIR:-$repo/.local/public-certificates}"
TRUST_PUBLISH_DIR="${EUDI_TRUST_PUBLISH_DIR:-$repo/.local/public-trust}"
LOTE_SIGNER_DIR="${GBO_LOTE_SIGNER_DIR:-$repo/.local/lote-signer}"
LOTE_SIGNER_ROOT_FILE="${GBO_LOTE_SIGNER_ROOT_FILE:-$PUBLIC_CERTIFICATES_DIR/development-ca/lote-ca-cert.pem}"
PID_TRUST_LIST_URL="${GBO_PID_TRUST_LIST_URL:-${EUDI_TRUST_PUBLIC_URL:+${EUDI_TRUST_PUBLIC_URL%/}/lote/PIDProviders.jwt}}"
WALLET_ROOTS_DIR="${WALLET_ROOTS_DIR:-$repo/.local/wallet-roots}"
BUSINESS_WALLET_DIR="${BUSINESS_WALLET_DIR:-$repo/.local/business-wallet}"
DEVELOPMENT_CA_DIR="$SECRETS_DIR/development-ca"
PUBLIC_HOST="${GBO_PUBLIC_HOST:-localhost}"
PUBLIC_SCHEME="${GBO_PUBLIC_SCHEME:-http}"

eudi_adapter() { (cd "$repo/services/eudi-adapter" && go run . "$@"); }

require() {
  for name in "$@"; do
    [ -n "${!name:-}" ] || { echo "ERROR: set $name" >&2; exit 1; }
  done
}

require_development_cas() {
  for f in issuer-ca-key.pem issuer-ca-cert.pem reader-ca-key.pem reader-ca-cert.pem; do
    [ -f "$DEVELOPMENT_CA_DIR/$f" ] || { echo "ERROR: pre-provisioned EUDI CA file is required: $DEVELOPMENT_CA_DIR/$f" >&2; exit 1; }
  done
}

# The Source Registry's Postgres under the running AppHost, from the host.
source_registry_url() {
  local id port password
  id=$(docker ps -q --filter label=com.docker.compose.project=gbo-demo-aspire \
    --filter label=com.docker.compose.service=postgres-eudi | head -1)
  [ -n "$id" ] || { echo "ERROR: postgres-eudi is not running; start the AppHost with an eudi profile" >&2; exit 1; }
  port=$(docker port "$id" 5432/tcp | head -1 | sed 's/.*://')
  password=$(cd "$repo/aspire" && aspire secret get Parameters:source-registry-reader-password --non-interactive 2>/dev/null | tail -1)
  [ -n "$password" ] || { echo "ERROR: no source-registry-reader-password in the AppHost secrets" >&2; exit 1; }
  echo "postgres://source_registry_reader:${password}@localhost:${port}/source_registry"
}

case "$step" in
  trust-list-signer)
    # Sign only on the host. Neither the scheme root nor the list signing key
    # belongs in the secrets directory or in either public projection.
    eudi_adapter provision-trust-list-signer \
      --root-dir "$LOTE_SIGNER_DIR" --secrets-dir "$SECRETS_DIR" \
      --public-certificates-dir "$PUBLIC_CERTIFICATES_DIR" --publish-dir "$TRUST_PUBLISH_DIR"
    ;;
  publish-trust-lists)
    # A failed fetch or signature check keeps all four previous lists intact.
    require EUDI_TRUST_PUBLIC_URL
    # shellcheck disable=SC2086 # GBO_LOTE_PUBLISH_FLAGS is a list of flags.
    eudi_adapter publish-trust-lists \
      --root-dir "$LOTE_SIGNER_DIR" --secrets-dir "$SECRETS_DIR" \
      --public-certificates-dir "$PUBLIC_CERTIFICATES_DIR" --publish-dir "$TRUST_PUBLISH_DIR" \
      --trust-public-url "$EUDI_TRUST_PUBLIC_URL" --nl-config-key-file "${GBO_LOTE_NL_CONFIG_KEY_FILE:-}" \
      --trust-nl-https="${GBO_LOTE_TRUST_NL_HTTPS:-true}" ${GBO_LOTE_PUBLISH_FLAGS:-}
    ;;
  development-registrar-root)
    # The one trust anchor this setup creates: on request, once, and never
    # replaced, since wallets trust it by its key.
    eudi_adapter create-development-registrar-root \
      --secrets-dir "$SECRETS_DIR" --public-certificates-dir "$PUBLIC_CERTIFICATES_DIR"
    ;;
  wallet-registration)
    # Exports the source from the running Source Registry, then signs its
    # access and registration certificates here.
    require_development_cas
    require SOURCE_ID
    mkdir -p "$TRUST_PUBLISH_DIR"
    url=$(source_registry_url)
    (cd "$repo/services/eudi-adapter" && \
      SOURCE_REGISTRY_DATABASE_URL="$url" SOURCE_REGISTRY_SCHEMA=source_registry \
        go run . export-wallet-registration-source --source-id "$SOURCE_ID") \
      | eudi_adapter provision-wallet-registration --source-file - \
          --secrets-dir "$SECRETS_DIR" --publish-dir "$TRUST_PUBLISH_DIR" --kvk-number "${KVK_NUMBER:-}"
    ;;
  demo-wallet-registrations)
    # The three demo sources, with their fictional KvK numbers. A source that
    # is registered keeps its number; these are only for the first time.
    record="$DEVELOPMENT_CA_DIR/wallet-registration.json"
    for source in belastingdienst:99990200 rvig:99990300 demo-unsecured:99990900; do
      id="${source%%:*}" number="${source#*:}"
      if [ -f "$record" ] && jq -e --arg id "$id" '.kvk_numbers[$id]' "$record" >/dev/null; then number=; fi
      "$self" wallet-registration SOURCE_ID="$id" KVK_NUMBER="$number"
    done
    ;;
  test-pid)
    require_development_cas
    require ISSUER_PUBLIC_URL
    mkdir -p "$TRUST_PUBLISH_DIR"
    eudi_adapter provision-test-pid \
      --secrets-dir "$SECRETS_DIR" --publish-dir "$TRUST_PUBLISH_DIR" \
      --public-certificates-dir "$PUBLIC_CERTIFICATES_DIR" --root-dir "${TEST_PID_ROOT_DIR:-$repo/.local/test-pid-root}" \
      --issuer-public-url "$ISSUER_PUBLIC_URL"
    ;;
  qtsp-wallet-registration)
    require_development_cas
    mkdir -p "$TRUST_PUBLISH_DIR"
    eudi_adapter provision-qtsp-wallet-registration \
      --secrets-dir "$SECRETS_DIR" --publish-dir "$TRUST_PUBLISH_DIR"
    ;;
  test-relying-parties)
    # The two fictional relying parties of services/test-relying-party, for
    # every attestation type of the running issuer. Run it with the eudi
    # profile up, then start the AppHost again:
    # test-relying-party starts once its configuration exists.
    require_development_cas
    require EUDI_TRUST_PUBLIC_URL
    mkdir -p "$TRUST_PUBLISH_DIR"
    eudi_adapter provision-test-relying-parties \
      --secrets-dir "$SECRETS_DIR" --publish-dir "$TRUST_PUBLISH_DIR" \
      --trust-public-url "$EUDI_TRUST_PUBLIC_URL" --public-url "${TEST_RP_PUBLIC_URL:-http://localhost:9433}" \
      --issuer-ca "$PUBLIC_CERTIFICATES_DIR/development-ca/issuer-ca-cert.pem" \
      --test-pid-ca "$PUBLIC_CERTIFICATES_DIR/development-ca/test-pid-ca-cert.pem"
    ;;
  asi-eudi-wallet-verifier)
    # The wallet verifier of the authorization server and the reference QTSP,
    # for the NL Wallet and the EUDI wallets: the authorization server
    # registered as relying party like a source, the PID issuers it trusts,
    # and the API key it uses. Rerun when
    # ASI_EUDI_WALLET_VERIFIER_PUBLIC_URL or ASI_AUTHORIZATION_SERVER_PUBLIC_URL
    # changes, then restart the ASI resources.
    require_development_cas
    require EUDI_TRUST_PUBLIC_URL
    mkdir -p "$TRUST_PUBLISH_DIR"
    eudi_adapter provision-asi-eudi-wallet-verifier \
      --secrets-dir "$SECRETS_DIR" --publish-dir "$TRUST_PUBLISH_DIR" \
      --pid-trust-list-url "$PID_TRUST_LIST_URL" --lote-signer-root "$LOTE_SIGNER_ROOT_FILE" \
      --public-url "${ASI_EUDI_WALLET_VERIFIER_PUBLIC_URL:-http://localhost:9432}" \
      --authorization-server-url "${ASI_AUTHORIZATION_SERVER_PUBLIC_URL:-$PUBLIC_SCHEME://$PUBLIC_HOST:9425}"
    ;;
  business-wallet)
    # The test register that issues the EBWOIDs, with its root among the EBWOID
    # issuers of the credential issuer. That needs a registration that names the
    # EBWOID, so the source's is renewed first. Run it with the eudi profile up,
    # then start the AppHost with the business-wallet profile.
    [ -f "$WALLET_ROOTS_DIR/eudi-wallet-providers.pem" ] || { echo "ERROR: no $WALLET_ROOTS_DIR/eudi-wallet-providers.pem: the business wallet needs its wallet provider there" >&2; exit 1; }
    "$self" wallet-registration SOURCE_ID=belastingdienst
    (cd "$repo/services/business-wallet-demo" && go run . provision \
      --dir "$BUSINESS_WALLET_DIR" --ebwoid-issuers "$WALLET_ROOTS_DIR/ebwoid-issuers.pem")
    ;;
  *)
    echo "ERROR: unknown step $step" >&2
    exit 2
    ;;
esac
