.PHONY: up down logs clean require-ftv-postgres demo-manager manager-seed fsc-local-env fsc-ca fsc-up fsc-networks check-fsc-isolation fsc-all-up fsc-certs fsc-down fsc-test fsc-clean \
        fsc-seed-bri fsc-seed-bri-hv fsc-seed-consent-status fsc-seed-data-usage-index fsc-seed-consent-authorization fsc-seed-ldv-lezen fsc-seed-lvg fsc-seed-int fsc-seed-asip fsc-seed-brp fsc-seed-rvig-source fsc-seed-metadata fsc-pdp-cert pdp-up \
        source-metadata-up \
        require-issuer-ca require-development-cas require-credential-issuer create-development-registrar-root provision-wallet-registration provision-demo-wallet-registrations provision-demo-issuance provision-test-pid provision-qtsp-wallet-registration credential-issuer-up provision-development-certificates provision-qtsp-issuance-certificates provision-asip-seal-certificate provision-asip-qtsp-certificate provision-asi-eudi-wallet-verifier provision-test-relying-parties test-relying-party-up reconcile-sources onboard-demo-sources onboarding-directories demo demo-minimal demo-dvtp demo-eudi \
        demo-full demo-integrator demo-asi demo-down policy-check policy-test demo-qerds qerds-impostor-up test-qerds check-safety fsc-peers fsc-peers-check check-intent-layer md-fmt md-check

-include .env
-include fsc-infra/.env
export

# How often a healthy container is probed. Override in .env.
HEALTHCHECK_INTERVAL ?= 30s

# Local Source Registry onboarding. Development certificates are provisioned
# only by the explicit provision-development-certificates target.
DEVELOPMENT_SOURCE_OIN ?= 99999999900000000200
DEVELOPMENT_BRP_SOURCE_OIN ?= $(DEVELOPMENT_SOURCE_OIN)
DEVELOPMENT_SOURCE_NAME ?= Belastingdienst
DEVELOPMENT_BRP_SOURCE_NAME ?= RvIG
DEVELOPMENT_SOURCE_LOGO ?= assets/issuer-logos/belastingdienst.svg
DEVELOPMENT_BRP_SOURCE_LOGO ?= assets/issuer-logos/rvig.svg
DEVELOPMENT_UNSECURED_SOURCE_OIN ?= 99999999900000000900
DEVELOPMENT_UNSECURED_SOURCE_NAME ?= Demo unsecured source
DEVELOPMENT_UNSECURED_SOURCE_LOGO ?= assets/issuer-logos/belastingdienst.svg
DEVELOPMENT_QTSP_OIN ?= 99999999900000001300
DEVELOPMENT_QTSP_NAME ?= GBO demo test QTSP
# Fictional KvK numbers of the demo sources, for their wallet registrations.
DEVELOPMENT_SOURCE_KVK_NUMBER ?= 99990200
DEVELOPMENT_BRP_SOURCE_KVK_NUMBER ?= 99990300
DEVELOPMENT_UNSECURED_SOURCE_KVK_NUMBER ?= 99990900
WALLET_ROOTS_DIR ?= $(PWD)/.local/wallet-roots
ONBOARDING_OUTWAY_URL ?= http://localhost:$(or $(FSC_PORT_EDI_OUTWAY),8087)
ONBOARDING_SECRETS_DIR ?= $(PWD)/.local/secrets
ONBOARDING_PUBLIC_CERTIFICATES_DIR ?= $(PWD)/.local/public-certificates
EUDI_TRUST_PUBLISH_DIR ?= $(PWD)/.local/public-trust
GBO_LOTE_SIGNER_DIR ?= $(PWD)/.local/lote-signer
# The keys of the test register that issues EBWOIDs. Apart from
# ONBOARDING_SECRETS_DIR, which the credential issuer's containers mount.
BUSINESS_WALLET_DIR ?= $(PWD)/.local/business-wallet
GBO_LOTE_SIGNER_ROOT_FILE ?= $(ONBOARDING_PUBLIC_CERTIFICATES_DIR)/development-ca/lote-ca-cert.pem
GBO_PID_TRUST_LIST_URL ?= $(if $(EUDI_TRUST_PUBLIC_URL),$(patsubst %/,%,$(EUDI_TRUST_PUBLIC_URL))/lote/PIDProviders.jwt)
# Agreed temporary demo shortcut: only the fixed official NL HTTPS endpoint.
# A configured key always enables JWT verification; verification never falls back.
GBO_LOTE_TRUST_NL_HTTPS ?= true
DEVELOPMENT_CA_DIR ?= $(ONBOARDING_SECRETS_DIR)/development-ca
ONBOARDING_TYPE_METADATA_URL ?= $(or $(EUDI_BRI_URL),http://localhost:$(or $(GBO_PORT_EUDI_ADAPTER),9409))
ONBOARDING_STORAGE_BACKEND ?= postgres
ONBOARDING_CERTIFICATE_STORE ?= public-filesystem

.PHONY: provision-trust-list-signer publish-trust-lists

# Sign only on the host. Neither the scheme root nor the list signing key
# belongs in ONBOARDING_SECRETS_DIR or in either public projection.
provision-trust-list-signer:
	@cd services/eudi-adapter && go run . provision-trust-list-signer \
		--root-dir "$(GBO_LOTE_SIGNER_DIR)" --secrets-dir "$(ONBOARDING_SECRETS_DIR)" \
		--public-certificates-dir "$(ONBOARDING_PUBLIC_CERTIFICATES_DIR)" --publish-dir "$(EUDI_TRUST_PUBLISH_DIR)"

# A failed fetch or signature check keeps all four previous lists intact.
publish-trust-lists:
	@test -n "$(EUDI_TRUST_PUBLIC_URL)" || { echo "ERROR: set EUDI_TRUST_PUBLIC_URL" >&2; exit 1; }
	@cd services/eudi-adapter && go run . publish-trust-lists \
		--root-dir "$(GBO_LOTE_SIGNER_DIR)" --secrets-dir "$(ONBOARDING_SECRETS_DIR)" \
		--public-certificates-dir "$(ONBOARDING_PUBLIC_CERTIFICATES_DIR)" --publish-dir "$(EUDI_TRUST_PUBLISH_DIR)" \
		--trust-public-url "$(EUDI_TRUST_PUBLIC_URL)" --nl-config-key-file "$(GBO_LOTE_NL_CONFIG_KEY_FILE)" \
		--trust-nl-https="$(GBO_LOTE_TRUST_NL_HTTPS)" $(GBO_LOTE_PUBLISH_FLAGS)

# Docker network of the fsc-infra instance this checkout uses. Equals
# <FSC_PROJECT_NAME>_default; override in fsc-infra/.env to run a
# per-worktree fsc-infra side by side with another checkout's.
FSC_PROJECT_NAME ?= fsc-infra
FSC_INFRA_NETWORK ?= $(FSC_PROJECT_NAME)_default
# The networks between each Inway and what it publishes, and between the
# source Outways and the sidecars that call them, owned by the same fsc-infra
# instance as <FSC_PROJECT_NAME>_<key> (#700, docs/fsc-service-isolation.md).
FSC_SERVICE_NETWORKS := bd-inway-services brp-inway-services cr-inway-services bd-outway-clients brp-outway-clients
FSC_COMPOSE = docker compose -p $(FSC_PROJECT_NAME) -f fsc-infra/docker-compose.yml

# The base stack joins the networks above as external networks, so Compose
# refuses to start it while they are missing, as after `make demo-down`.
# Targets that start the base stack without the FSC stack create them here,
# labelled as the fsc-infra project's own, so that a later fsc-infra `up`
# uses them and `make demo-down` removes them.
fsc-networks:
	@for pair in default=$(FSC_INFRA_NETWORK) $(foreach n,$(FSC_SERVICE_NETWORKS),$(n)=$(FSC_PROJECT_NAME)_$(n)); do \
	  key="$${pair%%=*}"; name="$${pair#*=}"; \
	  docker network inspect "$$name" >/dev/null 2>&1 || \
	    docker network create \
	      --label com.docker.compose.project=$(FSC_PROJECT_NAME) \
	      --label com.docker.compose.network="$$key" "$$name" >/dev/null || exit 1; \
	done

# Published host ports, with the same defaults compose applies. The demo
# banners must read these too: a checkout that shifts its ports in .env
# to run beside another worktree was handed URLs that do not resolve.
PORT_DEV_PORTAL := $(or $(GBO_PORT_DEVELOPER_PORTAL),9003)
PORT_TOESTEMMINGSPORTAAL := $(or $(GBO_PORT_TOESTEMMINGSPORTAAL),9002)
PORT_DV_MOCK := $(or $(GBO_PORT_DV_MOCK),9001)
PORT_KEYPER_MOCK := $(or $(GBO_PORT_KEYPER_MOCK),9004)
PORT_INTEGRATOR_BACKEND := $(or $(GBO_PORT_INTEGRATOR_BACKEND),9423)
PORT_ASI_PROVIDER := $(or $(GBO_PORT_ASI_PROVIDER),9424)
PORT_ASI_AUTHORIZATION_SERVER := $(or $(GBO_PORT_ASI_AUTHORIZATION_SERVER),9425)
PORT_ASI_DISCOVERY := $(or $(GBO_PORT_ASI_DISCOVERY),9426)
PORT_QTSP := $(or $(GBO_PORT_QTSP),9427)
PORT_ASI_EUDI_WALLET_VERIFIER := $(or $(GBO_PORT_ASI_EUDI_WALLET_VERIFIER),9432)
PORT_JAEGER := $(or $(GBO_PORT_JAEGER),9686)
PORT_PDP := $(or $(GBO_PORT_OPA),9181)
PORT_EUDI_ADAPTER := $(or $(GBO_PORT_EUDI_ADAPTER),9409)
PORT_CREDENTIAL_ISSUER := $(or $(GBO_PORT_CREDENTIAL_ISSUER),9429)
PORT_BUSINESS_WALLET := $(or $(GBO_PORT_BUSINESS_WALLET),9434)
PORT_QERDS_SENDER := $(or $(GBO_PORT_QERDS_SENDER),9435)
PORT_DVTP_ONBOARDING_REGISTER := $(or $(GBO_PORT_DVTP_ONBOARDING_REGISTER),9415)

PUBLIC_HOST := $(or $(GBO_PUBLIC_HOST),localhost)
PUBLIC_SCHEME := $(or $(GBO_PUBLIC_SCHEME),http)

# banner <label> <port> [scheme] — one "  Label:  <scheme>://<host>:<port>" line.
banner = @printf "  %-21s %s://%s:%s\n" "$(1)" "$(or $(3),$(PUBLIC_SCHEME))" "$(PUBLIC_HOST)" "$(2)"

# The OpenFTV PDP writes its Authorization Decision Log to postgres-ftv and
# refuses to start without it, so every profile needs this password — not
# just `make demo-manager`. The developer portal reads that log with a
# SELECT-only role of its own, whose password is required alongside it.
require-ftv-postgres:
	@test -n "$(FTV_POSTGRES_PASSWORD)" || (echo "FTV_POSTGRES_PASSWORD is required (see .env.example)" >&2; exit 1)
	@test -n "$(FTV_ADL_READER_PASSWORD)" || (echo "FTV_ADL_READER_PASSWORD is required (see .env.example)" >&2; exit 1)

# ── Policy check ─────────────────────────────────────────────────────────
# The PDP hot-reloads ./policies, but a module that does not compile is
# swallowed: OpenFTV logs `policy added/replaced` for it all the same, stays
# healthy and keeps answering with the rules it had before (#151). This
# reports the error with file and line, without the stack running. Run it
# after every edit; every target that starts the PDP runs it first.
# Same image and checks as the rego job in .github/workflows/ci.yml — bump
# the digest in both places together.
OPA_IMAGE ?= openpolicyagent/opa:1.9.0-static@sha256:60b6af32b58377718546ac7d4634eecbfe50ec36f7d3ca3f8ebf515f9826c2ac
OPA = docker run --rm -v "$(CURDIR)/policies:/src/policies:ro" -w /src $(OPA_IMAGE)

# The PAP loads every file under policies/ as Rego, and one that does not
# parse drops every policy after it in walk order (see the rego job in ci.yml).
policy-check: fsc-peers-check
	@stray=$$(find policies -type f ! -name '*.rego' -print); \
	if [ -n "$$stray" ]; then \
	  echo "non-Rego files under policies/ (move them elsewhere):" >&2; \
	  echo "$$stray" >&2; \
	  exit 1; \
	fi
	@dupes=$$(find policies -name '*.rego' -exec basename {} \; | sort | uniq -d); \
	if [ -n "$$dupes" ]; then \
	  echo "Rego file names used twice under policies/ (OpenFTV keys policies by file name):" >&2; \
	  echo "$$dupes" >&2; \
	  exit 1; \
	fi
	@$(OPA) check policies
	@echo "-> policies/ compiles"

# Format diff and unit tests on top: slower, for before a PR rather than
# after every edit. The consent tests sign and verify real ES256 tokens and
# evaluate the decision for every field of the request, which takes several
# seconds per test when they run in parallel: above OPA's default limit of
# 5s per test. Same value as the opa test step in ci.yml.
OPA_TEST_TIMEOUT ?= 30s

policy-test: policy-check
	$(OPA) fmt --diff policies
	$(OPA) test policies -v --timeout $(OPA_TEST_TIMEOUT)

check-safety:
	./scripts/check-safety.sh

# The policies read the FSC peer IDs of the parties from
# policies/gbo/fsc_peers.rego, generated from fsc-infra/peers.txt. Run
# fsc-peers after changing peers.txt; fsc-peers-check (part of policy-check,
# and in CI) fails when that file is stale, or when the DVTP onboarding
# register's demo.json names a peer that peers.txt does not hold.
fsc-peers:
	./scripts/gen-fsc-peers.sh

fsc-peers-check:
	@./scripts/check-fsc-peers.sh

# On a running stack: every FSC listener answers only on the network of the
# Inway that publishes it (#700, docs/fsc-service-isolation.md).
check-fsc-isolation:
	./scripts/check-fsc-isolation.sh

# Structural check of the AGENTS.md files; see docs/intent-layer.md.
# CI runs the same script.
check-intent-layer:
	./scripts/intent-layer.sh check

# Markdown formatting (oxfmt, 80 columns); CI runs the same script.
md-fmt:
	./scripts/md-format.sh fmt

md-check:
	./scripts/md-format.sh check

up: policy-check require-ftv-postgres fsc-networks fsc-pdp-cert
	docker compose up --build -d

down:
	docker compose down

# ── Demo bootstrap targets ───────────────────────────────────────────────
# Each target brings up one of the compose-profile combinations.
#
#   make demo          → default DvTP flow (over real FSC via Hypotheekverlener-mock)
#   make demo-minimal  → base only: openftv-pdp/sources/consent-register/logbooks/dev-portal + observability
#   make demo-dvtp     → alias for 'make demo'
#   make demo-eudi     → EUDI flow over real FSC (auto init + seed-bri)
#   make demo-full     → everything on (DvTP + EUDI + fsc-infra)
#   make demo-manager  → base + OpenFTV Manager owning policy distribution
#   make demo-down     → everything down (main + fsc-infra)

demo: demo-dvtp

demo-minimal: policy-check require-ftv-postgres fsc-networks fsc-pdp-cert
	@echo "-> Base stack (no profile)"
	docker compose up --build -d
	@echo ""
	$(call banner,Dev-portal:,$(PORT_DEV_PORTAL))
	$(call banner,Jaeger:,$(PORT_JAEGER))
	@echo "  OpenFTV PDP:          https://localhost:$(PORT_PDP)/authzen/v1/evaluation (POST)"

# The management plane: the Manager owns the policies and ships them to the
# PDP as a bundle, instead of the PDP loading ./policies from disk. Opt-in,
# because it trades the edit-and-save hot-reload loop for a deliberate
# deploy step — which is the point, but not what you want while writing Rego.
# The PDP pulls its bundle once, at boot, so the Manager is seeded first.
MANAGER_COMPOSE = GBO_BUNDLE_MANAGER=http://openftv-manager:9443/v1/bundle/gbo-pdp docker compose --profile manager

demo-manager: policy-check require-ftv-postgres fsc-networks fsc-pdp-cert
	@test -n "$(KEYCLOAK_ADMIN_PASSWORD)" || (echo "KEYCLOAK_ADMIN_PASSWORD is required" >&2; exit 1)
	@test -n "$(FTV_MANAGER_AUDITOR_PASSWORD)" || (echo "FTV_MANAGER_AUDITOR_PASSWORD is required" >&2; exit 1)
	@test -n "$(FTV_MANAGER_DEPLOY_PASSWORD)" || (echo "FTV_MANAGER_DEPLOY_PASSWORD is required" >&2; exit 1)
	@echo "-> OpenFTV Manager (PAP/PIP, bundle distribution), seeded before the PDP starts"
	$(MANAGER_COMPOSE) up --build -d --wait openftv-manager
	./scripts/seed-openftv-manager.py --url http://localhost:$${GBO_PORT_FTV_MANAGER:-9280}
	@echo "-> Base stack; the PDP pulls the seeded bundle at boot"
	$(MANAGER_COMPOSE) up --build -d
	@echo ""
	@echo "  Manager API:   http://localhost:$${GBO_PORT_FTV_MANAGER:-9280}/v1/policies"
	@echo "  Bundle (PDP):  http://localhost:$${GBO_PORT_FTV_MANAGER_INTERNAL:-9281}/v1/bundle/gbo-pdp"
	@echo "  Re-seed after editing policies/:  make manager-seed"

# Push the current policies/ into the Manager and redeploy them. Policies
# that no longer exist in git are retired (untagged) rather than deleted —
# DELETE is broken upstream, see ICTU-37.
manager-seed: policy-check
	@test -n "$(FTV_MANAGER_DEPLOY_PASSWORD)" || (echo "FTV_MANAGER_DEPLOY_PASSWORD is required" >&2; exit 1)
	./scripts/seed-openftv-manager.py --url http://localhost:$${GBO_PORT_FTV_MANAGER:-9280}
	docker compose --profile manager restart openftv-pdp

demo-dvtp: policy-check require-ftv-postgres fsc-all-up fsc-seed-bri fsc-seed-bri-hv fsc-seed-consent-status fsc-seed-data-usage-index fsc-seed-consent-authorization fsc-seed-lvg fsc-seed-ldv-lezen
	@echo "-> DvTP stack: base + dienstverlener + toestemmingsportaal (via real FSC)"
	docker compose --profile dvtp up --build -d
	@echo ""
	$(call banner,Dev-portal:,$(PORT_DEV_PORTAL))
	$(call banner,Toestemmingsportaal:,$(PORT_TOESTEMMINGSPORTAAL))
	$(call banner,Dienstverlener:,$(PORT_DV_MOCK))
	$(call banner,Installatie Register:,$(PORT_KEYPER_MOCK))
	@printf "  %-21s http://localhost:%s\n" "DvTP toelatingsregister:" "$(PORT_DVTP_ONBOARDING_REGISTER)"
	$(call banner,Jaeger:,$(PORT_JAEGER))

source-metadata-up: policy-check fsc-pdp-cert
	docker compose up --build --force-recreate -d openftv-pdp graphql-server brp-graphql-server unsecured-graphql-server bron-sidecar brp-sidecar

onboarding-directories:
	@echo "-> Source onboarding state is stored in PostgreSQL"

# For the targets that sign with the issuer CA only.
require-issuer-ca:
	@test -f "$(DEVELOPMENT_CA_DIR)/issuer-ca-key.pem" || { echo "ERROR: pre-provisioned EUDI CA file is required: $(DEVELOPMENT_CA_DIR)/issuer-ca-key.pem"; echo "       Set ONBOARDING_SECRETS_DIR to the managed secrets root; trust anchors are never generated."; exit 1; }
	@test -f "$(DEVELOPMENT_CA_DIR)/issuer-ca-cert.pem" || { echo "ERROR: pre-provisioned EUDI CA file is required: $(DEVELOPMENT_CA_DIR)/issuer-ca-cert.pem"; exit 1; }
	@test -f "$(DEVELOPMENT_CA_DIR)/reader-ca-cert.pem" || { echo "ERROR: pre-provisioned EUDI CA file is required: $(DEVELOPMENT_CA_DIR)/reader-ca-cert.pem"; exit 1; }

require-development-cas: require-issuer-ca
	@test -f "$(DEVELOPMENT_CA_DIR)/reader-ca-key.pem" || { echo "ERROR: pre-provisioned EUDI CA file is required: $(DEVELOPMENT_CA_DIR)/reader-ca-key.pem"; exit 1; }

# Development seal certificate for the ASIP mock (services/asi-provider),
# issued by the pre-provisioned development issuer CA. Not a qualified
# certificate for electronic seals.
ASIP_SEAL_DIR ?= $(ONBOARDING_SECRETS_DIR)/asi-provider
provision-asip-seal-certificate: require-issuer-ca
	@cd services/asi-provider && go run . provision-seal-certificate \
		--ca-key "$(DEVELOPMENT_CA_DIR)/issuer-ca-key.pem" \
		--ca-cert "$(DEVELOPMENT_CA_DIR)/issuer-ca-cert.pem" \
		--out-dir "$(ASIP_SEAL_DIR)"

# Configuration of the ASI's wallet verifier (eudi-wallet-verifier, #639),
# for the NL Wallet and the EUDI wallets: the authorization server registered as relying party like a source
# (a WRPAC under the reader root and a WRPRC with the Service_Provider
# entitlement for the PID claims of its login, fictional KvK number
# 99991400), the PID issuers it trusts (the NL PID issuer CAs and the test
# PID root when provisioned), and the API key the authorization server uses.
# When the reference QTSP is registered (provision-qtsp-wallet-registration),
# its login gets usecase qtsp-login with the QTSP's own WRPAC and a WRPRC for
# the four claims of its login; it shares the API key, a demo shortcut.
# Needs the registrar root and EUDI_TRUST_PUBLIC_URL, as
# provision-wallet-registration does. Run again when
# ASI_EUDI_WALLET_VERIFIER_PUBLIC_URL or ASI_AUTHORIZATION_SERVER_PUBLIC_URL
# changes; the next make demo-asi then recreates the ASI services. The files
# stay private to the user who ran this; the one-shot service
# eudi-wallet-verifier-runtime copies them for the verifier's user (1000).
ASI_EUDI_WALLET_VERIFIER_DIR ?= $(ONBOARDING_SECRETS_DIR)/asi-eudi-wallet-verifier
ASI_EUDI_WALLET_VERIFIER_PUBLIC_URL ?= http://localhost:$(PORT_ASI_EUDI_WALLET_VERIFIER)
provision-asi-eudi-wallet-verifier: require-development-cas
	@test -n "$(EUDI_TRUST_PUBLIC_URL)" || { echo "ERROR: set EUDI_TRUST_PUBLIC_URL (public host of the trust host)"; exit 1; }
	@mkdir -p "$(EUDI_TRUST_PUBLISH_DIR)"
	@cd services/eudi-adapter && go run . provision-asi-eudi-wallet-verifier \
		--secrets-dir "$(ONBOARDING_SECRETS_DIR)" --publish-dir "$(EUDI_TRUST_PUBLISH_DIR)" \
		--pid-trust-list-url "$(GBO_PID_TRUST_LIST_URL)" --lote-signer-root "$(GBO_LOTE_SIGNER_ROOT_FILE)" \
		--public-url "$(ASI_EUDI_WALLET_VERIFIER_PUBLIC_URL)" \
		--authorization-server-url "$(or $(ASI_AUTHORIZATION_SERVER_PUBLIC_URL),$(PUBLIC_SCHEME)://$(PUBLIC_HOST):$(PORT_ASI_AUTHORIZATION_SERVER))"
	@touch "$(ASI_EUDI_WALLET_VERIFIER_DIR)/.provisioned"

# The test relying parties of the developer portal: two fictional
# Service_Providers under the development reader CA, registered for every
# attestation type and claim of the credential issuer, which this reads
# from the running issuer's metadata (make credential-issuer-up first). Run
# again after a new attestation type; then make test-relying-party-up.
TEST_RP_PUBLIC_URL ?= http://localhost:$(or $(GBO_PORT_TEST_RP),9433)
provision-test-relying-parties: require-development-cas
	@test -n "$(EUDI_TRUST_PUBLIC_URL)" || { echo "ERROR: set EUDI_TRUST_PUBLIC_URL (public host of the trust host)"; exit 1; }
	@mkdir -p "$(EUDI_TRUST_PUBLISH_DIR)"
	@cd services/eudi-adapter && go run . provision-test-relying-parties \
		--secrets-dir "$(ONBOARDING_SECRETS_DIR)" --publish-dir "$(EUDI_TRUST_PUBLISH_DIR)" \
		--trust-public-url "$(EUDI_TRUST_PUBLIC_URL)" --public-url "$(TEST_RP_PUBLIC_URL)" \
		--issuer-ca "$(ONBOARDING_PUBLIC_CERTIFICATES_DIR)/development-ca/issuer-ca-cert.pem" \
		--test-pid-ca "$(ONBOARDING_PUBLIC_CERTIFICATES_DIR)/development-ca/test-pid-ca-cert.pem"

# The business wallet demo (services/business-wallet-demo), after make
# demo-eudi or demo-full: a page where a test company gets its VAT number in a
# business wallet. provision-business-wallet makes the test register that
# issues the EBWOIDs and adds its root to the EBWOID issuers the credential
# issuer trusts. The wallet's attestation comes from the EU test service, so
# eudi-wallet-providers.pem must hold that provider's CA
# (docs/build-gbo-wallet.md).
provision-business-wallet:
	@cd services/business-wallet-demo && go run . provision \
		--dir "$(abspath $(BUSINESS_WALLET_DIR))" \
		--ebwoid-issuers "$(abspath $(WALLET_ROOTS_DIR))/ebwoid-issuers.pem"

business-wallet-up:
	docker compose --profile business-wallet up -d --build --force-recreate \
		business-wallet-runtime business-wallet-config business-wallet-demo business-wallet

demo-business-wallet: require-credential-issuer
	@test -f "$(WALLET_ROOTS_DIR)/eudi-wallet-providers.pem" || { echo "ERROR: no $(WALLET_ROOTS_DIR)/eudi-wallet-providers.pem: the business wallet needs its wallet provider there"; exit 1; }
	$(MAKE) provision-business-wallet
	$(MAKE) provision-wallet-registration SOURCE_ID=belastingdienst
	$(MAKE) credential-issuer-up
	$(MAKE) business-wallet-up
	$(call banner,Business wallet:,$(PORT_BUSINESS_WALLET))

# Registered delivery to a business (services/qerds-demo), after make
# demo-business-wallet: a page of a test authority that sends a message, and a
# mailbox on the page of the business wallet. That page starts again, so its
# wallets are empty. Two Domibus servers: about 3 GB of memory and a few
# minutes to start.
demo-qerds:
	@test -f "$(BUSINESS_WALLET_DIR)/root.pem" || { echo "ERROR: run make demo-business-wallet first"; exit 1; }
	docker compose --profile qerds up -d --build --wait --wait-timeout 600 qerds-sender qerds-mailbox \
		qerds-authority-access-point qerds-company-access-point
	EBW_MAILBOX_URL=http://qerds-mailbox:8080 $(MAKE) business-wallet-up
	$(call banner,Test authority:,$(PORT_QERDS_SENDER))
	$(call banner,Business wallet:,$(PORT_BUSINESS_WALLET))

# A sender that uses the name of the test authority with a key of its own.
qerds-impostor-up:
	docker compose --profile qerds --profile qerds-impostor up -d qerds-impostor-access-point

# The cases in services/qerds-demo/README.md, against the running servers. It
# stops and starts the access points; takes ten to twenty minutes.
test-qerds:
	bash services/qerds-demo/e2e/cases.sh

test-relying-party-up:
	docker compose --profile test-relying-party up -d --build --force-recreate test-relying-party-runtime test-relying-party

# Test QTSP certificate for the ASIP authorization server
# (services/asi-authorization-server), issued by the development reader CA.
# Its organizationIdentifier matches the test QTSP in the stub register.
# Not a Wallet-Relying Party Access Certificate.
ASIP_QTSP_DIR ?= $(ONBOARDING_SECRETS_DIR)/asi-qtsp
provision-asip-qtsp-certificate: require-development-cas
	@cd services/asi-authorization-server && go run . provision-qtsp-certificate \
		--ca-key "$(DEVELOPMENT_CA_DIR)/reader-ca-key.pem" \
		--ca-cert "$(DEVELOPMENT_CA_DIR)/reader-ca-cert.pem" \
		--out-dir "$(ASIP_QTSP_DIR)"

provision-development-certificates: require-issuer-ca
	@test -n "$(SOURCE_ID)" || { echo "ERROR: SOURCE_ID=<source_id> is required"; exit 1; }
	@test -n "$(SOURCE_OIN)" || { echo "ERROR: SOURCE_OIN=<20-digit OIN> is required"; exit 1; }
	@cd services/eudi-adapter && go run . provision-development-certificates \
		--source-id "$(SOURCE_ID)" \
		--source-oin "$(SOURCE_OIN)" \
		--source-name "$(SOURCE_NAME)" \
		--source-description "$(SOURCE_DESCRIPTION)" \
		--source-logo "$(if $(SOURCE_LOGO),$(abspath $(SOURCE_LOGO)),)" \
		--secrets-dir "$(ONBOARDING_SECRETS_DIR)" \
		--public-certificates-dir "$(ONBOARDING_PUBLIC_CERTIFICATES_DIR)"

# Issuer, status-list and internal callback TLS certificates of the reference
# QTSP. They are separate from its ASIP client certificate.
provision-qtsp-issuance-certificates: require-issuer-ca
	@cd services/eudi-adapter && go run . provision-qtsp-issuance-certificates \
		--qtsp-oin "$(DEVELOPMENT_QTSP_OIN)" \
		--qtsp-name "$(DEVELOPMENT_QTSP_NAME)" \
		--secrets-dir "$(ONBOARDING_SECRETS_DIR)" \
		--tls-host qtsp-reference

# Registrar root for the Registration Certificates (WRPRC) of the credential
# issuer. The one trust anchor this setup creates: only on request, once, next
# to the pre-provisioned CAs, and never replaced, since wallets trust it by its
# key. It is a root of its own because a wallet
# recognises a WRPRC signer only by the trust list it chains to. Its
# certificate is copied to the public certificate projection.
create-development-registrar-root:
	@cd services/eudi-adapter && go run . create-development-registrar-root \
		--secrets-dir "$(ONBOARDING_SECRETS_DIR)" --public-certificates-dir "$(ONBOARDING_PUBLIC_CERTIFICATES_DIR)"

# Wallet registration of one source for the credential issuer: its
# access certificate (WRPAC) under the reader root and its registration
# certificate (WRPRC) for the types activated in the active Source Release,
# plus the reader-root CRL and the WRPRC status list in
# EUDI_TRUST_PUBLISH_DIR for the trust host. A container in the eudi network
# exports the source from the Source Registry; the signing runs here, so the
# CA keys never enter a container. Needs EUDI_TRUST_PUBLIC_URL, and the
# first time KVK_NUMBER: the organizationIdentifier is NTRNL-<KvK number>
# (ETSI EN 319 412-1 has no identity type for an OIN).
provision-wallet-registration: require-development-cas
	@test -n "$(SOURCE_ID)" || { echo "ERROR: SOURCE_ID=<source_id> is required"; exit 1; }
	@mkdir -p "$(EUDI_TRUST_PUBLISH_DIR)"
	@# Built apart: run --build prints the build progress on stdout, into the JSON.
	@docker compose --profile eudi --profile wallet-registration build --with-dependencies wallet-registration-source >&2
	@docker compose --profile eudi --profile wallet-registration run --rm -T wallet-registration-source --source-id "$(SOURCE_ID)" \
		| (cd services/eudi-adapter && go run . provision-wallet-registration --source-file - \
			--secrets-dir "$(ONBOARDING_SECRETS_DIR)" --publish-dir "$(EUDI_TRUST_PUBLISH_DIR)" --kvk-number "$(KVK_NUMBER)")

# Wallet registrations of the three demo sources. A source that is registered
# keeps its KvK number; the numbers above are only for the first time.
provision-demo-wallet-registrations: require-development-cas
	@set -eu; record="$(DEVELOPMENT_CA_DIR)/wallet-registration.json"; \
	for source in belastingdienst:$(DEVELOPMENT_SOURCE_KVK_NUMBER) rvig:$(DEVELOPMENT_BRP_SOURCE_KVK_NUMBER) demo-unsecured:$(DEVELOPMENT_UNSECURED_SOURCE_KVK_NUMBER); do \
	  id="$${source%%:*}"; number="$${source#*:}"; \
	  if [ -f "$$record" ] && jq -e --arg id "$$id" '.kvk_numbers[$$id]' "$$record" >/dev/null; then number=; fi; \
	  $(MAKE) provision-wallet-registration SOURCE_ID="$$id" KVK_NUMBER="$$number"; \
	done

# Everything the credential issuer cannot start without and make cannot
# create: settings, the registrar root, the trust list signer and the trusted
# wallet providers. Names all that is missing at once, before a demo target
# starts anything.
CREDENTIAL_ISSUER_REQUIRED_VARS := ISSUER_PUBLIC_URL EUDI_TRUST_PUBLIC_URL EUDI_BRI_URL EUDI_POSTGRES_PASSWORD SOURCE_REGISTRY_PASSWORD SOURCE_REGISTRY_READER_PASSWORD CREDENTIAL_ISSUER_DB_PASSWORD ISSUER_EUDI_KEY_STORAGE ISSUER_EUDI_USER_AUTHENTICATION
require-credential-issuer: require-development-cas
	@missing=; for v in $(CREDENTIAL_ISSUER_REQUIRED_VARS); do \
	  eval "val=\$${$$v:-}"; [ -n "$$val" ] || missing="$$missing $$v"; \
	done; \
	fail=; \
	if [ -n "$$missing" ]; then echo "ERROR: missing settings (see .env.example):$$missing"; fail=1; fi; \
	if [ ! -f "$(DEVELOPMENT_CA_DIR)/registrar-ca-key.pem" ]; then echo "ERROR: no registrar root; run make create-development-registrar-root (once)"; fail=1; fi; \
	if [ ! -f "$(GBO_LOTE_SIGNER_ROOT_FILE)" ]; then echo "ERROR: no trust list signer; run make provision-trust-list-signer (once) and make publish-trust-lists"; fail=1; \
	elif [ ! -f "$(EUDI_TRUST_PUBLISH_DIR)/lote/PIDProviders.jwt" ]; then echo "ERROR: no trust lists; run make publish-trust-lists"; fail=1; fi; \
	if [ ! -f "$(WALLET_ROOTS_DIR)/nl-wallet-providers.pem" ] && [ ! -f "$(WALLET_ROOTS_DIR)/eudi-wallet-providers.pem" ]; then \
	  echo "ERROR: no trusted wallet providers: put nl-wallet-providers.pem and/or eudi-wallet-providers.pem in $(WALLET_ROOTS_DIR) (WALLET_ROOTS_DIR)"; fail=1; fi; \
	[ -z "$$fail" ]

# The credential issuer and the trust host. The issuer reads its configuration
# at start only, so this materializes it again from the active Source Release
# and recreates the issuer: run it after a change of the release, of a wallet
# registration or of the issuer's settings.
credential-issuer-up: require-credential-issuer
	@test -f "$(EUDI_TRUST_PUBLISH_DIR)/reader-root.crl" || { echo "ERROR: run make provision-demo-wallet-registrations first"; exit 1; }
	docker compose --profile eudi up -d --build --force-recreate \
		credential-issuer-materialize eudi-credential-issuer trust-host test-pid-source

# Test PID provider of the credential issuer: a PID of the NL type
# (urn:eudi:pid:nl:1) for wallets without a real one, under a development
# root of its own that only the demo's wallet builds and verifier trust. It
# is registered like a source (WRPAC, WRPRC with the PID_Provider
# entitlement, fictitious KvK number 99990100) and fed by test-pid-source.
# A Document Signer certificate under the same root signs the test PID as
# an ISO mdoc, which the issuer has behind an https ISSUER_PUBLIC_URL
# with eudi-wallet-providers.pem mounted.
# Signs on the host; the root key stays in TEST_PID_ROOT_DIR, outside every
# container mount. The issuer certificate names the test PID's credential
# issuer identifiers under ISSUER_PUBLIC_URL; another URL renews it for the
# same key. A second run keeps the root and every key. Then run
# make credential-issuer-up.
TEST_PID_ROOT_DIR ?= $(PWD)/.local/test-pid-root
provision-test-pid: require-development-cas
	@test -n "$(ISSUER_PUBLIC_URL)" || { echo "ERROR: set ISSUER_PUBLIC_URL (public host of the issuer)"; exit 1; }
	@mkdir -p "$(EUDI_TRUST_PUBLISH_DIR)"
	@cd services/eudi-adapter && go run . provision-test-pid \
		--secrets-dir "$(ONBOARDING_SECRETS_DIR)" --publish-dir "$(EUDI_TRUST_PUBLISH_DIR)" \
		--public-certificates-dir "$(ONBOARDING_PUBLIC_CERTIFICATES_DIR)" --root-dir "$(TEST_PID_ROOT_DIR)" \
		--issuer-public-url "$(ISSUER_PUBLIC_URL)"

# The reference QTSP as a provider of the credential issuer: a WRPAC and
# a WRPRC (QEAA_Provider, fictional KvK number 99991300) next to the
# certificates of make provision-qtsp-issuance-certificates. Then run
# make credential-issuer-up.
provision-qtsp-wallet-registration: require-development-cas
	@mkdir -p "$(EUDI_TRUST_PUBLISH_DIR)"
	@cd services/eudi-adapter && go run . provision-qtsp-wallet-registration \
		--secrets-dir "$(ONBOARDING_SECRETS_DIR)" --publish-dir "$(EUDI_TRUST_PUBLISH_DIR)"

reconcile-sources:
	docker compose --profile onboarding run --build --rm source-reconciler

# Complete, idempotent local onboarding for both demo sources. The sequence is
# explicit so a clean checkout cannot configure the credential issuer before
# metadata has been published, transported through FSC, verified and activated.
onboard-demo-sources: require-issuer-ca
	$(MAKE) fsc-all-up
	$(MAKE) source-metadata-up
	$(MAKE) fsc-seed-bri
	$(MAKE) fsc-seed-rvig-source
	$(MAKE) fsc-seed-metadata
	$(MAKE) provision-development-certificates SOURCE_ID=belastingdienst SOURCE_OIN=$(DEVELOPMENT_SOURCE_OIN) SOURCE_NAME="$(DEVELOPMENT_SOURCE_NAME)" SOURCE_LOGO="$(DEVELOPMENT_SOURCE_LOGO)"
	$(MAKE) provision-development-certificates SOURCE_ID=rvig SOURCE_OIN=$(DEVELOPMENT_BRP_SOURCE_OIN) SOURCE_NAME="$(DEVELOPMENT_BRP_SOURCE_NAME)" SOURCE_LOGO="$(DEVELOPMENT_BRP_SOURCE_LOGO)"
	$(MAKE) provision-development-certificates SOURCE_ID=demo-unsecured SOURCE_OIN=$(DEVELOPMENT_UNSECURED_SOURCE_OIN) SOURCE_NAME="$(DEVELOPMENT_UNSECURED_SOURCE_NAME)" SOURCE_LOGO="$(DEVELOPMENT_UNSECURED_SOURCE_LOGO)"
	$(MAKE) reconcile-sources

# What the wallet needs of the demo sources and the reference QTSP at the
# credential issuer, from the active Source Release.
# Sequential: each step reads what the one before it made.
provision-demo-issuance: require-development-cas
	$(MAKE) onboard-demo-sources
	$(MAKE) provision-qtsp-issuance-certificates
	$(MAKE) provision-qtsp-wallet-registration
	$(MAKE) provision-demo-wallet-registrations

demo-eudi: require-credential-issuer policy-check require-ftv-postgres provision-demo-issuance
	@echo "-> EUDI stack: base + eudi branch + fsc-infra"
	docker compose --profile eudi up --build -d
	$(MAKE) credential-issuer-up
	@echo ""
	$(call banner,Dev-portal:,$(PORT_DEV_PORTAL))
	$(call banner,Credential issuer:,$(PORT_CREDENTIAL_ISSUER))
	$(call banner,EUDI-adapter:,$(PORT_EUDI_ADAPTER))
	$(call banner,Jaeger:,$(PORT_JAEGER))

demo-full: require-credential-issuer policy-check require-ftv-postgres provision-demo-issuance fsc-seed-bri-hv fsc-seed-consent-status fsc-seed-data-usage-index fsc-seed-consent-authorization fsc-seed-lvg fsc-seed-ldv-lezen
	@echo "-> Full stack: everything on"
	docker compose --profile full up --build -d
	$(MAKE) credential-issuer-up

# Opt-in: an integrator that queries BD on behalf of Hypotheek-BV, next to
# the direct path the demo uses by default. Run after demo-dvtp or demo-full:
# it adds the integrator's FSC peer (...1100), seeds the delegated contract
# and starts integrator-backend. The admission register already lists the
# integrator; see docs/integrator.md.
demo-integrator: fsc-certs
	$(FSC_COMPOSE) --profile integrator up -d int-controller int-manager int-outway int-txlog-api
	$(MAKE) fsc-seed-int
	docker compose --profile integrator up --build -d integrator-backend
	$(call banner,Integrator-backend:,$(PORT_INTEGRATOR_BACKEND))

# Opt-in: the ASIP mock of the ETSI TS 119 478 route (services/asi-provider,
# services/asi-authorization-server; epic #336). Run after demo-eudi or
# demo-full: those publish the BRP source (service brp on ...0200). It adds the
# ASIP's FSC peer (...1200), seeds its contract for brp with the grant link
# /brp, issues the development seal certificate when missing, and starts both
# services, the discovery stub and the reference QTSP (with a test QTSP
# certificate when missing), the wallet verifier when it is provisioned and,
# with the tunnel
# overlay, the Cloudflare tunnel. The admission register lists the ASIP as a
# system participant.
demo-asi: fsc-certs
	$(FSC_COMPOSE) --profile asi up -d asip-controller asip-manager asip-outway asip-txlog-api
	$(MAKE) fsc-seed-asip
	@test -f "$(ASIP_SEAL_DIR)/seal-cert.pem" || $(MAKE) provision-asip-seal-certificate
	@test -f "$(ASIP_QTSP_DIR)/qtsp-cert.pem" || $(MAKE) provision-asip-qtsp-certificate
	$(MAKE) provision-qtsp-issuance-certificates
	@# After a new provisioning (its marker) the services are recreated:
	@# compose does not see the new files, and the QTSP registers again, as
	@# the authorization server keeps registrations in memory.
	@# The wallet verifier runs when it is provisioned
	@# (make provision-asi-eudi-wallet-verifier); without it the
	@# authorization server and the QTSP offer no wallet login.
	@recreate=; if [ -f "$(ASI_EUDI_WALLET_VERIFIER_DIR)/.provisioned" ]; then recreate=--force-recreate; fi; \
	if [ -f "$(ASI_EUDI_WALLET_VERIFIER_DIR)/config.json" ]; then docker compose --profile asi up --build -d $$recreate eudi-wallet-verifier; \
	else echo "-> eudi-wallet-verifier not provisioned: DigiD (mock) only, no wallet login (make provision-asi-eudi-wallet-verifier)"; fi && \
	docker compose --profile asi up --build -d $$recreate asi-authorization-server asi-provider asi-discovery-stub qtsp-reference && \
	rm -f "$(ASI_EUDI_WALLET_VERIFIER_DIR)/.provisioned"
	@# With the Cloudflare tunnel overlay (COMPOSE_FILE), the wallet reaches the
	@# verifier through the tunnel: start it, or recreate it so it joins the
	@# backend network. --no-deps leaves the EUDI services alone.
	@if docker compose --profile asi config --services 2>/dev/null | grep -qx eudi-tunnel; then \
	  docker compose --profile asi up -d --no-deps eudi-tunnel; \
	fi
	$(call banner,ASI authorization server:,$(PORT_ASI_AUTHORIZATION_SERVER))
	$(call banner,ASIP:,$(PORT_ASI_PROVIDER))
	$(call banner,ASI discovery (stub):,$(PORT_ASI_DISCOVERY))
	$(call banner,Reference QTSP:,$(PORT_QTSP))
	$(call banner,ASI wallet verifier:,$(PORT_ASI_EUDI_WALLET_VERIFIER))

demo-down:
	docker compose --profile full --profile manager --profile integrator --profile asi --profile test-relying-party --profile business-wallet --profile qerds --profile qerds-impostor down
	$(FSC_COMPOSE) --profile integrator --profile asi down

logs:
	docker compose logs -f

clean:
	docker compose down -v --rmi local

# --- FSC-infra (productionisation) --------------------------------------
# Runs our own root-CA + certportal. Separate from the main demo stack.

fsc-local-env:
	@if [ ! -f fsc-infra/.env ]; then \
		umask 077; \
		printf 'FSC_POSTGRES_PASSWORD=%s\n' "$$(openssl rand -hex 24)" > fsc-infra/.env; \
		echo "-> Generated ignored fsc-infra/.env for local FSC"; \
	fi

fsc-ca:
	@if [ ! -f fsc-infra/pki/ca/root.pem ]; then bash fsc-infra/pki/generate-root-ca.sh; fi

fsc-up: fsc-local-env fsc-ca
	$(FSC_COMPOSE) up --build -d cfssl certportal

# Generates the certificates of every party in fsc-infra/peers.txt; parties
# whose certificates exist are skipped.
fsc-certs: fsc-up
	bash fsc-infra/pki/bootstrap-peer.sh $$(bash fsc-infra/pki/bootstrap-peer.sh --list | cut -f1)

fsc-directory-up: fsc-certs
	$(FSC_COMPOSE) up --build -d cfssl certportal postgres directory-migrations-controller directory-migrations-manager directory-migrations-txlog-api directory-controller directory-manager directory-inway directory-txlog-api directory-ui

fsc-edi-up: fsc-directory-up
	$(FSC_COMPOSE) up --build -d cfssl certportal postgres directory-migrations-controller directory-migrations-manager directory-migrations-txlog-api directory-controller directory-manager directory-inway directory-txlog-api directory-ui edi-migrations-controller edi-migrations-manager edi-migrations-txlog-api edi-controller edi-manager edi-outway edi-txlog-api

fsc-bd-up: fsc-directory-up fsc-pdp-cert
	$(MAKE) pdp-up
	$(FSC_COMPOSE) up --build -d cfssl certportal postgres directory-migrations-controller directory-migrations-manager directory-migrations-txlog-api directory-controller directory-manager directory-inway directory-txlog-api directory-ui bd-migrations-controller bd-migrations-manager bd-migrations-txlog-api bd-controller bd-manager bd-inway bd-txlog-api

fsc-pdp-cert:
	@if [ ! -f services/openftv-pdp/certs/pdp-service.pem ]; then \
		bash fsc-infra/pki/generate-pdp-cert.sh; \
	fi

# The source Managers decide on incoming contracts through the OpenFTV PDP
# (--authzen-auto-sign-pdp-address), so the PDP has to answer before the
# first contract is submitted — otherwise every fsc-seed-* leaves its
# connection contract pending and the seed times out after 30s with no
# useful error. The PDP lives in the main compose project, which normally
# starts *after* fsc-infra; this pulls it forward. The PDP loads its policies
# before it serves and reads the onboarding register live, so once --wait
# sees it healthy it decides on contracts.
pdp-up: policy-check require-ftv-postgres fsc-networks fsc-pdp-cert
	docker compose up --build -d --wait --force-recreate openftv-pdp

fsc-all-up: fsc-certs fsc-pdp-cert
	$(MAKE) pdp-up
	$(FSC_COMPOSE) up --build -d

fsc-down:
	$(FSC_COMPOSE) --profile integrator --profile asi down

fsc-test: fsc-up
	bash fsc-infra/test/request-org-cert.sh

# Files fsc-clean removes. Containers write them as root or uid 10001. Under
# rootful Docker, and under rootless Docker (where uid 10001 maps to a subuid),
# the host user cannot delete them without sudo, so fsc-clean always
# deletes them from a container of the pki-tools image that wrote them.
# The certificate directories of every party in the party table:
# fsc-infra/<dir>/pki/org and pki/internal.
FSC_PEER_DIRS := $(shell bash fsc-infra/pki/bootstrap-peer.sh --list | cut -f2)

FSC_CLEAN_FILES = \
	fsc-infra/pki/ca/*.pem \
	fsc-infra/pki/ca/*.csr \
	$(patsubst %,fsc-infra/%/pki/*/*.pem,$(FSC_PEER_DIRS)) \
	services/openftv-pdp/certs/*.pem

# The files go first: `down --rmi local` removes the compose-built pki-tools
# image that deletes them. --pull=never because the image is local only and
# must never come from a registry. Without files the image is not needed.
fsc-clean:
	$(if $(wildcard $(FSC_CLEAN_FILES)),@docker image inspect gbo-demo/pki-tools:local >/dev/null 2>&1 || { \
		echo "fsc-clean: image gbo-demo/pki-tools:local not found; it is needed to delete the FSC certificates." >&2; \
		echo "Build it with 'make fsc-up' and run 'make fsc-clean' again." >&2; \
		exit 1; })
	$(if $(wildcard $(FSC_CLEAN_FILES)),docker run --rm --pull=never -v "$(CURDIR):/work" -w /work gbo-demo/pki-tools:local \
		sh -c 'rm -f $(FSC_CLEAN_FILES)')
	$(FSC_COMPOSE) --profile integrator --profile asi down -v --rmi local

# Contract-seed: register bri-service + publication + connection contract
# via mTLS to the FSC Manager/Controller APIs. Requires that fsc-all-up
# has been run and that directory-manager + bd-manager run with the
# --auto-sign-grants flags (see fsc-infra/docker-compose.yml). Runs in
# the pki-tools image inside fsc-infra_default so the script can reach
# managers via in-network hostnames.
fsc-seed-bri: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh

# Connection HV -> BD for bri (DvTP consumer). The bri publication
# contract already exists via fsc-seed-bri; only the extra consumer
# connection is needed.
fsc-seed-bri-hv: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-connection-hv.sh

# The PDP asks the consent register for a consent's status over FSC (#383):
# the register's peer publishes consent-status (its status-only listener),
# the PDP's peer connects to it, and a grant-link on the PDP's Outway lets
# the policy address it as /consent-status. The register's Manager signs the
# connection only for peers admitted to it in the onboarding register.
fsc-seed-consent-status: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=consent-status \
		-e SERVICE_ENDPOINT_URL=http://consent-register.cr-inway:4012 \
		-e SERVICE_INWAY_ADDRESS=https://cr-inway:443 \
		-e PROVIDER_PEER_ID=99999999900000000700 \
		-e PROVIDER_CONTROLLER_URL=https://cr-controller:9444 \
		-e PROVIDER_MANAGER_URL=https://cr-manager:9443 \
		-e PROVIDER_INTERNAL_DIR=/work/orgs/consent-register/pki/internal \
		-e CONSUMER_PEER_ID=99999999900000000800 \
		-e CONSUMER_MANAGER_URL=https://pdp-manager:9443 \
		-e CONSUMER_INTERNAL_DIR=/work/orgs/gbo-pdp/pki/internal \
		-e CONSUMER_ORG_CERT=/work/orgs/gbo-pdp/pki/org/gbo-pdp.pem \
		-e CONSUMER_CONTROLLER_DB=fsc_pdp_controller \
		-e GRANT_LINK_PATH=/consent-status \
		-e OUTWAY_NAME=PdpOutway-01 \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh

# The data usage index (#687) is published by the register's peer
# (...0700) as two services: data-usage-index, where the source peers
# register through bd-outway and brp-outway, and data-usage-lookup, which
# only the register's own peer connects to, through cr-outway. The register's
# Manager signs a connection only for peers the onboarding register admits
# to ...0700. The script holds the parameters, so the same seeding ports to
# the AppHost as it is.
fsc-seed-data-usage-index: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-data-usage-index.sh

# Service providers push their request to start a consent flow to the consent
# portal over FSC: the register's peer publishes consent-authorization (the
# portal backend's FSC listener), and Hypotheek-BV (...0300) and the
# Installatie Register (...1000) each connect to it, through a grant-link on
# their Outway at /consent-authorization. The register's Manager signs a
# connection only for a peer the onboarding register admits to the register's
# peer; the precheck says so when an existing register volume predates that
# admission, instead of letting the seed time out.
fsc-seed-consent-authorization: fsc-local-env
	./scripts/check-consent-authorization-admission.sh
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=consent-authorization \
		-e SERVICE_ENDPOINT_URL=http://consent-portal-backend.cr-inway:4013 \
		-e SERVICE_INWAY_ADDRESS=https://cr-inway:443 \
		-e PROVIDER_PEER_ID=99999999900000000700 \
		-e PROVIDER_CONTROLLER_URL=https://cr-controller:9444 \
		-e PROVIDER_MANAGER_URL=https://cr-manager:9443 \
		-e PROVIDER_INTERNAL_DIR=/work/orgs/consent-register/pki/internal \
		-e CONSUMER_PEER_ID=99999999900000000300 \
		-e CONSUMER_MANAGER_URL=https://hv-manager:9443 \
		-e CONSUMER_INTERNAL_DIR=/work/orgs/hypotheekverlener-mock/pki/internal \
		-e CONSUMER_ORG_CERT=/work/orgs/hypotheekverlener-mock/pki/org/hypotheekverlener.pem \
		-e CONSUMER_CONTROLLER_DB=fsc_hv_controller \
		-e GRANT_LINK_PATH=/consent-authorization \
		-e OUTWAY_NAME=HvOutway-01 \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=consent-authorization \
		-e SERVICE_ENDPOINT_URL=http://consent-portal-backend.cr-inway:4013 \
		-e SERVICE_INWAY_ADDRESS=https://cr-inway:443 \
		-e PROVIDER_PEER_ID=99999999900000000700 \
		-e PROVIDER_CONTROLLER_URL=https://cr-controller:9444 \
		-e PROVIDER_MANAGER_URL=https://cr-manager:9443 \
		-e PROVIDER_INTERNAL_DIR=/work/orgs/consent-register/pki/internal \
		-e CONSUMER_PEER_ID=99999999900000001000 \
		-e CONSUMER_MANAGER_URL=https://ir-manager:9443 \
		-e CONSUMER_INTERNAL_DIR=/work/orgs/installatieregister/pki/internal \
		-e CONSUMER_ORG_CERT=/work/orgs/installatieregister/pki/org/installatieregister.pem \
		-e CONSUMER_CONTROLLER_DB=fsc_ir_controller \
		-e GRANT_LINK_PATH=/consent-authorization \
		-e OUTWAY_NAME=IrOutway-01 \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh

# The read API of each source's delivery logbook (#686): the source peers
# publish ldv-lezen-bd, ldv-lezen-lvg (...0200) and ldv-lezen-brp (...0400),
# and the register's peer connects through cr-outway.
fsc-seed-ldv-lezen: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-ldv-lezen.sh

# LVG (Landelijke Voorziening Gebouwen) is one more logical source on the
# shared provider peer (...0200), behind the same Inway, like RvIG next to BD.
# Its only consumer is the Installatie Register's own peer (...1000), which
# reaches it through a grant-link on its Outway at /lvg.
fsc-seed-lvg: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=lvg \
		-e SERVICE_ENDPOINT_URL=http://lvg-sidecar.bd-inway:4011 \
		-e CONSUMER_PEER_ID=99999999900000001000 \
		-e CONSUMER_MANAGER_URL=https://ir-manager:9443 \
		-e CONSUMER_INTERNAL_DIR=/work/orgs/installatieregister/pki/internal \
		-e CONSUMER_ORG_CERT=/work/orgs/installatieregister/pki/org/installatieregister.pem \
		-e CONSUMER_CONTROLLER_DB=fsc_ir_controller \
		-e GRANT_LINK_PATH=/lvg \
		-e OUTWAY_NAME=IrOutway-01 \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh

# The integrator (...1100) connects to BD's bri service on behalf of
# Hypotheek-BV, over a DelegatedServiceConnection grant that the integrator,
# HV (delegator) and BD all sign. BD's Manager admits it only when the
# onboarding register lists the integrator as acting for HV. Needs the bri
# publication from fsc-seed-bri and the integrator's peer; demo-integrator
# runs it.
fsc-seed-int: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-delegation-int.sh

# The ASIP (...1200) connects to the BRP source (service brp, published on
# ...0200 by fsc-seed-rvig-source) through a grant link on its Outway at /brp.
# BD's Manager admits it because the onboarding register lists the ASIP with
# source peer ...0200. demo-asi runs it.
fsc-seed-asip: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=brp \
		-e SERVICE_ENDPOINT_URL=http://brp-sidecar.bd-inway:4011 \
		-e CONSUMER_PEER_ID=99999999900000001200 \
		-e CONSUMER_MANAGER_URL=https://asip-manager:9443 \
		-e CONSUMER_INTERNAL_DIR=/work/orgs/asip/pki/internal \
		-e CONSUMER_ORG_CERT=/work/orgs/asip/pki/org/asip.pem \
		-e CONSUMER_CONTROLLER_DB=fsc_asip_controller \
		-e GRANT_LINK_PATH=/brp \
		-e OUTWAY_NAME=AsipOutway-01 \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh

# BRP/RvIG is a separate local FSC provider peer (Peer ID ...0400), with its own
# Manager, Controller, Inway and contracts.
fsc-seed-brp: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=brp \
		-e SERVICE_ENDPOINT_URL=http://brp-sidecar.brp-inway:4011 \
		-e SERVICE_INWAY_ADDRESS=https://brp-inway:443 \
		-e PROVIDER_PEER_ID=99999999900000000400 \
		-e PROVIDER_CONTROLLER_URL=https://brp-controller:9444 \
		-e PROVIDER_MANAGER_URL=https://brp-manager:9443 \
		-e PROVIDER_INTERNAL_DIR=/work/orgs/brp-mock/pki/internal \
		-e CREATE_GRANT_LINK=false \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh

# The onboarding proof publishes the logical RvIG source through the same FSC
# participant as BD. It remains a distinct service, metadata document and
# certificate set; FSC only shares the provider organization and Inway.
fsc-seed-rvig-source: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=brp \
		-e SERVICE_ENDPOINT_URL=http://brp-sidecar.bd-inway:4011 \
		-e CREATE_GRANT_LINK=false \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh

# One FSC participant publishes two logical metadata services. The manually
# configured service reference selects which source document is fetched.
# Metadata transport is not subject-bound: both services point at the GraphQL
# servers directly, not through bron-sidecar (which forwards POST /graphql
# only), and the metadata policy path gates on subject, method and endpoint
# (#334).
fsc-seed-metadata: fsc-local-env
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=gbo-metadata-bd \
		-e SERVICE_ENDPOINT_URL=http://graphql-server.bd-inway:4100 \
		-e CREATE_GRANT_LINK=false \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh
	docker run --rm \
		--network $(FSC_INFRA_NETWORK) \
		--env-file fsc-infra/.env \
		-e SERVICE_NAME=gbo-metadata-rvig \
		-e SERVICE_ENDPOINT_URL=http://brp-graphql-server.bd-inway:4101 \
		-e CREATE_GRANT_LINK=false \
		-v $(PWD)/fsc-infra:/work:ro \
		-w /work \
		gbo-demo/pki-tools:local \
		bash scripts/seed-bri-contract.sh
