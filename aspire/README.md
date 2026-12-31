# GBO-demo AppHost

`apphost.go` is a Go [Aspire](https://aspire.dev) 17 AppHost (`model.go` holds
its helpers). It runs the whole demo: the Go services, the FSC network, OpenFTV,
the EUDI and ASI parts, the frontends and the run-once steps between them, in
dependency order. It replaced the compose files and the Makefile; `PLAN.md`
records the migration and the follow-ups, and `GO-APPHOST.md` what the Go
AppHost preview can and cannot do yet.

## Prerequisites

- Aspire CLI 17 (`brew install --cask aspire`, or the install script from
  aspire.dev)
- Docker (Docker Desktop, OrbStack or Docker Engine) with Docker Engine 28 or
  newer: the networks that isolate the FSC listeners need it (`gw-priority`).
  The `docker-networks` step stops with a message on an older one
- Node.js 24 or newer with npm 11, for the Vite frontends (`npm ci`), as the
  first `node` on PATH: Aspire's installers run the first `npm` they find. The
  AppHost checks this and stops with a hint when it is older
- Go 1.26 or newer, with `go` and `gofmt` on PATH (Aspire formats the generated
  SDK with gofmt), for the AppHost itself and the host-side certificate steps.
  No .NET SDK: the Aspire CLI brings its own AppHost server.
- Bash, `curl`, `jq`, OpenSSL; Python 3 for the OpenFTV Manager seed
- On NixOS the Aspire CLI starts only inside an FHS environment (`buildFHSEnv`,
  or `steam-run`), since it is a dynamically linked binary. Set `CGO_ENABLED=0`
  too: Go from nixpkgs defaults to `CGO_ENABLED=1`, and `go run` of the AppHost
  then fails with `cgo: C compiler "gcc" not found`

## Run

From this directory. The first run generates the Go SDK into `.aspire/` (ignored
by git); `aspire restore` does that on its own, for example before `go vet` or
after switching branches.

```bash
aspire run                          # the DvTP consent demo (was: make demo)
Gbo__Profiles=core aspire run      # core only (was: make demo-minimal)
Gbo__Profiles=full aspire run      # DvTP and EUDI (was: make demo-full)
```

The dashboard opens at <http://localhost:15126>. Stop with Ctrl+C.
`aspire start` runs the same in the background, and `aspire stop` stops it.

`aspire stop` returns a few seconds before the containers are gone. Wait until
`docker ps -q --filter label=com.docker.compose.project=gbo-demo-aspire` prints
nothing before you start again. Otherwise the old and the new PostgreSQL server
have the same volume open for a moment; the new one then shuts itself down a
minute later, and what depends on it fails (seen with `postgres-ftv`: the PDP
stopped with `no such host`).

### Profiles

A profile picks which parts run, as the compose profiles did. Set it with
`Gbo__Profiles` (a Go AppHost has no `--launch-profile`; see GO-APPHOST.md),
comma-separated. An unknown name stops the AppHost with the list of profiles:

| Profile              | Adds                                                                                                                                                                                                                                                                                                                                                                                      | Was                    |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| `core`               | sources, PDP, logbooks, developer portal, landing page                                                                                                                                                                                                                                                                                                                                    | `make demo-minimal`    |
| `dvtp` (the default) | the FSC network without the EDI issuer's peer (with the RvIG peer, the data usage index and the delivery logbooks), consumers, consent portal, LVG and the Installatie Register                                                                                                                                                                                                           | `make demo`            |
| `eudi`               | the EDI issuer's FSC peer, the Source Registry, source onboarding (with the unsecured demo source), the EUDI adapter and its logbook, and the credential issuer with its trust host and test PID source (left out, with an `eudi-not-configured` notice, while the development CAs are missing; the issuer also while a wallet registration, the trust lists or the wallet providers are) | `make demo-eudi`       |
| `full`               | `dvtp` + `eudi`                                                                                                                                                                                                                                                                                                                                                                           | `make demo-full`       |
| `onboarding`         | the EDI issuer's FSC peer, the unsecured demo source, the Source Registry and the reconciler only                                                                                                                                                                                                                                                                                         | `--profile onboarding` |
| `integrator`         | the integrator's FSC peer, seed and backend                                                                                                                                                                                                                                                                                                                                               | `make demo-integrator` |
| `asi`                | the ASIP's FSC peer, authorization server, discovery stub, reference QTSP and the wallet verifier once provisioned                                                                                                                                                                                                                                                                        | `make demo-asi`        |
| `manager`            | Keycloak, the OpenFTV Manager and UI, and the policy seed                                                                                                                                                                                                                                                                                                                                 | `make demo-manager`    |

For example: `Gbo__Profiles=dvtp,integrator aspire run`.

The OpenFTV Manager and its UI are published for amd64 only. On an arm64
machine, such as a Mac with Apple Silicon, `openftv-manager` fails to start with
"no matching manifest". Pull both images once before you start the `manager`
profile:

```sh
for image in manager management-interface; do
  docker pull --platform linux/amd64 \
    "registry.gitlab.com/digilab.overheid.nl/ecosystem/ftv/open-ftv/$image:v0.1.0"
done
```

### Settings

Settings are configuration keys. Pass them after `--`
(`aspire run -- --Gbo:PublicHost=demo.example.org`) or as environment variables
(`Gbo__PublicHost=demo.example.org`), or keep them with
`aspire secret set Gbo:PublicHost demo.example.org`. `scripts/provision.sh`
reads the last two as well, not the first.

| Setting                                                                                                                                                         | Default                                                   | Purpose                                                                                                                                                                                            |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Gbo:PublicHost`, `Gbo:PublicScheme`                                                                                                                            | `localhost`, `http`                                       | Host and scheme of the browser-facing links (was `GBO_PUBLIC_HOST`, `GBO_PUBLIC_SCHEME`)                                                                                                           |
| `Gbo:ExtraAllowedHosts`                                                                                                                                         |                                                           | More host names the Vite dev servers accept                                                                                                                                                        |
| `Gbo:SecretsDir`                                                                                                                                                | `../.local/secrets`                                       | Pre-provisioned development CAs and the leaves signed from them (was `ONBOARDING_SECRETS_DIR`)                                                                                                     |
| `Gbo:PublicCertificatesDir`, `Gbo:TrustPublishDir`                                                                                                              | `../.local/public-certificates`, `../.local/public-trust` | Public certificate projection; files the trust host serves                                                                                                                                         |
| `Gbo:CloudflareTunnel`                                                                                                                                          | `false`                                                   | Start cloudflared for the public hostnames (was the tunnel overlay)                                                                                                                                |
| `Gbo:AsiAuthorizationServerPublicUrl`, `Gbo:AsiProviderPublicUrl`, `Gbo:QtspPublicUrl`                                                                          | public host on 9425, 9424, 9427                           | Public base URLs of the ASI route                                                                                                                                                                  |
| `Gbo:FtvManagerUrl`, `Gbo:FtvOidcAuthority`                                                                                                                     | public host on 9280, 9284                                 | Browser URLs of the OpenFTV Manager and its IdP                                                                                                                                                    |
| `Gbo:CredentialIssuerInternalUrl`, `Gbo:TestRpInternalUrl`                                                                                                      |                                                           | The developer portal's revocation and credential lifecycle blocks and its test relying party, off unless set; your own machine only (was `CREDENTIAL_ISSUER_INTERNAL_URL`, `TEST_RP_INTERNAL_URL`) |
| `Gbo:TestPidOffersUrl`                                                                                                                                          | the issuer's offer API                                    | The developer portal's test PID block; empty turns it off. Turn it off where others reach the portal: anyone who does gets a test PID for any test person (was `TEST_PID_OFFERS_URL`)              |
| `Gbo:ConsentKnownScopes`, `Gbo:ParRequestLifetime`                                                                                                              | `bd:ib:2025,bd:ib:2024,lvg:vbo:eigendom`, `10m`           | Data sets the consent portal can describe, and how long a pushed consent request waits (was `CONSENT_KNOWN_SCOPES`, `PAR_REQUEST_LIFETIME`)                                                        |
| `Gbo:ConsentProofLifetime`                                                                                                                                      | `5m`                                                      | How long one consent token is valid, as a duration; `0` makes it valid until its consent ends (was `CONSENT_PROOF_LIFETIME`)                                                                       |
| `Gbo:IssuerEudiKeyStorage`, `Gbo:IssuerEudiUserAuthentication`                                                                                                  | `iso_18045_high`                                          | Key attestation levels every wallet must assert (was `ISSUER_EUDI_KEY_STORAGE`, `ISSUER_EUDI_USER_AUTHENTICATION`)                                                                                 |
| `Gbo:QtspIssuerOffersUrl`                                                                                                                                       | `http://eudi-credential-issuer.eudi-internal:8081/offers` | The offer API with which the reference QTSP makes one QR code for every wallet; empty turns its wallet action off                                                                                  |
| `Gbo:VersionString`, `Gbo:Issuer*`, `Gbo:Pid*`, `Gbo:WalletRootsDir`, `Gbo:QtspIssuerProfile`, `Gbo:AsiIssuanceResources`, `Gbo:AsiRequireAuthorizationDetails` | as before                                                 | The remaining former `.env` settings, one to one                                                                                                                                                   |

### Secrets and parameters

Values the AppHost needs at run time are parameters, kept in the AppHost user
secrets (`aspire secret list`, `aspire secret set <key> <value>`):

- **Generated on first run:** the database and Keycloak passwords:
  `ftv-postgres-password`, `ftv-adl-reader-password`, `fsc-postgres-password`,
  `eudi-postgres-password`, `source-registry-password`,
  `source-registry-reader-password`, `credential-issuer-db-password`,
  `keycloak-admin-password`, `ftv-manager-auditor-password` and
  `ftv-manager-deploy-password`.
- **Asked for when the profile needs them**, in the dashboard or with
  `aspire secret set Parameters:<name> <value>`: `eudi-bri-url`,
  `issuer-public-url`, `eudi-trust-public-url` and `cloudflare-tunnel-token`.
  Without the `eudi` profile `eudi-bri-url` defaults to `http://localhost:9409`,
  so `onboarding` runs unattended.
- **Also generated on first run:** the logbook tokens `ldv-write-token` and
  `ldv-read-token`, the `ldv-subject-pseudonym-key*` keys and `subject-ref-key`.
  No secret value is in the repository. A pseudonym key decides how a citizen
  appears in a logbook, so logbook records written under another key (for
  example before 2026-11-23, when these had fixed demo values) no longer match a
  lookup by citizen; remove the `gbo-logboek-*-data` volumes to start clean.
- **Local demo default:** `bsn-authorised-oins` (not a secret).
- **Dashboard keys:** `AppHost:DashboardApiKey` and `AppHost:OtlpApiKey` are
  random per run unless set. dev-portal-backend and the collector are given
  them.

### Fixed ports

The rule: an endpoint whose port a person, a URL, a certificate, a wallet or
another frontend relies on has a fixed port and is **not proxied**: the app, or
Docker's port mapping, binds that port itself, with no Aspire proxy in front.
Every other endpoint (service to service, reached by hostname on the container
network) gets a port per run and is proxied, and the dashboard lists it. The
landing page shows the DvTP start buttons as unavailable when the profile does
not run them.

Fixed and not proxied:

| Ports                       | What                                                                                                                                                                                                                       |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 9000–9004                   | the landing page, consumer mock, consent portal, developer portal and Installatie Register                                                                                                                                 |
| 8091–8102                   | certportal, the directory UI and the FSC Controllers; the EDI Outway on 8087 (the EDI Controller on 8094 and its Outway only with an EUDI profile)                                                                         |
| 9402, 9405–9407, 9410, 9423 | the consent register, the consent portal's backend, the developer portal's backend and the consumer backends (Hypotheek-BV, Installatie Register, integrator): the developer portal's curl commands and the docs name them |
| 9409, 9424–9427, 9429–9433  | the EUDI adapter, the ASI route, the credential issuer, trust host and test relying party                                                                                                                                  |
| 9280–9284                   | the OpenFTV Manager, its UI and Keycloak                                                                                                                                                                                   |
| 15126                       | the dashboard                                                                                                                                                                                                              |

## The dashboard

The resource list nests the helpers under the resource they prepare: each FSC
peer's parts under its Controller, migrations and seeds under their database,
PDP or directory. That leaves about 40 top-level resources in the dvtp run.

Every resource carries one tag, and the list sorts by group:

| Tag             | What                                                                                                 | Order                                                                                                  |
| --------------- | ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `own build`     | services and frontends built from this repository                                                    | first (the OpenFTV PDP, built here from released OpenFTV with our patch, also carries `off the shelf`) |
| `off the shelf` | published components: Postgres, OpenFSC, cfssl, Keycloak, the OpenFTV Manager, nginx and cloudflared | second                                                                                                 |
| `monitoring`    | the OpenTelemetry collector                                                                          | third                                                                                                  |
| `setup`         | run-once steps: images, certificates, migrations, seeds, role bootstraps                             | last (nested, and hidden once they succeed)                                                            |

Setup steps use `WithHiddenOnCompletion`: they show while they run or when they
fail, and leave the list once they succeed. "Show hidden resources" in the
dashboard, or `aspire describe --include-hidden`, shows them again. Two stay
visible because they are rerun by hand: `manager-seed` and
`credential-issuer-materialize`. The databases (`ftv-*-db`, `<peer>-db-*`,
`source-registry-db`, ...) are resources of Aspire's PostgreSQL integration,
nested under their server.

Every resource that runs on an organisation's network carries a `network` trait
(`WithTrait`), shown under Properties in its details: Belastingdienst, RvIG,
LVG, Hypotheek-BV, Installatie Register, GBO toestemming, GBO PDP, BSNk, FSC
directory, FSC CA, and with the other profiles EDI issuer, Demo unsecured
source, ASIP, QTSP, Integrator and GBO trust lists. `apphost.go` lists the
mapping under "Networks". Demo tooling, monitoring and the demo shortcuts that
serve several organisations (`fsc-postgres`, `decryption-component`, the
`fsc-seed-*` steps) have none. Unlike a tag, a trait cannot be filtered on in
the dashboard.

Filter on a tag under Filters, Tags. A resource takes its group from how it is
added (Dockerfile, image or host process); `apphost.go` lists the exceptions
under "Groups in the dashboard". The five `<frontend>-installer` steps, nested
under their frontend, stay untagged and visible: the Go SDK cannot reach them
(GO-APPHOST.md, typed-model).

In Aspire 17.0 the graph view draws every resource and ignores the list's
Filters and nesting. To graph a subset, select it in the list (click, and
⌘-click to add or remove), or open the page with the resources in the URL:

```text
http://localhost:15126/resources?resource=openftv-pdp&resource=bron-sidecar&resource=graphql-server&resource=bd-controller
```

## What runs where

- **Go services:** containers built from their own Dockerfiles, with the
  hostnames, container ports and mounts they had under compose. The FSC
  contracts, the policies and the collector address them by name.
- **Frontends:** Vite dev servers on the host (`AddViteApp`), installed with
  `npm ci`.
- **Host steps** (`AddExecutable`): the Docker networks, the pki-tools image
  build, the policy check (`scripts/policy-check.sh`, before the PDP starts),
  the FSC certificates (`scripts/fsc-pki.sh`), the development certificates of
  the demo sources and the ASI and QTSP certificates (`go run` in the services,
  so the CA keys never enter a container) and the Manager seed.
- **Run-once containers:** migrations, database bootstraps, materialisation and
  the FSC contract seeds. Restart one from the dashboard to rerun it.

### Networks

Aspire puts every container on one network of its own. The FSC listeners, the
source APIs, the delivery logbooks' write APIs and the APIs without a login (the
onboarding register, the credential issuer's internal API) do not answer there:
each binds to a second network, `gbo-demo-aspire_<name>`, shared only with the
Inway that publishes it, its own organisation's containers or its callers.
[docs/fsc-service-isolation.md](../docs/fsc-service-isolation.md) says which,
and what is still open. `../scripts/check-fsc-isolation.sh` proves it on a
running demo.

The networks stay when the AppHost stops. Remove them, with the AppHost stopped,
with `docker network rm $(docker network ls -q --filter name=gbo-demo-aspire_)`;
the next run creates them again.

### Containers

Every container carries `com.docker.compose.project=gbo-demo-aspire` and
`com.docker.compose.service=<resource>`, so Docker Desktop and OrbStack group
them.

The FSC components with their PostgreSQL, the data usage index and the delivery
logbooks start again by themselves after a crash (`--restart unless-stopped`,
`m.restartAlways`): without them every delivery under a consent is withheld. The
other containers stay down until you start them from the dashboard. Stopping one
there keeps it stopped.

Sizes measured on macOS (arm64):

| Run                              | Containers (long-running / run-once) | Host processes | Healthy after                                                      |
| -------------------------------- | ------------------------------------ | -------------- | ------------------------------------------------------------------ |
| core                             | 23 (21 / 2)                          | 7              | 35 s warm (measured before 2026-11-23; two fewer containers since) |
| `dvtp`                           | 75 (51 / 24)                         | 22             | about 45 s warm (2026-11-23, without the EDI issuer's peer)        |
| every profile (`aspire publish`) | about 139                            |                | not run                                                            |

## Scripts

| Script                                | Does                                                                                                                                                 | Was                                                                                      |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `../scripts/policy-check.sh [--test]` | Rego structure check and `opa check`; with `--test` also `opa fmt --diff` and `opa test`                                                             | `make policy-check`, `make policy-test`                                                  |
| `scripts/provision.sh <step>`         | One-off host provisioning: trust lists, registrar root, wallet registrations, test PID, QTSP registration, test relying parties, ASI wallet verifier | the `provision-*`, `publish-trust-lists` and `create-development-registrar-root` targets |
| `scripts/fsc-clean.sh`                | Wipes the FSC certificates and contracts; refuses while containers of the AppHost still exist                                                        | `make fsc-clean`                                                                         |
| `scripts/fsc-pki.sh`                  | Used by the AppHost                                                                                                                                  | `make fsc-certs`                                                                         |
| `scripts/networks.sh`                 | Used by the AppHost: creates the Docker networks (see Networks)                                                                                      | `make fsc-networks`                                                                      |
| `../scripts/check-fsc-isolation.sh`   | Checks on a running demo that every FSC listener and source API answers only on its own network, and so do the APIs without a login                  | `make check-fsc-isolation`                                                               |

## Telemetry

The services export to the `otel-collector` container (`otel-collector.yaml`),
which forwards to the dashboard and to dev-portal-backend's live strip. The
PDP's console, its decision log included, reaches the dashboard as OTLP logs
through `logtee` in the PDP image. The developer portal reads traces and the
decision log back through the dashboard's telemetry API (`TELEMETRY_API_URL`).
The dashboard keeps each run separately (Run persistence, Aspire's default): it
and its API show the current run, and the Recordings drawer opens the last 10
runs read-only. Resume persistence (one store across restarts) was used before
and dropped on 2026-11-23: with per-run instance ids, earlier runs' telemetry no
longer matched a resource, piled up as separate telemetry sources and made the
portal's PDP lookup (`resource=openftv-pdp`) ambiguous. See
`../OBSERVABILITY.md` for the simulation deployment, which keeps Jaeger and
Loki.

The launch profile in `aspire.config.json` uses plain http, since the collector
forwards to the dashboard over plaintext OTLP.

No container reaches the dashboard through `host.docker.internal`: on Docker
Engine on Linux that is the bridge address, where the dashboard does not listen.
The collector gets the dashboard's OTLP endpoint from Aspire
(`WithOtlpExporter`), which routes a container to the host through its container
tunnel. dev-portal-backend reads the telemetry API through the `dashboard-api`
resource (group monitoring): an endpoint Aspire proxies to the dashboard, so it
goes through the same tunnel. Tested on macOS (OrbStack) and Ubuntu 24.04 with
Docker Engine 29.

### Low-memory mode

A full dvtp run on Linux takes about 5 GiB once Vite's cache is warm (5.1 GiB
measured). Aspire's orchestrator (DCP) runs one `monitor-container` process per
container, about 20 MiB each, finished setup steps included: some 1.6 GiB in
all. Set `DCP_DISABLE_MONITOR_PROCESS=1` in the environment of `aspire run` to
leave them out; the same run then takes about 3 GiB (3.1 GiB measured). It is
undocumented and meant for Aspire's own tests: without the monitors, containers
keep running after a hard AppHost crash (remove them with `docker rm -f`), so it
is opt-in only.

## Publishing

`aspire publish` writes `aspire-output/docker-compose.yaml` for running the
model without Aspire. It refers to the images through variables and leaves out
the host steps, so it is a starting point rather than a replacement yet
(PLAN.md, follow-ups). It has one network, so the isolation under Networks does
not hold there. The Helm chart in `deploy/helm/gbo-app` is unchanged and stays
what the simulation deployment uses.

## Phase 0 spike results (2026-11-18)

The spike that preceded the migration checked three things:

- **Persistence:** with `ASPIRE_DASHBOARD_PERSISTENCE_MODE=Resume`, the
  telemetry API returned the same traces after a full stop and start. In the
  default `Run` mode it returned none.
- **Fixed API key:** the AppHost overwrites `DASHBOARD__API__PRIMARYAPIKEY`, but
  takes `AppHost:DashboardApiKey`.
- **OTLP endpoint:** the Go services' `otlptracegrpc.WithEndpoint` +
  `WithInsecure` setup could not take the URL Aspire injects ("too many colons
  in address"). That is fixed in the services.
