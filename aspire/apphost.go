// GBO-demo AppHost. Run it from this directory with `aspire run`; see
// README.md for the profiles and settings, and PLAN.md for the migration.
//
// The Go services run as containers built from their own Dockerfiles, with
// the same hostnames, container ports and mounts they had under compose. The
// FSC seeds, the PIP pull config, the FSC Inways and the collector address
// them by name, and Aspire's container network resolves resource names the
// same way compose did.
//
// Workarounds for gaps in the Go AppHost preview are marked
// `TODO(go-apphost/<gap>)`. GO-APPHOST.md lists each gap with its upstream
// issue, so the workaround can go when Aspire catches up.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"apphost/modules/aspire"
)

func main() {
	builder, err := aspire.CreateBuilder()
	if err != nil {
		log.Fatal(aspire.FormatError(err))
	}
	m := newModel(builder)
	m.build()

	app, err := builder.Build()
	if err != nil {
		log.Fatal(aspire.FormatError(err))
	}
	if err := app.Run(); err != nil {
		log.Fatal(aspire.FormatError(err))
	}
}

// build declares the whole app model, in the order of the C# AppHost it
// replaces.
func (m *model) build() {
	b := m.b

	// `aspire publish` writes a docker-compose.yaml for running the same model
	// without Aspire. It is generated output (aspire-output/), never edited.
	b.AddDockerComposeEnvironment("compose")

	// ── Profiles ─────────────────────────────────────────────────────────
	// Which parts of the demo run, as the compose profiles did. Set them with
	// Gbo__Profiles, comma separated (Gbo__Profiles=full aspire run). Without
	// any, the dvtp demo runs; `core` runs the core only.
	//
	// TODO(go-apphost/launch-profile, microsoft/aspire#22571): the C# AppHost offered these as launch
	// profiles (aspire run --launch-profile full). The CLI refuses
	// --launch-profile for Go AppHosts and picks an https profile over the
	// first one, so aspire.config.json keeps a single http profile and the
	// demo profile comes from Gbo__Profiles only.
	//   core        sources, PDP, logbooks, developer portal and landing page
	//   dvtp        consent flow over FSC: consumer, consent portal, IR, LVG
	//   eudi        EUDI wallet issuance over FSC: the credential issuer, its
	//               trust host and test PID source (needs public URLs and CAs)
	//   full        dvtp + eudi
	//   onboarding  source registry and reconciler only
	//   integrator  the integrator peer and backend (with dvtp or full)
	//   asi         the ASI route: ASIP, authorization server, QTSP (with eudi or full)
	//   business-wallet  eudi + a page where a company gets its VAT number in a
	//               business wallet
	//   qerds       business-wallet + a test of registered delivery to a company
	//   manager     the OpenFTV Manager owning policy distribution
	// One-off host provisioning (wallet registration, trust lists, test PID,
	// wallet verifiers) is aspire/scripts/provision.sh.
	profileList := m.config("Gbo:Profiles")
	if strings.TrimSpace(profileList) == "" {
		profileList = "dvtp"
	}
	profiles := map[string]bool{}
	for _, p := range strings.Split(profileList, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			profiles[p] = true
		}
	}
	if profiles["full"] {
		profiles["dvtp"], profiles["eudi"] = true, true
	}
	if profiles["qerds"] {
		profiles["business-wallet"] = true
	}
	if profiles["business-wallet"] {
		profiles["eudi"] = true
	}
	onboardingAsked := profiles["onboarding"]
	if profiles["eudi"] || profiles["asi"] {
		profiles["onboarding"] = true
	}

	// Host-only material lives outside the repository's tracked files: the
	// pre-provisioned development CAs and every leaf signed from them stay in
	// .local/secrets and are signed on the host with go run, so the CA keys
	// never enter a container.
	secretsDir := m.configOr("Gbo:SecretsDir", m.repo(".local/secrets"))
	publicCertificatesDir := m.configOr("Gbo:PublicCertificatesDir", m.repo(".local/public-certificates"))
	developmentCaDir := filepath.Join(secretsDir, "development-ca")
	trustPublishDir := m.configOr("Gbo:TrustPublishDir", m.repo(".local/public-trust"))
	walletRootsDir := m.configOr("Gbo:WalletRootsDir", m.repo(".local/wallet-roots"))
	// The keys of the test register that issues EBWOIDs. Apart from
	// secretsDir, which the credential issuer's containers mount.
	businessWalletDir := m.configOr("Gbo:BusinessWalletDir", m.repo(".local/business-wallet"))

	// The EUDI parts need material a clone does not have: the development CAs
	// the test wallet trusts (never generated, see README), and for the
	// credential issuer the wallet registrations, the trust lists and the
	// wallet providers. Without it the AppHost leaves those parts out and
	// starts everything else, and the eudi-not-configured step in the
	// dashboard says what is missing and how to add it.
	var eudiNotices []string
	var missingCas []string
	for _, f := range []string{"issuer-ca-key.pem", "issuer-ca-cert.pem", "reader-ca-key.pem", "reader-ca-cert.pem"} {
		if !fileExists(filepath.Join(developmentCaDir, f)) {
			missingCas = append(missingCas, f)
		}
	}
	if profiles["onboarding"] && len(missingCas) > 0 {
		// Source onboarding signs with the issuer CA only, so without just the
		// reader CA's key it still runs when it was asked for by name.
		onlyReaderKey := len(missingCas) == 1 && missingCas[0] == "reader-ca-key.pem"
		var skipped []string
		for _, p := range []string{"onboarding", "eudi", "asi"} {
			if p == "onboarding" && onlyReaderKey && onboardingAsked {
				continue
			}
			if profiles[p] {
				skipped = append(skipped, p)
				delete(profiles, p)
			}
		}
		verb := "are"
		if len(missingCas) == 1 {
			verb = "is"
		}
		if len(skipped) > 0 {
			eudiNotices = append(eudiNotices, fmt.Sprintf(
				"Left out: %s. These need the pre-provisioned development CAs that the test wallet trusts, "+
					"and %s %s missing from %s. Put them there (or set Gbo:SecretsDir to their directory) and start the AppHost again. "+
					"They are never generated: a wallet only trusts CAs on its trust list. See \"The complete demo, with EUDI\" in README.md.",
				strings.Join(skipped, ", "), strings.Join(missingCas, ", "), verb, developmentCaDir))
		}
	}
	// Everything the credential issuer cannot start without and the AppHost
	// cannot create, named at once (make require-credential-issuer was).
	issuerOn := false
	if profiles["eudi"] {
		var missing []string
		if !fileExists(filepath.Join(developmentCaDir, "registrar-ca-key.pem")) {
			missing = append(missing, "the registrar root (aspire/scripts/provision.sh development-registrar-root, once)")
		}
		if !fileExists(filepath.Join(publicCertificatesDir, "development-ca/lote-ca-cert.pem")) {
			missing = append(missing, "the trust list signer (aspire/scripts/provision.sh trust-list-signer, once, then publish-trust-lists)")
		} else if !fileExists(filepath.Join(trustPublishDir, "lote/PIDProviders.jwt")) {
			missing = append(missing, "the trust lists (aspire/scripts/provision.sh publish-trust-lists)")
		}
		if !fileExists(filepath.Join(walletRootsDir, "nl-wallet-providers.pem")) && !fileExists(filepath.Join(walletRootsDir, "eudi-wallet-providers.pem")) {
			missing = append(missing, "the trusted wallet providers: nl-wallet-providers.pem and/or eudi-wallet-providers.pem in "+walletRootsDir+" (Gbo:WalletRootsDir)")
		}
		// Per source: provision.sh test-pid writes the shared CRL and status
		// list too, before any source is registered.
		registered := fileExists(filepath.Join(trustPublishDir, "reader-root.crl"))
		for _, source := range []string{"belastingdienst", "rvig", "demo-unsecured"} {
			for _, f := range []string{"wrprc.jwt", "wrprc-verifier.jwt"} {
				registered = registered && fileExists(filepath.Join(secretsDir, source, f))
			}
		}
		if !registered {
			missing = append(missing, "the wallet registrations of the demo sources (aspire/scripts/provision.sh demo-wallet-registrations, "+
				"with the eudi profile running)")
		}
		if len(missing) == 0 {
			issuerOn = true
		} else {
			eudiNotices = append(eudiNotices, "Left out: the credential issuer, its trust host and test PID source. They need "+
				strings.Join(missing, "; ")+". Add them and start the AppHost again. See \"The complete demo, with EUDI\" in README.md.")
		}
	}
	if issuerOn && profiles["business-wallet"] {
		// The register's root, its two signing certificates with their keys,
		// and the provider of the wallet's attestation.
		var missing []string
		for _, f := range []string{"root.pem", "signer.pem", "signer-key.pem", "status.pem", "status-key.pem"} {
			if path := filepath.Join(businessWalletDir, f); !fileExists(path) {
				missing = append(missing, path)
			}
		}
		for _, f := range []string{"ebwoid-issuers.pem", "eudi-wallet-providers.pem"} {
			if path := filepath.Join(walletRootsDir, f); !fileExists(path) {
				missing = append(missing, path)
			}
		}
		if len(missing) > 0 {
			delete(profiles, "business-wallet")
			delete(profiles, "qerds")
			eudiNotices = append(eudiNotices, "Left out: the business wallet. Missing: "+strings.Join(missing, ", ")+". Its README says where "+
				"eudi-wallet-providers.pem comes from (services/business-wallet-demo/README.md); the others come from "+
				"aspire/scripts/provision.sh business-wallet, while this AppHost runs. Then start it again.")
		}
	}
	on := func(p string) bool { return profiles[p] }
	fscOn := on("dvtp") || on("eudi") || on("onboarding") || on("integrator") || on("asi")
	// The EDI issuer (its FSC peer, and what only the EUDI flows use) runs
	// with the EUDI profiles only; eudi and asi both turn onboarding on.
	ediOn := on("onboarding")

	// ── Settings ─────────────────────────────────────────────────────────
	// Browser-facing links, as GBO_PUBLIC_HOST and GBO_PUBLIC_SCHEME were.
	publicHost := m.configOr("Gbo:PublicHost", "localhost")
	publicScheme := m.configOr("Gbo:PublicScheme", "http")
	publicURL := func(port int) string { return fmt.Sprintf("%s://%s:%d", publicScheme, publicHost, port) }
	// The credential issuer and the ASI route must name the same address.
	asiAuthorizationServerURL := m.configOr("Gbo:AsiAuthorizationServerPublicUrl", publicURL(9425))
	// Fixed host ports of the frontends: they link to each other, the
	// onboarding register holds the providers' return locations and the
	// landing page shows the URLs.
	const landingPort, dvMockPort, consentPortalPort, devPortalPort, keyperPort = 9000, 9001, 9002, 9003, 9004

	// ── Secrets ──────────────────────────────────────────────────────────
	// Passwords, tokens and keys are generated on first run and kept in the
	// AppHost user secrets (aspire secret list), so no secret value lives in
	// the repository. Set a value of your own with aspire secret set
	// Parameters:<name> <value>.
	ftvPostgresPassword := m.generated("ftv-postgres-password")
	ftvAdlReaderPassword := m.generated("ftv-adl-reader-password")
	fscPostgresPassword := m.generated("fsc-postgres-password")
	ldvWriteToken := m.generatedKey("ldv-write-token")
	ldvReadToken := m.generatedKey("ldv-read-token")
	pseudonymKeyBd := m.generatedKey("ldv-subject-pseudonym-key")
	pseudonymKeyBrp := m.generatedKey("ldv-subject-pseudonym-key-brp")
	pseudonymKeyGbo := m.generatedKey("ldv-subject-pseudonym-key-gbo")
	pseudonymKeyLvg := m.generatedKey("ldv-subject-pseudonym-key-lvg")
	subjectRefKey := m.generatedKey("subject-ref-key")
	bsnAuthorisedOins := b.AddParameter("bsn-authorised-oins", aspire.AddParameterValue("99999999900000000200"))

	// ── Telemetry ────────────────────────────────────────────────────────
	// The Aspire dashboard is the local observability store: traces, logs and
	// metrics, one store per run (Run persistence; earlier runs in the
	// dashboard's Recordings drawer).
	// The services export to the collector; the collector forwards to the
	// dashboard and to dev-portal-backend's live strip. The developer portal
	// reads traces and the PDP's decision log back through the dashboard's
	// telemetry API.
	//
	// Both dashboard keys are fixed here so the collector and
	// dev-portal-backend can be given them: AppHost:OtlpApiKey and
	// AppHost:DashboardApiKey from configuration (aspire secret set), or fresh
	// random ones per run.
	keys := map[string]string{}
	for _, key := range []string{"AppHost:OtlpApiKey", "AppHost:DashboardApiKey"} {
		value := m.config(key)
		if value == "" {
			value = randomHex(16)
			m.b.GetConfiguration().GetSection(key).SetValue(&value)
		}
		keys[key] = value
	}
	// Under `aspire run` the dashboard listens on the host; in a published
	// compose file it is the compose environment's dashboard container.
	var dashboardAPI any = "http://compose-dashboard:18888"
	dashboardPublicURL := "http://localhost:18888"
	if m.runMode {
		raw := m.config("ASPIRE_DASHBOARD_OTLP_ENDPOINT_URL")
		if raw == "" {
			log.Fatal("ASPIRE_DASHBOARD_OTLP_ENDPOINT_URL is not set; start the AppHost with `aspire run`.")
		}
		otlp, err := url.Parse(raw)
		if err != nil || otlp.Scheme != "http" {
			log.Fatal("The collector forwards to the dashboard over plaintext gRPC; keep the http profile in aspire.config.json (and no https one).")
		}
		frontend, err := url.Parse(strings.Split(m.configOr("ASPNETCORE_URLS", "http://localhost:15126"), ";")[0])
		if err != nil {
			log.Fatalf("ASPNETCORE_URLS: %v", err)
		}
		port, err := strconv.Atoi(frontend.Port())
		if err != nil {
			log.Fatalf("ASPNETCORE_URLS: %v", err)
		}
		// dev-portal-backend reads the dashboard's telemetry API, on the dashboard's frontend,
		// which listens on the host's loopback. A container reaches a host
		// process only through Aspire's container tunnel, and only to an
		// endpoint of the model; the dashboard's frontend is none.
		// (host.docker.internal reaches the loopback on Docker Desktop and
		// OrbStack, not on Docker Engine on Linux.) So this endpoint stands
		// for it: Aspire's proxy for the endpoint forwards to the dashboard,
		// and the process behind it only keeps the endpoint up (tail, since
		// macOS's sleep has no "infinity"). Remove it once Aspire lets a
		// container reference the dashboard.
		dashboardAPI = m.executable("dashboard-api", "tail", m.repoRoot, "-f", "/dev/null").
			WithHttpEndpoint(aspire.HttpEndpointTargetPort(port), aspire.HttpEndpointName("http")).
			GetEndpoint("http")
		dashboardPublicURL = fmt.Sprintf("%s://%s:%s", publicScheme, publicHost, frontend.Port())
	}

	otelCollector := m.container("otel-collector", "otel/opentelemetry-collector-contrib", "0.96.0").
		WithBindMount(m.repo("aspire/otel-collector.yaml"), "/etc/otelcol-contrib/config.yaml", aspire.BindMountIsReadOnly(true)).
		WithEndpoint(aspire.EndpointTargetPort(4317), aspire.EndpointName("otlp-grpc"), aspire.EndpointScheme("http")).
		WithEndpoint(aspire.EndpointTargetPort(4318), aspire.EndpointName("otlp-http"), aspire.EndpointScheme("http")).
		WithHttpEndpoint(aspire.HttpEndpointTargetPort(13133), aspire.HttpEndpointName("health")).
		WithHttpHealthCheck(aspire.HttpHealthCheckPath("/"), aspire.HttpHealthCheckEndpointName("health")).
		// Aspire's own OTLP settings give the collector the dashboard's
		// endpoint as a container sees it: through Aspire's container tunnel
		// under `aspire run` (on Linux too, where host.docker.internal is not
		// the host's loopback), the compose dashboard when published.
		WithOtlpExporter(aspire.OtlpExporterProtocol(aspire.OtlpProtocolGrpc)).
		WithEnvironment("ASPIRE_DASHBOARD_OTLP_API_KEY", keys["AppHost:OtlpApiKey"])

	// otlpViaCollector gives a service Aspire's OTLP settings (service name
	// and the instance id that ties its telemetry to the resource in the
	// dashboard), but sends the telemetry to the collector, which forwards it
	// to the dashboard and to dev-portal-backend's live strip. The endpoint is
	// set after WithOtlpExporter so it wins.
	otlpViaCollector := func(c aspire.ContainerResource) aspire.ContainerResource {
		return c.WithOtlpExporter(aspire.OtlpExporterProtocol(aspire.OtlpProtocolGrpc)).
			WithEnvironment("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector:4317").
			WaitFor(otelCollector)
	}

	// A service built from its Dockerfile, exporting spans to the collector.
	// hostPort 0 means a proxied endpoint on a port Aspire picks. Health checks
	// add up, so a service that answers on another path than /health needs
	// goServiceHealth: a second check would leave it unhealthy.
	goServiceHealth := func(healthPath, name, dockerfile string, port int, context string, hostPort int) aspire.ContainerResource {
		if context == "" {
			context = ".."
		}
		endpoint := []aspire.WithHttpEndpointOption{aspire.HttpEndpointTargetPort(port), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(hostPort == 0)}
		if hostPort != 0 {
			endpoint = append(endpoint, aspire.HttpEndpointPort(hostPort))
		}
		return otlpViaCollector(m.dockerfile(name, context, dockerfile).
			WithHttpEndpoint(endpoint...).
			WithHttpHealthCheck(aspire.HttpHealthCheckPath(healthPath)))
	}
	goService := func(name, dockerfile string, port int, context string, hostPort int) aspire.ContainerResource {
		return goServiceHealth("/health", name, dockerfile, port, context, hostPort)
	}

	if on("qerds") && issuerOn {
		m.createDockerNetworks(qerdsTest)
	} else {
		m.createDockerNetworks()
	}

	// ── PKI tooling ──────────────────────────────────────────────────────
	// The pki-tools image (cfssl, openssl, curl, jq, psql) signs the FSC
	// certificates and runs the seeds. Built once, cached by Docker.
	pkiToolsImage := m.executable("pki-tools-image", "docker", m.repo("fsc-infra/pki"),
		"build", "-q", "-f", "Dockerfile.pki", "-t", "gbo-demo/pki-tools:local", ".")

	// The PDP's TLS certificate (SAN openftv-pdp), made once. Skipped when it exists.
	pdpCert := m.executable("pdp-cert", "bash", m.repoRoot, "fsc-infra/pki/generate-pdp-cert.sh").
		WaitForCompletion(pkiToolsImage)

	// A broken Rego module is swallowed by the PDP; this stops the start instead.
	policyCheck := m.executable("policy-check", "bash", m.repoRoot, "scripts/policy-check.sh")

	// A run-once step in the pki-tools image, on the AppHost's network, with
	// fsc-infra mounted at /work. Retried, since the FSC Managers have no
	// health check to wait for; the seed scripts are idempotent.
	pkiStep := func(name, script string, env ...[2]string) aspire.ContainerResource {
		step := m.container(name, "gbo-demo/pki-tools", "local").
			WithImagePullPolicy(aspire.ImagePullPolicyNever).
			WithBindMount(m.repo("fsc-infra"), "/work", aspire.BindMountIsReadOnly(true)).
			WithEnvironment("FSC_POSTGRES_PASSWORD", fscPostgresPassword).
			WithEntrypoint("bash").
			WithArgs([]string{"-c", fmt.Sprintf(`cd /work && for i in $(seq 1 10); do bash %s && exit 0; echo "attempt $i failed, retrying" >&2; sleep 6; done; exit 1`, script)}).
			WaitForCompletion(pkiToolsImage)
		for _, kv := range env {
			step.WithEnvironment(kv[0], kv[1])
		}
		return step
	}

	// ── Logboek Dataverwerkingen: one per Verantwoordelijke ──────────────
	// Every logbook reads the chain's one register of verwerkingsactiviteiten
	// (registers/, read-only) and accepts its own organisation's activities
	// (REGISTER_VERANTWOORDELIJKE). A directory, not the file: a git checkout
	// replaces files, which a single-file bind mount would not follow. Changes
	// apply after a restart.
	const registerPath = "/config/verwerkingsactiviteiten.json"
	// Every activity URI is this base plus /{activiteitcode}/{versie}.
	const activityBase = "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten"
	logboeken := map[string]aspire.ContainerResource{}
	for _, l := range [][3]string{
		{"logboek-bd", "Belastingdienst", "https://logboek.belastingdienst.nl/data-processing-operations"},
		{"logboek-brp", "RvIG", "https://logboek.rvig.nl/data-processing-operations"},
		{"logboek-toestemming", "GBO", "https://logboek.gbo.overheid.nl/toestemming/data-processing-operations"},
		{"logboek-eudi-adapter", "GBO", "https://logboek.gbo.overheid.nl/eudi-adapter/data-processing-operations"},
		{"logboek-afnemer", "Hypotheek-BV", "https://logboek.hypotheek-bv.test/data-processing-operations"},
		{"logboek-lvg", "Landelijke Voorziening Gebouwen (LVG)", "https://logboek.lvg.test/data-processing-operations"},
		{"logboek-ir", "Installatie Register", "https://logboek.installatieregister.test/data-processing-operations"},
	} {
		name, verantwoordelijke, logbookID := l[0], l[1], l[2]
		if name == "logboek-eudi-adapter" && !on("eudi") {
			// Only the EUDI adapter writes to it.
			continue
		}
		logboeken[name] = goService(name, "services/ldv-logboek/Dockerfile", 4016, "", 0).
			WithEnvironment("DATABASE_PATH", "/data/logboek.db").
			WithEnvironment("REGISTER_PATH", registerPath).
			WithEnvironment("REGISTER_VERANTWOORDELIJKE", verantwoordelijke).
			WithBindMount(m.repo("registers"), "/config", aspire.BindMountIsReadOnly(true)).
			WithEnvironment("LDV_LOGBOOK_ID", logbookID).
			WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
			WithEnvironment("LDV_READ_TOKEN", ldvReadToken).
			WithVolume("/data", aspire.VolumeName("gbo-"+name+"-data"))
	}
	// The delivery logbooks: where a source's sidecar records each
	// delivery under a consent, apart from the source's own logbook. Their
	// read API (4018) is the FSC service ldv-lezen-* behind the source's
	// Inway: no token, one traceId, a reduced answer. The consent
	// register reads each use back there.
	for _, l := range [][5]string{
		{"logboek-levering-bd", "Belastingdienst", "https://logboek.belastingdienst.nl/ldv-lezen-bd/data-processing-operations", bdSource, bdInway},
		{"logboek-levering-brp", "RvIG", "https://logboek.rvig.nl/ldv-lezen-brp/data-processing-operations", brpSource, brpInway},
		{"logboek-levering-lvg", "Landelijke Voorziening Gebouwen (LVG)", "https://logboek.lvg.test/ldv-lezen-lvg/data-processing-operations", lvgSource, bdInway},
	} {
		name, verantwoordelijke, logbookID, source, inway := l[0], l[1], l[2], l[3], l[4]
		if name == "logboek-levering-lvg" && !on("dvtp") {
			continue
		}
		logboeken[name] = goService(name, "services/ldv-logboek/Dockerfile", 4016, "", 0).
			WithEnvironment("DATABASE_PATH", "/data/logboek.db").
			WithEnvironment("REGISTER_PATH", registerPath).
			WithEnvironment("REGISTER_VERANTWOORDELIJKE", verantwoordelijke).
			WithBindMount(m.repo("registers"), "/config", aspire.BindMountIsReadOnly(true)).
			WithEnvironment("LDV_LOGBOOK_ID", logbookID).
			WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
			WithEnvironment("LDV_READ_TOKEN", ldvReadToken).
			WithEnvironment("LDV_FSC_READ_PORT", "4018").
			WithVolume("/data", aspire.VolumeName("gbo-"+name+"-data"))
		m.isolate(name, logboeken[name], isolation{api: source, fsc: []string{inway}})
	}

	// ── OpenFTV: decision log database and PDP ───────────────────────────
	// The Manager's database and the Authorization Decision Log, each in its
	// own database (services/openftv-manager/initdb explains why), created by
	// Aspire when missing.
	postgresFtv := m.postgres("postgres-ftv", "ftv", ftvPostgresPassword, "16-alpine", "gbo-postgres-ftv-data")
	ftvManagerDb := m.database(postgresFtv, "ftv-manager-db", "ftv_manager")
	ftvAdlDb := m.database(postgresFtv, "ftv-adl-db", "ftv_adl")

	// Creates the SELECT-only role the developer portal reads the ADL with.
	// Aspire's creation script cannot do this: it runs as one batch on the
	// server, cannot connect to the new database (\c), and CREATE DATABASE
	// refuses to share a batch, so roles and grants inside ftv_adl stay a
	// run-once step. It runs on every start, so the role's password follows
	// the parameter.
	postgresFtvInit := m.container("postgres-ftv-init", "postgres", "16-alpine").
		WithEnvironment("PGHOST", "postgres-ftv").
		WithEnvironment("PGUSER", "ftv").
		WithEnvironment("PGPASSWORD", ftvPostgresPassword).
		WithEnvironment("PGDATABASE", "ftv_adl").
		WithEnvironment("ADL_READER_PASSWORD", ftvAdlReaderPassword).
		WithBindMount(m.repo("services/openftv-manager/adl/adl-reader.sql"), "/init/adl-reader.sql", aspire.BindMountIsReadOnly(true)).
		WithEntrypoint("sh").
		WithArgs([]string{"-c", `psql -v ON_ERROR_STOP=1 -v reader_password="$ADL_READER_PASSWORD" -f /init/adl-reader.sql`}).
		WaitFor(ftvAdlDb)

	dvtpOnboardingRegister := m.dockerfile("dvtp-onboarding-register", "../services/dvtp-onboarding-register", "").
		WithHttpEndpoint(aspire.HttpEndpointTargetPort(4015), aspire.HttpEndpointName("http")).
		WithHttpHealthCheck(aspire.HttpHealthCheckPath("/health")).
		WithEnvironment("DATABASE_PATH", "/data/onboarding.db").
		WithEnvironment("SEED_DEMO_DATA", "true").
		// Expanded in the registered return locations of the demo providers.
		WithEnvironment("DIENSTVERLENER_PUBLIC_URL", publicURL(dvMockPort)).
		WithEnvironment("KEYPER_PUBLIC_URL", publicURL(keyperPort)).
		WithVolume("/data", aspire.VolumeName("gbo-dvtp-onboarding-data"))

	consentRegister := goService("consent-register", "services/consent-register/Dockerfile", 4002, "", 0).
		WithEnvironment("CONSENT_STORE", "memory").
		WithEnvironment("CONSENT_TOKEN_ISSUER", "https://consent-register.gbo.test").
		WithEnvironment("CONSENT_TOKEN_AUDIENCE", "gbo:dvtp:pdp").
		// How long one consent token is valid, as a duration (default 5m).
		// 0: until its consent ends. The client refreshes a shorter one.
		WithEnvironment("CONSENT_PROOF_LIFETIME", m.configOr("Gbo:ConsentProofLifetime", "5m")).
		WithEnvironment("STATUS_PORT", "4012").
		WithEnvironment("LDV_LOGBOOK_URL", "http://logboek-toestemming:4016").
		WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
		WithEnvironment("LDV_SUBJECT_PSEUDONYM_KEY", pseudonymKeyGbo).
		// Consent usage: GET /consents/{id}/uses looks the consent up
		// in the data usage index and reads each use back from the delivery
		// logbook of its source, both over FSC through cr-outway.
		WithEnvironment("DATA_USAGE_INDEX_URL", "http://cr-outway:8080/data-usage-lookup").
		WithEnvironment("CONSENT_USAGE_READ_SERVICES", "99999999900000000200/ldv-lezen-bd=http://cr-outway:8080/ldv-lezen-bd;99999999900000000200/ldv-lezen-lvg=http://cr-outway:8080/ldv-lezen-lvg;99999999900000000400/ldv-lezen-brp=http://cr-outway:8080/ldv-lezen-brp").
		WithEnvironment("CONSENT_USAGE_SOURCES", "99999999900000000200/ldv-lezen-bd=Belastingdienst;99999999900000000200/ldv-lezen-lvg=Landelijke Voorziening Gebouwen;99999999900000000400/ldv-lezen-brp=Basisregistratie Personen").
		WithEnvironment("CONSENT_USAGE_SERVICE_PROVIDERS", "99999999900000000300=Hypotheek-BV;99999999900000001000=Installatie Register").
		// Why a consent was used: each use shows the verwerkingsactiviteit the
		// source logged for the delivery, described by full URI from the
		// register the logbooks validate against, read once at start.
		WithEnvironment("CONSENT_ACTIVITY_REGISTER_PATH", "/registers/verwerkingsactiviteiten.json").
		WithBindMount(m.repo("registers"), "/registers", aspire.BindMountIsReadOnly(true)).
		WaitFor(logboeken["logboek-toestemming"])
	m.isolate("consent-register", consentRegister, isolation{fsc: []string{crInway}})

	// The data usage index: under a legal basis (today a consent), a
	// source delivered data under a trace, at a time. Pointers only. It runs
	// under the consent register's peer, as two FSC services behind cr-inway:
	// data-usage-index (4019), where the sidecars register a delivery, and
	// data-usage-lookup (4020), for the register only. Every delivery under a
	// consent waits for it: the sidecar withholds the data when the
	// registration fails.
	dataUsageIndex := otlpViaCollector(m.dockerfile("data-usage-index", "../services/data-usage-index", "").
		WithHttpEndpoint(aspire.HttpEndpointTargetPort(4019), aspire.HttpEndpointName("http")).
		WithHttpEndpoint(aspire.HttpEndpointTargetPort(4020), aspire.HttpEndpointName("lookup")).
		WithHttpHealthCheck(aspire.HttpHealthCheckPath("/health"), aspire.HttpHealthCheckEndpointName("lookup")).
		// Next to the FSC contract: only the register's peer may look up.
		WithEnvironment("LOOKUP_PEERS", "99999999900000000700").
		WithVolume("/data", aspire.VolumeName("gbo-data-usage-index-data")))
	m.isolate("data-usage-index", dataUsageIndex, isolation{fsc: []string{crInway}})

	pdpBundleManager := ""
	if on("manager") {
		pdpBundleManager = "http://openftv-manager:9443/v1/bundle/gbo-pdp"
	}
	openftvPdp := m.dockerfile("openftv-pdp", "..", "services/openftv-pdp/Dockerfile").
		WithHttpsEndpoint(aspire.HttpsEndpointTargetPort(8443), aspire.HttpsEndpointName("https")).
		WithHttpEndpoint(aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("health")).
		WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz"), aspire.HttpHealthCheckEndpointName("health")).
		WithEnvironment("PDP_POLICIES_LANGUAGE", "rego").
		WithEnvironment("PDP_POLICIES_STORE", "/policies").
		WithEnvironment("PDP_POLICIES_STORE_RECURSE", "true").
		WithEnvironment("PDP_ADL_PG_URL", databaseURL("postgres", "ftv", ftvPostgresPassword, "postgres-ftv:5432/ftv_adl?sslmode=disable")).
		WithEnvironment("PDP_ADL_SERVICE_NAME", "gbo").
		WithEnvironment("PDP_LOG_LEVEL", "info").
		WithEnvironment("PDP_REQUEST_MAPPINGS", "ftvgraphql").
		// The DvTP onboarding register, read by the policy on every decision
		// that needs it (policies/gbo/register.rego).
		WithEnvironment("GBO_REGISTER_URL", "http://dvtp-onboarding-register:4015/internal/openftv/participants").
		WithEnvironment("GBO_CONSENT_URL", "http://consent-register:4002").
		WithEnvironment("GBO_CONSENT_STATUS_URL", "http://pdp-outway:8080/consent-status").
		WithEnvironment("GBO_CONSENT_ISSUER", "https://consent-register.gbo.test").
		WithEnvironment("GBO_CONSENT_AUDIENCE", "gbo:dvtp:pdp").
		WithEnvironment("PDP_BUNDLE_MANAGER", pdpBundleManager).
		WithEnvironment("PDP_TLS_CERT", "/certs/pdp-service.pem").
		WithEnvironment("PDP_TLS_KEY", "/certs/pdp-service-key.pem").
		WithBindMount(m.repo("policies"), "/policies", aspire.BindMountIsReadOnly(true)).
		WithBindMount(m.repo("schemas/pdp-mirror"), "/etc/gbo/ftv-graphql", aspire.BindMountIsReadOnly(true)).
		WithBindMount(m.repo("services/openftv-pdp/certs"), "/certs", aspire.BindMountIsReadOnly(true)).
		WaitForCompletion(policyCheck).
		WaitForCompletion(postgresFtvInit).
		WaitForCompletion(pdpCert).
		WaitFor(consentRegister).
		WaitFor(dvtpOnboardingRegister)
	// The image's logtee exports the PDP's console, the decision log among
	// it, as OTLP log records of this resource.
	otlpViaCollector(openftvPdp)

	// ── Sources: Belastingdienst, RvIG, LVG and an unsecured demo source ─
	// A source's API answers only on its organisation's network, its FSC
	// listeners only on the network of the Inway that publishes them
	// (docs/fsc-service-isolation.md). The unsecured demo source is on
	// neither.
	bsnkMock := goService("bsnk-mock", "Dockerfile", 4003, "../services/bsnk-mock", 0).
		WithEnvironment("BSN_AUTHORISED_OINS", bsnAuthorisedOins)

	decryptionComponent := goService("decryption-component", "Dockerfile", 4003, "../services/bsnk-mock", 0).
		WithEnvironment("DECRYPTION_COMPONENT_ONLY", "true")

	graphqlServer := goService("graphql-server", "services/graphql-server/Dockerfile", 4000, "", 0).
		WithEnvironment("GBO_SOURCE_METADATA_PATH", "/config/gbo-source-metadata.json").
		WithEnvironment("LDV_LOGBOOK_URL", "http://logboek-bd:4016").
		WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
		WithEnvironment("LDV_SUBJECT_PSEUDONYM_KEY", pseudonymKeyBd).
		WithEnvironment("LDV_YEAR_ACTIVITY_TEMPLATE", activityBase+"/bd-ib-%d/v1").
		WithEnvironment("LDV_VAT_ACTIVITY", activityBase+"/bd-btw-registratie/v1").
		// The FSC service gbo-metadata-bd: a listener that serves only the
		// source-metadata document. The source's own API (4000) is not
		// published over FSC.
		WithEnvironment("FSC_METADATA_PORT", "4100").
		WithBindMount(m.repo("services/graphql-server/config"), "/config", aspire.BindMountIsReadOnly(true)).
		WithVolume("/data", aspire.VolumeName("gbo-ldv-outbox-graphql-server")).
		WaitFor(logboeken["logboek-bd"])
	m.isolate("graphql-server", graphqlServer, isolation{api: bdSource, fsc: []string{bdInway}})

	brpGraphqlServer := goService("brp-graphql-server", "services/brp-graphql-server/Dockerfile", 4001, "", 0).
		WithEnvironment("GBO_SOURCE_METADATA_PATH", "/config/gbo-source-metadata.json").
		WithEnvironment("LDV_LOGBOOK_URL", "http://logboek-brp:4016").
		WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
		WithEnvironment("LDV_SUBJECT_PSEUDONYM_KEY", pseudonymKeyBrp).
		// The FSC service gbo-metadata-rvig; see graphql-server.
		WithEnvironment("FSC_METADATA_PORT", "4101").
		WithBindMount(m.repo("services/brp-graphql-server/config"), "/config", aspire.BindMountIsReadOnly(true)).
		WithVolume("/data", aspire.VolumeName("gbo-ldv-outbox-brp-graphql-server")).
		WaitFor(logboeken["logboek-brp"])
	// RvIG's metadata, like its source, is published by the Belastingdienst's
	// Inway (the onboarding proof).
	m.isolate("brp-graphql-server", brpGraphqlServer, isolation{api: brpSource, fsc: []string{bdInway}})

	var unsecuredGraphqlServer aspire.ContainerResource
	if on("onboarding") {
		// The unsecured demo source; only source onboarding reads it
		// (sources/local-demo/demo-unsecured.yaml).
		unsecuredGraphqlServer = goService("unsecured-graphql-server", "services/graphql-server/Dockerfile", 4000, "", 0).
			WithEnvironment("GBO_SOURCE_METADATA_PATH", "/config/gbo-source-metadata-unsecured.json").
			WithBindMount(m.repo("services/graphql-server/config"), "/config", aspire.BindMountIsReadOnly(true))
	}

	// The source-side sidecar in front of a source: decrypts the polymorphic
	// identity and writes the source's logbook records.
	//
	// Deliveries under a consent: after a 200 on a request with
	// a consent token it registers the trace at the data usage index through
	// its peer's Outway, then writes a delivery record in its delivery
	// logbook. If either fails the data is withheld. The logbook ID is the
	// peer ID plus the name of that logbook's read service.
	sidecar := func(name, upstream, logbook string, pseudonymKey aspire.ParameterResource, activityPrefix string, source aspire.ContainerResource, outway, peerID, network string, inways ...string) aspire.ContainerResource {
		return m.isolate(name, goService(name, "services/bron-sidecar/Dockerfile", 4011, "", 0).
			WithEnvironment("DATA_USAGE_INDEX_URL", fmt.Sprintf("http://%s:8080/data-usage-index", outway)).
			WithEnvironment("DATA_USAGE_LOGBOOK_ID", fmt.Sprintf("%s/ldv-lezen-%s", peerID, activityPrefix)).
			WithEnvironment("DELIVERY_LOGBOOK_URL", fmt.Sprintf("http://%s:4016", m.aliasOn(network, "logboek-levering-"+activityPrefix))).
			WithEnvironment("DELIVERY_ACTIVITY", fmt.Sprintf("%s/%s-levering-onder-toestemming/v1", activityBase, activityPrefix)).
			WaitFor(logboeken["logboek-levering-"+activityPrefix]).
			WithEnvironment("UPSTREAM_URL", "http://"+upstream).
			WithEnvironment("DECRYPTION_URL", "http://decryption-component:4003").
			WithEnvironment("SUBJECT_KEYS_DIR", "/app/config/demo-keys").
			WithEnvironment("OWN_PEER_OIN", "99999999900000000200").
			WithEnvironment("PSEUDONYM_VARS", "bsn").
			WithEnvironment("LDV_LOGBOOK_URL", fmt.Sprintf("http://%s:4016", logbook)).
			WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
			WithEnvironment("LDV_SUBJECT_PSEUDONYM_KEY", pseudonymKey).
			WithEnvironment("LDV_DECRYPTION_ACTIVITY", fmt.Sprintf("%s/%s-identiteit-ontsleuteling/v1", activityBase, activityPrefix)).
			WithEnvironment("LDV_FORWARD_ACTIVITY", fmt.Sprintf("%s/%s-bronquery-doorgifte/v1", activityBase, activityPrefix)).
			WithVolume("/data", aspire.VolumeName("gbo-ldv-outbox-"+name)).
			WaitFor(source).
			WaitFor(decryptionComponent).
			WaitFor(logboeken[logbook]),
			isolation{fsc: inways, calls: []string{network}})
	}

	sidecar("bron-sidecar", m.aliasOn(bdSource, "graphql-server")+":4000", "logboek-bd", pseudonymKeyBd,
		"bd", graphqlServer, "bd-outway", "99999999900000000200", bdSource, bdInway).
		// A query about a company is logged under an activity of its own.
		WithEnvironment("LDV_COMPANY_VAR", "kvkNummer").
		WithEnvironment("LDV_COMPANY_FORWARD_ACTIVITY", activityBase+"/bd-bronquery-doorgifte-bedrijf/v1")
	// Published twice: by the Belastingdienst's Inway for the demo flows and
	// by RvIG's own.
	sidecar("brp-sidecar", m.aliasOn(brpSource, "brp-graphql-server")+":4001", "logboek-brp", pseudonymKeyBrp,
		"brp", brpGraphqlServer, "brp-outway", "99999999900000000400", brpSource, bdInway, brpInway)

	var lvgGraphqlServer aspire.ContainerResource
	if on("dvtp") {
		lvgGraphqlServer = goService("lvg-graphql-server", "services/lvg-graphql-server/Dockerfile", 4008, "", 0).
			WithEnvironment("LDV_LOGBOOK_URL", "http://logboek-lvg:4016").
			WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
			WithEnvironment("LDV_SUBJECT_PSEUDONYM_KEY", pseudonymKeyLvg).
			// lvg:vbo:eigendom becomes .../lvg-vbo-eigendom/v1 in the register.
			WithEnvironment("LDV_ACTIVITY_BASE", activityBase).
			WithVolume("/data", aspire.VolumeName("gbo-ldv-outbox-lvg-graphql-server")).
			WaitFor(logboeken["logboek-lvg"])
		m.isolate("lvg-graphql-server", lvgGraphqlServer, isolation{api: lvgSource})
		sidecar("lvg-sidecar", m.aliasOn(lvgSource, "lvg-graphql-server")+":4008", "logboek-lvg", pseudonymKeyLvg,
			"lvg", lvgGraphqlServer, "bd-outway", "99999999900000000200", lvgSource, bdInway)
	}

	// ── FSC network (OpenFSC v2.10.1) ────────────────────────────────────
	// One Postgres for all peers, the group CA (cfssl + certportal), and per
	// peer a controller, manager, txlog-api and inway or outway, each with
	// its migrations. Certificates are made by the unchanged fsc-infra/pki
	// scripts, run on the host so the CA keys stay outside the service
	// containers.
	type fscPeer struct{ manager, controller aspire.ContainerResource }
	var fscPeers []fscPeer
	var fscReady aspire.ContainerResource

	if fscOn {
		const fscVersion = "v2.10.1"
		const directoryPeerID = "99999999900000000000"

		fscRootCa := m.executable("fsc-root-ca", "bash", m.repoRoot, "fsc-infra/pki/generate-root-ca.sh").
			WaitForCompletion(pkiToolsImage)

		cfssl := m.container("cfssl", "gbo-demo/pki-tools", "local").
			WithImagePullPolicy(aspire.ImagePullPolicyNever).
			WithBindMount(m.repo("fsc-infra/pki"), "/pki", aspire.BindMountIsReadOnly(true)).
			WithArgs([]string{"cfssl", "serve", "-address=0.0.0.0", "-port=8888",
				"-ca=/pki/ca/intermediate.pem", "-ca-key=/pki/ca/intermediate-key.pem",
				"-config=/pki/cfssl-signing-config.json"}).
			WaitForCompletion(fscRootCa)

		certportal := m.container("certportal", "federatedserviceconnectivity/ca-certportal", fscVersion).
			WithHttpEndpoint(aspire.HttpEndpointPort(8091), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
			WithArgs([]string{"/usr/local/bin/ca-certportal", "serve", "--listen-address=0.0.0.0:8080",
				"--ca-host=http://cfssl:8888", "--include-issuer-cert=true"}).
			WaitFor(cfssl)

		// One server for every peer, reachable as "postgres" as under
		// compose. Each peer adds its three databases (addFscPeer); Aspire
		// creates the ones that do not exist yet, also in a volume
		// initialised before a peer was added.
		fscPostgres := m.postgres("fsc-postgres", "", fscPostgresPassword, "17.10-alpine", "gbo-fsc-postgres-data").
			WithContainerNetworkAlias("postgres").
			WithArgs([]string{"-c", "max_connections=300"})

		// One peer: certificates, migrations, controller, manager, txlog-api
		// and an inway (provider) or outway (consumer).
		type peerSpec struct {
			prefix, pkiDir, certName, db string
			controllerPort               int
			inway, outway                string
			authzen                      bool
			managerArgs                  []string
			outwayPort                   int
		}
		addFscPeer := func(p peerSpec) {
			// The party's row in fsc-infra/peers.txt; the directory peer's
			// step also makes the directory UI's group certificate.
			parties := []string{p.certName}
			if p.prefix == "directory" {
				parties = append(parties, "directory-ui")
			}
			certs := m.executable(p.prefix+"-certs", "bash", m.repoRoot,
				append([]string{"aspire/scripts/fsc-pki.sh", "fsc-infra/pki/bootstrap-peer.sh"}, parties...)...).
				WaitFor(certportal)

			// Demo shortcut: the demo CAs publish no certificate revocation
			// list, so no certificate can be revoked. A real deployment's CAs
			// publish one that every certificate names as its distribution point.
			fsc := func(name, component string) aspire.ContainerResource {
				return m.container(name, "federatedserviceconnectivity/"+component, fscVersion).
					WithBindMount(m.repo("fsc-infra/"+p.pkiDir), "/certs", aspire.BindMountIsReadOnly(true)).
					WithEnvironment("TLS_GROUP_ROOT_CERT", "/certs/org/root.pem").
					WithEnvironment("TLS_ROOT_CERT", "/certs/internal/intermediate_ca.pem").
					WithEnvironment("TLS_CERT", "/certs/internal/internal-cert.pem").
					WithEnvironment("TLS_KEY", "/certs/internal/internal-cert-key.pem").
					WithEnvironment("GROUP_ID", "fsc-demo").
					WaitForCompletion(certs)
			}
			dsn := func(part string) *aspire.ReferenceExpression {
				return databaseURL("postgresql", "postgres", fscPostgresPassword, "postgres:5432/fsc_"+p.db+"_"+part+"?sslmode=disable&connect_timeout=2")
			}
			migrations := func(component, part string) aspire.ContainerResource {
				db := m.database(fscPostgres, p.prefix+"-db-"+part, "fsc_"+p.db+"_"+part)
				m.nestUnder(p.prefix+"-db-"+part, "fsc-postgres")
				return fsc(p.prefix+"-migrations-"+component, component).
					WithArgs([]string{"/usr/local/bin/" + component, "migrate", "up"}).
					WithEnvironment("POSTGRES_DSN", dsn(part)).
					WaitFor(db)
			}

			migrateController := migrations("controller", "controller")
			migrateManager := migrations("manager", "manager")
			migrateTxlog := migrations("txlog-api", "txlog")

			txlog := fsc(p.prefix+"-txlog-api", "txlog-api").
				WithEnvironment("STORAGE_POSTGRES_DSN", dsn("txlog")).
				WithEnvironment("LISTEN_ADDRESS", "0.0.0.0:9443").
				WithEnvironment("LISTEN_ADDRESS_PLAIN", "0.0.0.0:8080").
				WaitForCompletion(migrateTxlog)

			manager := fsc(p.prefix+"-manager", "manager").
				WithEnvironment("TLS_GROUP_CERT", "/certs/org/"+p.certName+".pem").
				WithEnvironment("TLS_GROUP_KEY", "/certs/org/"+p.certName+"-key.pem").
				WithEnvironment("TLS_GROUP_TOKEN_CERT", "/certs/org/"+p.certName+".pem").
				WithEnvironment("TLS_GROUP_TOKEN_KEY", "/certs/org/"+p.certName+"-key.pem").
				WithEnvironment("TLS_GROUP_CONTRACT_CERT", "/certs/org/"+p.certName+".pem").
				WithEnvironment("TLS_GROUP_CONTRACT_KEY", "/certs/org/"+p.certName+"-key.pem").
				WithEnvironment("TLS_INTERNAL_UNAUTHENTICATED_ROOT_CERT", "/certs/internal/intermediate_ca.pem").
				WithEnvironment("TLS_INTERNAL_UNAUTHENTICATED_CERT", "/certs/internal/internal-cert.pem").
				WithEnvironment("TLS_INTERNAL_UNAUTHENTICATED_KEY", "/certs/internal/internal-cert-key.pem").
				WithEnvironment("LISTEN_ADDRESS_INTERNAL", "0.0.0.0:9443").
				WithEnvironment("LISTEN_ADDRESS_INTERNAL_UNAUTHENTICATED", "0.0.0.0:9444").
				WithEnvironment("LISTEN_ADDRESS_EXTERNAL", "0.0.0.0:8443").
				WithEnvironment("CONTROLLER_REGISTRATION_API_ADDRESS", "https://"+p.prefix+"-controller:9443").
				WithEnvironment("TX_LOG_API_ADDRESS", "https://"+p.prefix+"-txlog-api:9443").
				WithEnvironment("SELF_ADDRESS", "https://"+p.prefix+"-manager:8443").
				WithEnvironment("DIRECTORY_MANAGER_ADDRESS", "https://directory-manager:8443").
				WithEnvironment("DIRECTORY_PEER_ID", directoryPeerID).
				WithEnvironment("STORAGE_POSTGRES_DSN", dsn("manager")).
				WaitForCompletion(migrateManager).
				WaitFor(txlog)
			args := append([]string{"/usr/local/bin/manager", "serve"}, p.managerArgs...)
			if p.authzen {
				// The Manager decides on incoming contracts through the PDP.
				args = append(args,
					"--authzen-auto-sign-pdp-address=https://openftv-pdp:8443/authzen/v1",
					"--authzen-auto-sign-pdp-root-ca=/authzen-ca/pdp-service.pem")
				// The PDP reads the onboarding register live, so it decides
				// on the seeded admissions from its first request.
				manager.WithBindMount(m.repo("services/openftv-pdp/certs"), "/authzen-ca", aspire.BindMountIsReadOnly(true)).
					WaitFor(openftvPdp)
			}
			manager.WithArgs(args)

			controller := fsc(p.prefix+"-controller", "controller").
				WithHttpEndpoint(aspire.HttpEndpointPort(p.controllerPort), aspire.HttpEndpointTargetPort(3001), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
				WithEnvironment("LISTEN_ADDRESS_UI", "0.0.0.0:3001").
				WithEnvironment("LISTEN_ADDRESS_REGISTRATION_API", "0.0.0.0:9443").
				WithEnvironment("LISTEN_ADDRESS_ADMINISTRATION_API", "0.0.0.0:9444").
				WithEnvironment("MANAGER_ADDRESS_INTERNAL", "https://"+p.prefix+"-manager:9443").
				WithEnvironment("DIRECTORY_ADDRESS", "https://directory-manager:8443").
				WithEnvironment("STORAGE_POSTGRES_DSN", dsn("controller")).
				WithEnvironment("AUDITLOG_TYPE", "stdout").
				WaitForCompletion(migrateController).
				WaitFor(manager)

			if p.inway != "" {
				gw := fsc(p.prefix+"-inway", "inway").
					WithEnvironment("TLS_GROUP_CERT", "/certs/org/"+p.certName+".pem").
					WithEnvironment("TLS_GROUP_KEY", "/certs/org/"+p.certName+"-key.pem").
					WithEnvironment("LISTEN_ADDRESS", "0.0.0.0:443").
					WithEnvironment("NAME", p.inway).
					WithEnvironment("SELF_ADDRESS", "https://"+p.prefix+"-inway:443").
					WithEnvironment("CONTROLLER_REGISTRATION_API_ADDRESS", "https://"+p.prefix+"-controller:9443").
					WithEnvironment("TX_LOG_API_ADDRESS", "https://"+p.prefix+"-txlog-api:9443").
					WithEnvironment("MANAGER_INTERNAL_UNAUTHENTICATED_ADDRESS", "https://"+p.prefix+"-manager:9444").
					WaitFor(controller)
				if p.authzen && p.prefix != "cr" {
					// The Inway asks the PDP per request, with the body.
					gw.WithBindMount(m.repo("services/openftv-pdp/certs"), "/authzen-ca", aspire.BindMountIsReadOnly(true)).
						WithEnvironment("AUTHZEN_SERVICE_ADDRESS", "https://openftv-pdp:8443/authzen/v1").
						WithEnvironment("AUTHZEN_ROOT_CA", "/authzen-ca/pdp-service.pem").
						WithEnvironment("AUTHZEN_WITH_BODY", "true")
				}
				// The network it shares with the services it publishes. The
				// directory's Inway publishes none.
				if n := p.prefix + "-inway-services"; n == bdInway || n == brpInway || n == crInway {
					m.join(p.prefix+"-inway", gw, n)
				}
			}
			if p.outway != "" {
				gw := fsc(p.prefix+"-outway", "outway").
					WithEnvironment("TLS_GROUP_CERT", "/certs/org/"+p.certName+".pem").
					WithEnvironment("TLS_GROUP_KEY", "/certs/org/"+p.certName+"-key.pem").
					WithEnvironment("LISTEN_ADDRESS", "0.0.0.0:8080").
					WithEnvironment("NAME", p.outway).
					WithEnvironment("CONTROLLER_REGISTRATION_API_ADDRESS", "https://"+p.prefix+"-controller:9443").
					WithEnvironment("TX_LOG_API_ADDRESS", "https://"+p.prefix+"-txlog-api:9443").
					WithEnvironment("MANAGER_INTERNAL_ADDRESS", "https://"+p.prefix+"-manager:9443").
					WithEnvironment("ENABLE_GRANT_HASH_SUGGESTION", "true").
					WaitFor(controller)
				if p.outwayPort != 0 {
					// The host provisioning steps reach the EDI Outway here.
					gw.WithHttpEndpoint(aspire.HttpEndpointPort(p.outwayPort), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false))
				}
			}
			fscPeers = append(fscPeers, fscPeer{manager, controller})
			if p.prefix == "directory" {
				m.directoryManager = manager
			}
		}

		addFscPeer(peerSpec{prefix: "directory", pkiDir: "directory-peer/pki", certName: "directory-peer", db: "dir", controllerPort: 8092,
			inway: "DirectoryInway-01", managerArgs: []string{"--auto-sign-grants=servicePublication"}})
		if ediOn {
			addFscPeer(peerSpec{prefix: "edi", pkiDir: "orgs/edi-issuer/pki", certName: "edi-issuer", db: "edi", controllerPort: 8094,
				outway: "EdiOutway-01", outwayPort: 8087})
		}
		// The source peers and the consent register's peer also run an
		// Outway, through which they reach the data usage index (sources)
		// and the index's lookup and the delivery logbooks (register).
		addFscPeer(peerSpec{prefix: "bd", pkiDir: "orgs/belastingdienst-mock/pki", certName: "bd-mock", db: "bd", controllerPort: 8095,
			inway: "BdInway-01", outway: "BdOutway-01", authzen: true})
		addFscPeer(peerSpec{prefix: "hv", pkiDir: "orgs/hypotheekverlener-mock/pki", certName: "hypotheekverlener", db: "hv", controllerPort: 8096,
			outway: "HvOutway-01"})
		addFscPeer(peerSpec{prefix: "cr", pkiDir: "orgs/consent-register/pki", certName: "consent-register", db: "cr", controllerPort: 8098,
			inway: "CrInway-01", outway: "CrOutway-01", authzen: true})
		addFscPeer(peerSpec{prefix: "pdp", pkiDir: "orgs/gbo-pdp/pki", certName: "gbo-pdp", db: "pdp", controllerPort: 8099,
			outway: "PdpOutway-01"})
		addFscPeer(peerSpec{prefix: "ir", pkiDir: "orgs/installatieregister/pki", certName: "installatieregister", db: "ir", controllerPort: 8100,
			outway: "IrOutway-01"})
		if on("dvtp") {
			// The RvIG provider peer (...0400). The data flows publish BRP
			// through the BD participant (...0200); this peer registers the
			// BRP deliveries under a consent at the data usage index and
			// publishes their delivery logbook (ldv-lezen-brp).
			addFscPeer(peerSpec{prefix: "brp", pkiDir: "orgs/brp-mock/pki", certName: "brp-mock", db: "brp", controllerPort: 8097,
				inway: "BrpInway-01", outway: "BrpOutway-01", authzen: true})
		}
		if on("integrator") {
			addFscPeer(peerSpec{prefix: "int", pkiDir: "orgs/integrator/pki", certName: "integrator", db: "int", controllerPort: 8101,
				outway: "IntOutway-01"})
		}
		if on("asi") {
			addFscPeer(peerSpec{prefix: "asip", pkiDir: "orgs/asip/pki", certName: "asip", db: "asip", controllerPort: 8102,
				outway: "AsipOutway-01"})
		}

		// Its certificates come from the directory peer's bootstrap.
		m.container("directory-ui", "federatedserviceconnectivity/directory-ui", fscVersion).
			WithHttpEndpoint(aspire.HttpEndpointPort(8093), aspire.HttpEndpointTargetPort(3001), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
			WithBindMount(m.repo("fsc-infra/directory-ui/pki"), "/certs", aspire.BindMountIsReadOnly(true)).
			WithEnvironment("TLS_GROUP_ROOT_CERT", "/certs/org/root.pem").
			WithEnvironment("GROUP_ID", "fsc-demo").
			WithEnvironment("LISTEN_ADDRESS", "0.0.0.0:3001").
			WithEnvironment("DIRECTORY_MANAGER_ADDRESS", "https://directory-manager:8443").
			WithEnvironment("TLS_GROUP_CERT", "/certs/org/directory-ui.pem").
			WithEnvironment("TLS_GROUP_KEY", "/certs/org/directory-ui-key.pem").
			WaitFor(m.directoryManager)

		// ── Contract seeds ───────────────────────────────────────────────
		// Services, publications, connection contracts and grant links over
		// mTLS against the Managers and Controllers, in the order the
		// Makefile ran them. Each one waits for the previous.
		var previous aspire.ContainerResource
		step := func(name string, s aspire.ContainerResource) {
			if previous != nil {
				s.WaitForCompletion(previous)
			}
			previous = s
			m.seeds = append(m.seeds, name)
		}
		seed := func(name, script string, env ...[2]string) {
			s := pkiStep(name, script, env...)
			for _, peer := range fscPeers {
				s.WaitFor(peer.manager).WaitFor(peer.controller)
			}
			step(name, s)
		}

		// BD publishes bri (BD source); the EDI issuer connects to it.
		// Without the EDI peer the seed registers and publishes bri only;
		// the other consumers' seeds need that.
		bri := [][2]string{{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(bdInway, "bron-sidecar") + ":4011"}}
		if !ediOn {
			bri = append(bri, [2]string{"CREATE_CONNECTION", "false"})
		}
		seed("fsc-seed-bri", "scripts/seed-bri-contract.sh", bri...)
		if on("dvtp") {
			// Hypotheek-BV (the DvTP consumer) connects to bri.
			seed("fsc-seed-bri-hv", "scripts/seed-bri-connection-hv.sh")
			// The PDP asks the consent register for a consent's status over FSC.
			seed("fsc-seed-consent-status", "scripts/seed-bri-contract.sh",
				[2]string{"SERVICE_NAME", "consent-status"},
				[2]string{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(crInway, "consent-register") + ":4012"},
				[2]string{"SERVICE_INWAY_ADDRESS", "https://cr-inway:443"},
				[2]string{"PROVIDER_PEER_ID", "99999999900000000700"},
				[2]string{"PROVIDER_CONTROLLER_URL", "https://cr-controller:9444"},
				[2]string{"PROVIDER_MANAGER_URL", "https://cr-manager:9443"},
				[2]string{"PROVIDER_INTERNAL_DIR", "/work/orgs/consent-register/pki/internal"},
				[2]string{"CONSUMER_PEER_ID", "99999999900000000800"},
				[2]string{"CONSUMER_MANAGER_URL", "https://pdp-manager:9443"},
				[2]string{"CONSUMER_INTERNAL_DIR", "/work/orgs/gbo-pdp/pki/internal"},
				[2]string{"CONSUMER_ORG_CERT", "/work/orgs/gbo-pdp/pki/org/gbo-pdp.pem"},
				[2]string{"CONSUMER_CONTROLLER_DB", "fsc_pdp_controller"},
				[2]string{"GRANT_LINK_PATH", "/consent-status"},
				[2]string{"OUTWAY_NAME", "PdpOutway-01"})
			// The register's peer publishes the data usage index; the source
			// peers connect to it, and the register itself to its lookup.
			seed("fsc-seed-data-usage-index", "scripts/seed-data-usage-index.sh",
				[2]string{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(crInway, "data-usage-index") + ":4019"},
				[2]string{"LOOKUP_ENDPOINT_URL", "http://" + m.aliasOn(crInway, "data-usage-index") + ":4020"})
			// Providers push their request to start a consent flow to the
			// consent portal over FSC: the register's peer publishes
			// consent-authorization (the portal backend's FSC listener), and
			// Hypotheek-BV and the Installatie Register connect to it. The
			// register's Manager signs only for a peer the onboarding register
			// admits; the precheck says so when an existing register volume
			// predates that admission, instead of letting the seed time out.
			step("consent-authorization-admission", m.container("consent-authorization-admission", "gbo-demo/pki-tools", "local").
				WithImagePullPolicy(aspire.ImagePullPolicyNever).
				WithBindMount(m.repo("scripts/check-consent-authorization-admission.sh"), "/check.sh", aspire.BindMountIsReadOnly(true)).
				WithEntrypoint("bash").
				WithArgs([]string{"/check.sh"}).
				WaitForCompletion(pkiToolsImage).
				WaitFor(dvtpOnboardingRegister))
			consentAuthorization := func(name, peer, org, pkiOrg, cert, db, outway string) {
				seed(name, "scripts/seed-bri-contract.sh",
					[2]string{"SERVICE_NAME", "consent-authorization"},
					[2]string{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(crInway, "consent-portal-backend") + ":4013"},
					[2]string{"SERVICE_INWAY_ADDRESS", "https://cr-inway:443"},
					[2]string{"PROVIDER_PEER_ID", "99999999900000000700"},
					[2]string{"PROVIDER_CONTROLLER_URL", "https://cr-controller:9444"},
					[2]string{"PROVIDER_MANAGER_URL", "https://cr-manager:9443"},
					[2]string{"PROVIDER_INTERNAL_DIR", "/work/orgs/consent-register/pki/internal"},
					[2]string{"CONSUMER_PEER_ID", peer},
					[2]string{"CONSUMER_MANAGER_URL", "https://" + org + "-manager:9443"},
					[2]string{"CONSUMER_INTERNAL_DIR", "/work/orgs/" + pkiOrg + "/pki/internal"},
					[2]string{"CONSUMER_ORG_CERT", "/work/orgs/" + pkiOrg + "/pki/org/" + cert + ".pem"},
					[2]string{"CONSUMER_CONTROLLER_DB", db},
					[2]string{"GRANT_LINK_PATH", "/consent-authorization"},
					[2]string{"OUTWAY_NAME", outway})
			}
			consentAuthorization("fsc-seed-consent-authorization-hv", "99999999900000000300", "hv", "hypotheekverlener-mock", "hypotheekverlener", "fsc_hv_controller", "HvOutway-01")
			consentAuthorization("fsc-seed-consent-authorization-ir", "99999999900000001000", "ir", "installatieregister", "installatieregister", "fsc_ir_controller", "IrOutway-01")
			// LVG on the shared provider peer; the Installatie Register consumes it.
			seed("fsc-seed-lvg", "scripts/seed-bri-contract.sh",
				[2]string{"SERVICE_NAME", "lvg"},
				[2]string{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(bdInway, "lvg-sidecar") + ":4011"},
				[2]string{"CONSUMER_PEER_ID", "99999999900000001000"},
				[2]string{"CONSUMER_MANAGER_URL", "https://ir-manager:9443"},
				[2]string{"CONSUMER_INTERNAL_DIR", "/work/orgs/installatieregister/pki/internal"},
				[2]string{"CONSUMER_ORG_CERT", "/work/orgs/installatieregister/pki/org/installatieregister.pem"},
				[2]string{"CONSUMER_CONTROLLER_DB", "fsc_ir_controller"},
				[2]string{"GRANT_LINK_PATH", "/lvg"},
				[2]string{"OUTWAY_NAME", "IrOutway-01"})
			// The read API of each source's delivery logbook; the register's
			// peer connects to it through cr-outway.
			seed("fsc-seed-ldv-lezen", "scripts/seed-ldv-lezen.sh",
				[2]string{"LDV_LEZEN_BD_ENDPOINT_URL", "http://" + m.aliasOn(bdInway, "logboek-levering-bd") + ":4018"},
				[2]string{"LDV_LEZEN_LVG_ENDPOINT_URL", "http://" + m.aliasOn(bdInway, "logboek-levering-lvg") + ":4018"},
				[2]string{"LDV_LEZEN_BRP_ENDPOINT_URL", "http://" + m.aliasOn(brpInway, "logboek-levering-brp") + ":4018"})
		}
		if on("onboarding") {
			// The logical RvIG source and the two metadata services on the BD
			// peer, each on its graphql-server's metadata-only listener.
			seed("fsc-seed-rvig-source", "scripts/seed-bri-contract.sh",
				[2]string{"SERVICE_NAME", "brp"}, [2]string{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(bdInway, "brp-sidecar") + ":4011"}, [2]string{"CREATE_GRANT_LINK", "false"})
			seed("fsc-seed-metadata-bd", "scripts/seed-bri-contract.sh",
				[2]string{"SERVICE_NAME", "gbo-metadata-bd"}, [2]string{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(bdInway, "graphql-server") + ":4100"}, [2]string{"CREATE_GRANT_LINK", "false"})
			seed("fsc-seed-metadata-rvig", "scripts/seed-bri-contract.sh",
				[2]string{"SERVICE_NAME", "gbo-metadata-rvig"}, [2]string{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(bdInway, "brp-graphql-server") + ":4101"}, [2]string{"CREATE_GRANT_LINK", "false"})
		}
		if on("integrator") {
			// The integrator acts for Hypotheek-BV over a delegated connection.
			seed("fsc-seed-int", "scripts/seed-bri-delegation-int.sh")
		}
		if on("asi") {
			// The ASIP connects to the BRP source through a grant link at /brp.
			seed("fsc-seed-asip", "scripts/seed-bri-contract.sh",
				[2]string{"SERVICE_NAME", "brp"},
				[2]string{"SERVICE_ENDPOINT_URL", "http://" + m.aliasOn(bdInway, "brp-sidecar") + ":4011"},
				[2]string{"CONSUMER_PEER_ID", "99999999900000001200"},
				[2]string{"CONSUMER_MANAGER_URL", "https://asip-manager:9443"},
				[2]string{"CONSUMER_INTERNAL_DIR", "/work/orgs/asip/pki/internal"},
				[2]string{"CONSUMER_ORG_CERT", "/work/orgs/asip/pki/org/asip.pem"},
				[2]string{"CONSUMER_CONTROLLER_DB", "fsc_asip_controller"},
				[2]string{"GRANT_LINK_PATH", "/brp"},
				[2]string{"OUTWAY_NAME", "AsipOutway-01"})
		}
		fscReady = previous
	}

	// afterFsc waits until the FSC contracts are in place, when FSC runs.
	afterFsc := func(r aspire.ContainerResource) aspire.ContainerResource {
		if fscReady != nil {
			r.WaitForCompletion(fscReady)
		}
		return r
	}

	// ── Developer portal ─────────────────────────────────────────────────
	ldvLogbookList := []string{
		"https://logboek.hypotheek-bv.test/data-processing-operations=Hypotheek-BV=http://logboek-afnemer:4016=start",
		"https://logboek.belastingdienst.nl/data-processing-operations=Belastingdienst=http://logboek-bd:4016",
		"https://logboek.rvig.nl/data-processing-operations=RvIG=http://logboek-brp:4016",
		"https://logboek.gbo.overheid.nl/toestemming/data-processing-operations=GBO toestemming=http://logboek-toestemming:4016",
		"https://logboek.installatieregister.test/data-processing-operations=Installatie Register=http://logboek-ir:4016=start",
		"https://logboek.lvg.test/data-processing-operations=LVG=http://logboek-lvg:4016",
		"https://logboek.belastingdienst.nl/ldv-lezen-bd/data-processing-operations=BD leveringen=http://" + m.aliasOn(bdSource, "logboek-levering-bd") + ":4016=start",
		"https://logboek.rvig.nl/ldv-lezen-brp/data-processing-operations=BRP leveringen=http://" + m.aliasOn(brpSource, "logboek-levering-brp") + ":4016=start",
	}
	if on("dvtp") {
		ldvLogbookList = append(ldvLogbookList,
			"https://logboek.lvg.test/ldv-lezen-lvg/data-processing-operations=LVG leveringen=http://"+m.aliasOn(lvgSource, "logboek-levering-lvg")+":4016=start")
	}
	if on("eudi") {
		ldvLogbookList = append(ldvLogbookList[:1], append([]string{
			"https://logboek.gbo.overheid.nl/eudi-adapter/data-processing-operations=GBO EUDI-adapter=http://logboek-eudi-adapter:4016=start",
		}, ldvLogbookList[1:]...)...)
	}
	ldvLogbooks := strings.Join(ldvLogbookList, ",")

	devPortalBackend := m.dockerfile("dev-portal-backend", "..", "services/dev-portal-backend/Dockerfile").
		WithHttpEndpoint(aspire.HttpEndpointTargetPort(4007), aspire.HttpEndpointName("http")).
		WithHttpHealthCheck(aspire.HttpHealthCheckPath("/health")).
		WithEnvironment("OTEL_SERVICE_NAME", "dev-portal-backend").
		// Traces and the PDP's decision log, from the dashboard's telemetry API.
		WithEnvironment("TELEMETRY_API_URL", dashboardAPI).
		WithEnvironment("TELEMETRY_API_KEY", keys["AppHost:DashboardApiKey"]).
		WithEnvironment("CITIZENS_FILE", "/citizens/citizens.json").
		WithEnvironment("ORGANIZATIONS_FILE", "/organizations.json").
		WithEnvironment("LDV_LOGBOOKS", ldvLogbooks).
		// The register that describes the activity URIs in the chain view,
		// read once at start.
		WithEnvironment("LDV_ACTIVITY_REGISTER_PATH", "/registers/verwerkingsactiviteiten.json").
		WithBindMount(m.repo("registers"), "/registers", aspire.BindMountIsReadOnly(true)).
		WithEnvironment("LDV_READ_TOKEN", ldvReadToken).
		WithEnvironment("QTSP_URL", "http://qtsp-reference:4023").
		WithEnvironment("TEST_PID_OFFERS_URL", "http://eudi-credential-issuer:8081/offers").
		WithEnvironment("TEST_PID_PERSONS_FILE", "/test-pid-persons/personen.json").
		WithEnvironment("CREDENTIAL_ISSUER_STATUS_URL", "http://eudi-credential-issuer:8080").
		// The revocation and credential lifecycle blocks, and the lifecycle
		// block's test relying party. Off unless set: anyone who reaches
		// this backend could then revoke any credential of the issuer and
		// change its batch settings (http://eudi-credential-issuer:8081 and
		// http://test-relying-party:8081 on your own machine only).
		WithEnvironment("CREDENTIAL_ISSUER_INTERNAL_URL", m.config("Gbo:CredentialIssuerInternalUrl")).
		WithEnvironment("TEST_RP_INTERNAL_URL", m.config("Gbo:TestRpInternalUrl")).
		WithEnvironment("EUDI_OFFERS_URL", "http://eudi-adapter:4009/eudi-offers.json").
		WithEnvironment("FSC_GROUP_ID", "fsc-demo").
		WithEnvironment("POLICIES_DIR", "/policies").
		WithEnvironment("RULES_FILE", "/rules.json").
		WithEnvironment("ADL_DATABASE_URL", databaseURL("postgres", "adl_reader", ftvAdlReaderPassword, "postgres-ftv:5432/ftv_adl?sslmode=disable")).
		WithVolume("/var", aspire.VolumeName("gbo-dev-portal-var")).
		WithBindMount(m.repo("services/graphql-server/mockdata"), "/citizens", aspire.BindMountIsReadOnly(true)).
		WithBindMount(m.repo("services/brp-graphql-server/mockdata"), "/test-pid-persons", aspire.BindMountIsReadOnly(true)).
		WithBindMount(m.repo("services/dev-portal-backend/organizations.json"), "/organizations.json", aspire.BindMountIsReadOnly(true)).
		WithBindMount(m.repo("policies"), "/policies", aspire.BindMountIsReadOnly(true)).
		WithBindMount(m.repo("services/dev-portal-backend/rules.json"), "/rules.json", aspire.BindMountIsReadOnly(true)).
		WaitFor(openftvPdp).
		WaitForCompletion(postgresFtvInit)
	// Demo shortcut: it reads the delivery logbooks of all three sources, a
	// debugging tool that is not deployed.
	m.join("dev-portal-backend", devPortalBackend, bdSource, brpSource, lvgSource)

	// The FSC transaction logs it reads, per peer that runs, with that
	// peer's internal certificates. The directories exist once the peer's
	// bootstrap ran. The backend skips a peer that is not configured.
	for _, od := range [][2]string{{"edi", "edi-issuer"}, {"hv", "hypotheekverlener-mock"}, {"ir", "installatieregister"}, {"asip", "asip"}, {"bd", "belastingdienst-mock"}} {
		org, dir := od[0], od[1]
		if _, runs := m.resources[org+"-txlog-api"]; !runs {
			continue
		}
		mkdirAll(m.repo("fsc-infra/orgs/" + dir + "/pki/internal"))
		upper := strings.ToUpper(org)
		devPortalBackend.
			WithEnvironment("FSC_TXLOG_"+upper+"_URL", "https://"+org+"-txlog-api:9443").
			WithEnvironment("FSC_TXLOG_"+upper+"_CERT", "/certs/"+org+"/internal-cert.pem").
			WithEnvironment("FSC_TXLOG_"+upper+"_KEY", "/certs/"+org+"/internal-cert-key.pem").
			WithEnvironment("FSC_TXLOG_"+upper+"_CA", "/certs/"+org+"/intermediate_ca.pem").
			WithBindMount(m.repo("fsc-infra/orgs/"+dir+"/pki/internal"), "/certs/"+org, aspire.BindMountIsReadOnly(true))
	}

	// ── Consumers and the consent portal (dvtp) ──────────────────────────
	var consentPortalBackend, dienstverlenerBackend, irBackend aspire.ContainerResource
	if on("dvtp") {
		consentPortalBackend = goService("consent-portal-backend", "services/consent-portal-backend/Dockerfile", 4005, "", 0).
			WithEnvironment("BSNK_URL", "http://bsnk-mock:4003").
			WithEnvironment("CONSENT_URL", "http://consent-register:4002").
			WithEnvironment("DEV_PORTAL_BACKEND_URL", "http://dev-portal-backend:4007").
			WithEnvironment("CONSENT_SOURCES", "99999999900000000200@20260101").
			WithEnvironment("BSN_AUTHORISATION_LIST_MAX_AGE", "1h").
			WithEnvironment("SUBJECT_REF_KEY", subjectRefKey).
			WithEnvironment("SUBJECT_REF_KEY_VERSION", "1").
			WithEnvironment("LDV_LOGBOOK_URL", "http://logboek-toestemming:4016").
			WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
			WithEnvironment("LDV_BSNK_NEXT_LOGBOOK_ID", "https://github.com/ICTU/GBO-demo/tree/main/services/bsnk-mock").
			// A request to start a consent flow is checked against the
			// provider's registration in the DvTP admission register.
			WithEnvironment("ONBOARDING_REGISTER_URL", "http://dvtp-onboarding-register:4015").
			// Providers push their request (POST /par) to this listener,
			// published as the FSC service consent-authorization through
			// cr-inway. It trusts the Fsc-Authorization header the Inway
			// forwards.
			WithEnvironment("FSC_PORT", "4013").
			// How long a pushed request waits for the citizen (expires_in).
			WithEnvironment("PAR_REQUEST_LIFETIME", m.configOr("Gbo:ParRequestLifetime", "10m")).
			WithVolume("/data", aspire.VolumeName("gbo-ldv-outbox-consent-portal-backend")).
			WaitFor(dvtpOnboardingRegister).
			WaitFor(bsnkMock).
			WaitFor(consentRegister).
			WaitFor(logboeken["logboek-toestemming"])
		m.isolate("consent-portal-backend", consentPortalBackend, isolation{fsc: []string{crInway}})
		// The data sets the portal can describe to a citizen; a request for
		// any other is refused. Unset, the service uses its built-in default.
		if scopes := m.config("Gbo:ConsentKnownScopes"); scopes != "" {
			consentPortalBackend = consentPortalBackend.WithEnvironment("CONSENT_KNOWN_SCOPES", scopes)
		}

		// A consumer backend, calling its source through its own FSC Outway.
		// With a consent client, POST /api/consent/start pushes the request to
		// the consent portal over FSC (grant link /consent-authorization) and
		// /api/consent/complete exchanges the code. The redirect URI must
		// equal a return location registered for the peer in the onboarding
		// register.
		withConsentClient := func(c aspire.ContainerResource, peerID, redirectURI, outway string) aspire.ContainerResource {
			return c.WithEnvironment("CONSENT_CLIENT_ID", peerID).
				WithEnvironment("CONSENT_REDIRECT_URI", redirectURI).
				WithEnvironment("CONSENT_PORTAL_URL", publicURL(consentPortalPort)).
				WithEnvironment("CONSENT_AUTHORIZATION_URL", fmt.Sprintf("http://%s:8080/consent-authorization", outway))
		}
		consumer := func(name string, port int, outway, outwayPath, sector, logbook, nextLogbooks, queryKind string) aspire.ContainerResource {
			c := goService(name, "services/dienstverlener-backend/Dockerfile", port, "", 0).
				WithEnvironment("PORT", strconv.Itoa(port)).
				WithEnvironment("OUTWAY_URL", fmt.Sprintf("http://%s:8080", outway)).
				WithEnvironment("OUTWAY_PATH", outwayPath).
				WithEnvironment("ORG_SECTOR", sector).
				WithEnvironment("DEV_PORTAL_BACKEND_URL", "http://dev-portal-backend:4007").
				WithEnvironment("LDV_LOGBOOK_URL", fmt.Sprintf("http://%s:4016", logbook)).
				WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
				WithEnvironment("LDV_NEXT_LOGBOOK_IDS", nextLogbooks).
				WithVolume("/data", aspire.VolumeName("gbo-ldv-outbox-"+name)).
				WaitFor(logboeken[logbook])
			if queryKind != "" {
				c.WithEnvironment("QUERY_KIND", queryKind)
			}
			return afterFsc(c)
		}

		dienstverlenerBackend = withConsentClient(consumer("dienstverlener-backend", 4006, "hv-outway", "/bri/graphql", "hypotheekverlener",
			"logboek-afnemer", "bd=https://logboek.belastingdienst.nl/data-processing-operations", ""),
			"99999999900000000300", publicURL(dvMockPort)+"/return", "hv-outway")
		irBackend = withConsentClient(consumer("ir-backend", 4010, "ir-outway", "/lvg/graphql", "installatieregister",
			"logboek-ir", "lvg=https://logboek.lvg.test/data-processing-operations", "lvg"),
			"99999999900000001000", publicURL(keyperPort)+"/verzoek/terug", "ir-outway")
		if on("integrator") {
			consumer("integrator-backend", 4023, "int-outway", "/bri/graphql", "hypotheekverlener",
				"logboek-afnemer", "bd=https://logboek.belastingdienst.nl/data-processing-operations", "")
		}
	}

	// ── EUDI: source registry, onboarding, issuance (onboarding, eudi) ───
	// Says in the dashboard which EUDI parts were left out, and why.
	if len(eudiNotices) > 0 {
		m.executable("eudi-not-configured", "bash", m.repoRoot, "-c", `printf '%s\n' "$NOTICE" >&2; exit 1`).
			WithEnvironment("NOTICE", strings.Join(eudiNotices, "\n\n"))
	}

	// A host step: `go run .` in a Go module, skipped when its output exists.
	hostGoStep := func(name, module, skipWhenExists string, args ...any) aspire.ExecutableResource {
		if skipWhenExists != "" && fileExists(skipWhenExists) {
			return m.executable(name, "true", m.repoRoot)
		}
		return m.executableArgs(name, "go", m.repo("services/"+module), append([]any{"run", "."}, args...)...)
	}

	var sourceRegistryMigrations, eudiAdapter aspire.ContainerResource
	var issuerPublicURL aspire.ParameterResource
	var sourceRegistryReaderURL *aspire.ReferenceExpression
	var qtspIssuanceCertificates aspire.ExecutableResource

	if on("onboarding") {
		eudiPostgresPassword := m.generated("eudi-postgres-password")
		sourceRegistryPassword := m.generated("source-registry-password")
		sourceRegistryReaderPassword := m.generated("source-registry-reader-password")
		// Public HTTPS URL where the credential issuer reaches the EUDI adapter;
		// also the base of the attestation types, which the wallets resolve.
		eudiBriURL := b.AddParameter("eudi-bri-url").
			WithDescription("Public HTTPS URL where the credential issuer reaches the EUDI adapter, e.g. https://eudi-bri.example.org/")

		postgresEudi := m.postgres("postgres-eudi", "wallet", eudiPostgresPassword, "16-alpine", "gbo-postgres-eudi-data")
		sourceRegistryDb := m.database(postgresEudi, "source-registry-db", "source_registry")

		// The Source Registry's owner and reader roles, and the database's
		// owner. A run-once step for the same reason as postgres-ftv-init:
		// Aspire's creation script cannot create roles next to the database.
		// The script is the one the Helm chart runs as a Job.
		sourceRegistryBootstrap := m.container("source-registry-bootstrap", "postgres", "16-alpine").
			WithEnvironment("PGHOST", "postgres-eudi").
			WithEnvironment("PGPORT", "5432").
			WithEnvironment("PGUSER", "wallet").
			WithEnvironment("PGPASSWORD", eudiPostgresPassword).
			WithEnvironment("SOURCE_REGISTRY_PASSWORD", sourceRegistryPassword).
			WithEnvironment("SOURCE_REGISTRY_READER_PASSWORD", sourceRegistryReaderPassword).
			WithBindMount(m.repo("scripts/bootstrap-source-registry.sh"), "/scripts/bootstrap-source-registry.sh", aspire.BindMountIsReadOnly(true)).
			WithEntrypoint("sh").
			WithArgs([]string{"-c", "/scripts/bootstrap-source-registry.sh"}).
			WaitFor(sourceRegistryDb)

		sourceRegistryReaderURL = databaseURL("postgres", "source_registry_reader", sourceRegistryReaderPassword, "postgres-eudi:5432/source_registry")
		sourceRegistryURL := databaseURL("postgres", "source_registry", sourceRegistryPassword, "postgres-eudi:5432/source_registry")

		// The eudi-adapter image doubles as the CLI for migrations,
		// materialisation, reconciliation and exports.
		eudiAdapterCli := func(name string, args ...any) aspire.ContainerResource {
			return m.containerArgs(m.dockerfile(name, "..", "services/eudi-adapter/Dockerfile"), args...).
				WithEnvironment("SOURCE_REGISTRY_SCHEMA", "source_registry")
		}

		sourceRegistryMigrations = eudiAdapterCli("source-registry-migrations", "./eudi-adapter", "migrate-source-registry").
			WithEnvironment("SOURCE_REGISTRY_DATABASE_URL", sourceRegistryURL).
			WithEnvironment("SOURCE_REGISTRY_READER_ROLE", "source_registry_reader").
			WaitForCompletion(sourceRegistryBootstrap)

		// Development leaves for the three demo sources, issued on the host by
		// the pre-provisioned development CAs.
		var provisionSteps []aspire.ExecutableResource
		for _, s := range [][4]string{
			{"belastingdienst", "99999999900000000200", "Belastingdienst", "assets/issuer-logos/belastingdienst.svg"},
			{"rvig", "99999999900000000200", "RvIG", "assets/issuer-logos/rvig.svg"},
			{"demo-unsecured", "99999999900000000900", "Demo unsecured source", "assets/issuer-logos/belastingdienst.svg"},
		} {
			id, oin, sourceName, logo := s[0], s[1], s[2], s[3]
			provisionSteps = append(provisionSteps, hostGoStep("provision-"+id+"-certificates", "eudi-adapter", "",
				"provision-development-certificates",
				"--source-id="+id, "--source-oin="+oin, "--source-name="+sourceName,
				"--source-description=", "--source-logo="+m.repo(logo),
				"--secrets-dir="+secretsDir, "--public-certificates-dir="+publicCertificatesDir))
		}

		// Publishes, transports through FSC, verifies and activates the source
		// metadata.
		sourceReconciler := eudiAdapterCli("source-reconciler",
			"./eudi-adapter", "reconcile-sources", "--once",
			"--manager-url=https://edi-manager:9443",
			"--manager-ca=/fsc-certs/intermediate_ca.pem",
			"--manager-cert=/fsc-certs/internal-cert.pem",
			"--manager-key=/fsc-certs/internal-cert-key.pem",
			"--consumer-peer-id=99999999900000000100",
			"--outway-url=http://edi-outway:8080",
			"--schema=/config/schemas/gbo-source-metadata-v1.schema.json",
			aspire.RefExpr("--type-metadata-base-url=%v", eudiBriURL),
			"--storage-backend=postgres",
			"--certificate-store=public-filesystem",
			"--database-schema=source_registry",
			"--secrets-dir=/public-certificates",
			"--sources-dir=/config/sources",
			"--metadata-dir=/config/source-metadata",
			"--auto-promote").
			WithEnvironment("SOURCE_REGISTRY_DATABASE_URL", sourceRegistryURL).
			WithBindMount(m.repo("schemas"), "/config/schemas", aspire.BindMountIsReadOnly(true)).
			WithBindMount(m.repo("sources"), "/config/sources", aspire.BindMountIsReadOnly(true)).
			WithBindMount(m.repo("source-metadata"), "/config/source-metadata", aspire.BindMountIsReadOnly(true)).
			WithBindMount(m.repo("fsc-infra/orgs/edi-issuer/pki/internal"), "/fsc-certs", aspire.BindMountIsReadOnly(true)).
			WithBindMount(publicCertificatesDir, "/public-certificates", aspire.BindMountIsReadOnly(true)).
			WaitForCompletion(sourceRegistryMigrations).
			WaitFor(graphqlServer).
			WaitFor(brpGraphqlServer).
			WaitFor(unsecuredGraphqlServer)
		afterFsc(sourceReconciler)
		for _, step := range provisionSteps {
			sourceReconciler.WaitForCompletion(step)
		}

		// Issuer, status-list and internal callback TLS certificates of the
		// reference QTSP, for the credential issuer and the QTSP itself.
		if on("eudi") || on("asi") {
			qtspIssuanceCertificates = hostGoStep("provision-qtsp-issuance-certificates", "eudi-adapter", "",
				"provision-qtsp-issuance-certificates",
				"--qtsp-oin=99999999900000001300", "--qtsp-name=GBO demo test QTSP",
				"--secrets-dir="+secretsDir, "--tls-host=qtsp-reference")
		}

		if on("eudi") {
			eudiAdapter = goService("eudi-adapter", "services/eudi-adapter/Dockerfile", 4009, "", 9409).
				WithEnvironment("FSC_OUTWAY_URL", "http://edi-outway:8080").
				WithEnvironment("SOURCE_REGISTRY_DATABASE_URL", sourceRegistryReaderURL).
				WithEnvironment("SOURCE_REGISTRY_SCHEMA", "source_registry").
				WithEnvironment("SOURCE_REGISTRY_REFRESH_INTERVAL", "2s").
				WithEnvironment("LDV_LOGBOOK_URL", "http://logboek-eudi-adapter:4016").
				WithEnvironment("LDV_WRITE_TOKEN", ldvWriteToken).
				WithEnvironment("LDV_SUBJECT_PSEUDONYM_KEY", pseudonymKeyGbo).
				WithEnvironment("LDV_NEXT_LOGBOOK_IDS", "belastingdienst=https://logboek.belastingdienst.nl/data-processing-operations,rvig=https://logboek.rvig.nl/data-processing-operations").
				WithVolume("/data", aspire.VolumeName("gbo-ldv-outbox-eudi-adapter")).
				WaitForCompletion(sourceReconciler).
				WaitFor(logboeken["logboek-eudi-adapter"])
		}

		if issuerOn {
			// The credential issuer of every wallet, its trust host and the
			// test PID source.
			issuerPublicURL = b.AddParameter("issuer-public-url").
				WithDescription("Public HTTPS URL of the credential issuer, which the wallet reaches, e.g. https://eudi-issuer.example.org")
			trustPublicURL := b.AddParameter("eudi-trust-public-url").
				WithDescription("Public HTTPS URL of the trust host: registration certificates, status and trust lists, e.g. https://eudi-trust.example.org")
			credentialIssuerDbPassword := m.generated("credential-issuer-db-password")
			credentialIssuerDb := m.database(postgresEudi, "credential-issuer-db", "credential_issuer")

			// Its role and the database's owner (see source-registry-bootstrap).
			credentialIssuerDbBootstrap := m.container("credential-issuer-db-bootstrap", "postgres", "16-alpine").
				WithEnvironment("PGHOST", "postgres-eudi").
				WithEnvironment("PGPORT", "5432").
				WithEnvironment("PGUSER", "wallet").
				WithEnvironment("PGPASSWORD", eudiPostgresPassword).
				WithEnvironment("CREDENTIAL_ISSUER_DB_PASSWORD", credentialIssuerDbPassword).
				WithBindMount(m.repo("scripts/bootstrap-credential-issuer.sh"), "/scripts/bootstrap-credential-issuer.sh", aspire.BindMountIsReadOnly(true)).
				WithEntrypoint("sh").
				WithArgs([]string{"-c", "/scripts/bootstrap-credential-issuer.sh"}).
				WaitFor(credentialIssuerDb)
			issuerDbURL := databaseURL("postgres", "credential_issuer", credentialIssuerDbPassword, "postgres-eudi:5432/credential_issuer")
			credentialIssuerMigrations := m.dockerfile("credential-issuer-migrations", "..", "services/eudi-credential-issuer/Dockerfile").
				WithArgs([]string{"./eudi-credential-issuer", "migrate"}).
				WithEnvironment("ISSUER_DATABASE_URL", issuerDbURL).
				WaitForCompletion(credentialIssuerDbBootstrap)
			credentialIssuerMaterialize := eudiAdapterCli("credential-issuer-materialize",
				"./eudi-adapter", "materialize-credential-issuer",
				"--database-schema=source_registry", "--secrets-dir=/source-certificates",
				"--wallet-roots-dir=/wallet-roots", "--output-dir=/runtime-issuer", "--owner=1000").
				WithEnvironment("SOURCE_REGISTRY_DATABASE_URL", sourceRegistryReaderURL).
				WithEnvironment("EUDI_BRI_URL", eudiBriURL).
				// The key attestation levels every wallet must assert.
				WithEnvironment("ISSUER_EUDI_KEY_STORAGE", m.configOr("Gbo:IssuerEudiKeyStorage", "iso_18045_high")).
				WithEnvironment("ISSUER_EUDI_USER_AUTHENTICATION", m.configOr("Gbo:IssuerEudiUserAuthentication", "iso_18045_high")).
				WithEnvironment("ISSUER_EUDI_PID_TRUSTED_AUTHORITIES", m.config("Gbo:IssuerEudiPidTrustedAuthorities")).
				// The NL Wallet's universal link on the nl profile, without a path per flow.
				WithEnvironment("ISSUER_NL_UNIVERSAL_LINK_BASE", m.configOr("Gbo:IssuerNlUniversalLinkBase", "https://app.preproductie.wallet.edi.bzk.nl/deeplink")).
				WithEnvironment("TEST_PID_SOURCE_URL", "http://test-pid-source:8080/attestations").
				// The test PID is also an mdoc only behind an https issuer URL.
				WithEnvironment("ISSUER_PUBLIC_URL", issuerPublicURL).
				WithEnvironment("EUDI_TRUST_PUBLIC_URL", trustPublicURL).
				WithEnvironment("GBO_PID_TRUST_LIST_URL", m.config("Gbo:PidTrustListUrl")).
				WithEnvironment("GBO_LOTE_SIGNER_ROOT_FILE", "/lote-root/lote-ca-cert.pem").
				WithBindMount(secretsDir, "/source-certificates", aspire.BindMountIsReadOnly(true)).
				// The public CA certificates, over the directory that holds the CA keys.
				WithBindMount(filepath.Join(publicCertificatesDir, "development-ca"), "/source-certificates/development-ca", aspire.BindMountIsReadOnly(true)).
				WithBindMount(walletRootsDir, "/wallet-roots", aspire.BindMountIsReadOnly(true)).
				WithBindMount(filepath.Join(publicCertificatesDir, "development-ca"), "/lote-root", aspire.BindMountIsReadOnly(true)).
				WithBindMount(m.configOr("Gbo:PidTrustAnchorsFile", m.repo("services/eudi-adapter/config/pid-issuer-anchors.txt")), "/pid-trust-anchors.txt", aspire.BindMountIsReadOnly(true)).
				WithVolume("/runtime-issuer", aspire.VolumeName("gbo-credential-issuer-runtime")).
				WaitForCompletion(sourceReconciler).
				WaitForCompletion(qtspIssuanceCertificates)

			goServiceHealth("/healthz", "test-pid-source", "Dockerfile", 8080, "../services/test-pid-source", 0).
				WithEnvironment("PERSONS_FILE", "/persons/personen.json").
				WithBindMount(m.repo("services/brp-graphql-server/mockdata/personen.json"), "/persons/personen.json", aspire.BindMountIsReadOnly(true))

			m.dockerfile("eudi-credential-issuer", "..", "services/eudi-credential-issuer/Dockerfile").
				WithHttpEndpoint(aspire.HttpEndpointPort(9429), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
				WithHttpEndpoint(aspire.HttpEndpointPort(9431), aspire.HttpEndpointTargetPort(8081), aspire.HttpEndpointName("internal"), aspire.HttpEndpointIsProxied(false)).
				WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz")).
				WithEnvironment("ISSUER_PUBLIC_URL", issuerPublicURL).
				WithEnvironment("ISSUER_CONFIG_FILE", "/config/issuer.json").
				WithEnvironment("ISSUER_DATABASE_URL", issuerDbURL).
				WithEnvironment("ISSUER_LISTEN_ADDR", ":8080").
				WithEnvironment("ISSUER_INTERNAL_ADDR", ":8081").
				// An empty Gbo:IssuerLoginServer turns the authorization code flow off.
				WithEnvironment("ISSUER_LOGIN_SERVER", m.configUnsetOr("Gbo:IssuerLoginServer", asiAuthorizationServerURL)).
				WithEnvironment("ISSUER_LOGIN_URL_MAP", asiAuthorizationServerURL+"=http://asi-authorization-server:4021").
				// The status list of the test register of business-wallet-demo.
				// .test names never resolve.
				WithEnvironment("ISSUER_STATUS_URL_MAP", m.configUnsetOr("Gbo:IssuerStatusUrlMap", "https://kvk.test=http://business-wallet-demo:8080")).
				WithVolume("/config", aspire.VolumeName("gbo-credential-issuer-runtime"), aspire.VolumeIsReadOnly(true)).
				WithBindMount(m.repo("services/brp-graphql-server/mockdata"), "/test-pid-persons", aspire.BindMountIsReadOnly(true)).
				WaitForCompletion(credentialIssuerMigrations).
				WaitForCompletion(credentialIssuerMaterialize)

			m.container("trust-host", "nginx", "1.27-alpine").
				WithHttpEndpoint(aspire.HttpEndpointPort(9430), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
				WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz")).
				WithBindMount(m.repo("trust-host/nginx.conf"), "/etc/nginx/conf.d/default.conf", aspire.BindMountIsReadOnly(true)).
				WithBindMount(m.repo("trust-host/pages"), "/usr/share/trust-pages", aspire.BindMountIsReadOnly(true)).
				WithBindMount(trustPublishDir, "/usr/share/trust", aspire.BindMountIsReadOnly(true))

			// Test relying party of the developer portal: two
			// fictional relying parties that ask a wallet for an attestation
			// of the issuer. It starts once
			// `aspire/scripts/provision.sh test-relying-parties` wrote its
			// configuration. The wallet reaches the public port (9433) at
			// TEST_RP_PUBLIC_URL through the tunnel; the internal port has no
			// authentication and is not published.
			testRPDir := filepath.Join(secretsDir, "test-relying-party")
			if fileExists(filepath.Join(testRPDir, "config.json")) {
				// Copies the provisioned files for the service's user (1000); on
				// Aspire's network, see eudi-wallet-verifier-runtime.
				testRPRuntime := m.dockerfile("test-relying-party-runtime", "..", "services/eudi-adapter/Dockerfile").
					WithArgs([]string{"./eudi-adapter", "project-runtime", "--from=/provisioned", "--to=/runtime", "--owner=1000"}).
					WithBindMount(testRPDir, "/provisioned", aspire.BindMountIsReadOnly(true)).
					WithVolume("/runtime", aspire.VolumeName("gbo-test-relying-party-runtime"))
				m.dockerfile("test-relying-party", "..", "services/test-relying-party/Dockerfile").
					WithHttpEndpoint(aspire.HttpEndpointPort(9433), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
					WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz")).
					WithEnvironment("RP_CONFIG_FILE", "/config/config.json").
					// Status lists under the issuer's public URL are read
					// from the issuer next to it, not through the tunnel.
					WithEnvironment("RP_STATUS_URL_MAP", aspire.RefExpr("%v=http://eudi-credential-issuer:8080", issuerPublicURL)).
					WithVolume("/config", aspire.VolumeName("gbo-test-relying-party-runtime"), aspire.VolumeIsReadOnly(true)).
					WaitForCompletion(testRPRuntime)
			}

			// The business wallet demo: a page where a test company gets its
			// VAT number, with the test register that issues the EBWOIDs and
			// walt.id's wallet in the same container. The wallet gets its
			// Wallet Instance Attestation from the EU test service
			// (wallet-provider.eudiw.dev), to which it sends a public key.
			if on("business-wallet") {
				// Copies the register's files for the service's user (1000).
				businessWalletRuntime := m.dockerfile("business-wallet-runtime", "..", "services/eudi-adapter/Dockerfile").
					WithArgs([]string{"./eudi-adapter", "project-runtime", "--from=/provisioned", "--to=/runtime", "--owner=1000"}).
					WithBindMount(businessWalletDir, "/provisioned", aspire.BindMountIsReadOnly(true)).
					WithVolume("/runtime", aspire.VolumeName("gbo-business-wallet-runtime"))
				businessWallet := m.dockerfile("business-wallet-demo", "..", "services/business-wallet-demo/Dockerfile").
					WithHttpEndpoint(aspire.HttpEndpointPort(9434), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
					WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz")).
					WithEnvironment("ISSUER_PUBLIC_URL", issuerPublicURL).
					// Where an issuer-public-url on localhost is.
					WithEnvironment("EBW_ISSUER_ADDR", "eudi-credential-issuer:8080").
					WithEnvironment("EBW_ADAPTER_URL", "http://eudi-adapter:4009").
					WithEnvironment("EBW_REGISTER_DIR", "/register").
					WithEnvironment("EBW_READER_ROOTS", "/development-ca/reader-ca-cert.pem").
					// Public roots only.
					WithBindMount(filepath.Join(publicCertificatesDir, "development-ca"), "/development-ca", aspire.BindMountIsReadOnly(true)).
					WithVolume("/register", aspire.VolumeName("gbo-business-wallet-runtime"), aspire.VolumeIsReadOnly(true)).
					WaitForCompletion(businessWalletRuntime).
					WaitFor(eudiAdapter)

				// Registered delivery to a company (services/qerds-demo): a
				// test authority sends a formal message over two access points
				// of the European Commission's Domibus to a mailbox next to the
				// business wallet. A separate test tool: nothing in the GBO
				// chain calls it. The access points keep the default password
				// of their administration and the mailbox has no login, so they
				// publish no port and answer only on a network of their own. A
				// published compose file has no such network: it leaves them out.
				if on("qerds") && m.runMode {
					accessPoint := func(name string, args ...string) aspire.ContainerResource {
						return m.container(name, "code.europa.eu:4567/edelivery/docker/domibus-tomcat10", "5.2.2.1-JEE10").
							WithImageSHA256("9f729e2bb5564ad77b8484a22e2c3316cc47e0dee3e58dfb930cdee532d0bc9b").
							WithEntrypoint("bash").
							WithArgs(args).
							WithBindMount(m.repo("services/qerds-demo/access-point"), "/access-point", aspire.BindMountIsReadOnly(true)).
							WithVolume("/keys", aspire.VolumeName("gbo-qerds-keys"))
					}
					keys := accessPoint("qerds-keys", "/access-point/keys.sh").
						WithContainerRuntimeArgs([]string{"--user", "0"})
					party := func(name, directory, alias string) aspire.ContainerResource {
						return m.join(name, accessPoint(name, "/access-point/start.sh", directory, alias), qerdsTest).
							WithEnvironment("QERDS_LISTEN_HOST", m.aliasOn(qerdsTest, name)).
							WaitForCompletion(keys)
					}
					party("qerds-authority-access-point", "authority", "authority")
					party("qerds-company-access-point", "company", "company")
					// Says it is the authority, with a key the company side does
					// not know. Start it from the dashboard.
					party("qerds-impostor-access-point", "impostor", "authority").
						WithExplicitStart()

					accessPointURL := func(name string) string { return "http://" + m.aliasOn(qerdsTest, name) + ":8080" }
					m.join("qerds-sender", m.dockerfile("qerds-sender", "../services/qerds-demo", ""), qerdsTest).
						WithArgs([]string{"./qerds-demo", "sender"}).
						WithHttpEndpoint(aspire.HttpEndpointPort(9435), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
						// Healthy once its access point runs, which takes minutes.
						WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz")).
						WithEnvironment("QERDS_AUTHORITY_URL", accessPointURL("qerds-authority-access-point")).
						WithEnvironment("QERDS_IMPOSTOR_URL", accessPointURL("qerds-impostor-access-point")).
						WithVolume("/data", aspire.VolumeName("gbo-qerds-sent"))
					m.join("qerds-mailbox", m.dockerfile("qerds-mailbox", "../services/qerds-demo", ""), qerdsTest).
						WithArgs([]string{"./qerds-demo", "mailbox"}).
						WithEnvironment("QERDS_LISTEN_ADDR", m.aliasOn(qerdsTest, "qerds-mailbox")+":8080").
						WithEnvironment("QERDS_COMPANY_URL", accessPointURL("qerds-company-access-point")).
						WithVolume("/data", aspire.VolumeName("gbo-qerds-mailbox"))
					m.join("business-wallet-demo", businessWallet, qerdsTest).
						WithEnvironment("EBW_MAILBOX_URL", accessPointURL("qerds-mailbox"))
				}
			}
		}
	}

	// ── ASI route: ASIP, authorization server, discovery, QTSP (asi) ─────
	if on("asi") {
		asiProviderURL := m.configOr("Gbo:AsiProviderPublicUrl", publicURL(9424))
		qtspURL := m.configOr("Gbo:QtspPublicUrl", publicURL(9427))

		// The development seal certificate of the ASIP mock and the test QTSP
		// certificate, issued on the host when missing.
		sealCertificate := hostGoStep("provision-asip-seal-certificate", "asi-provider",
			filepath.Join(secretsDir, "asi-provider/seal-cert.pem"),
			"provision-seal-certificate",
			"--ca-key="+filepath.Join(developmentCaDir, "issuer-ca-key.pem"),
			"--ca-cert="+filepath.Join(developmentCaDir, "issuer-ca-cert.pem"),
			"--out-dir="+filepath.Join(secretsDir, "asi-provider"))
		qtspCertificate := hostGoStep("provision-asip-qtsp-certificate", "asi-authorization-server",
			filepath.Join(secretsDir, "asi-qtsp/qtsp-cert.pem"),
			"provision-qtsp-certificate",
			"--ca-key="+filepath.Join(developmentCaDir, "reader-ca-key.pem"),
			"--ca-cert="+filepath.Join(developmentCaDir, "reader-ca-cert.pem"),
			"--out-dir="+filepath.Join(secretsDir, "asi-qtsp"))
		for _, dir := range []string{"asi-authorization-server-eudi-wallet", "qtsp-reference"} {
			mkdirAll(filepath.Join(secretsDir, dir))
		}

		// The issuer's own identifiers, so under its public URL, also when the
		// issuer runs elsewhere (asi without eudi).
		const issuanceResources = "%v/belastingdienst/eudi=NTRNL-99990200=Belastingdienst,%v/rvig/eudi=NTRNL-99990300=RvIG,%v/demo-unsecured/eudi=NTRNL-99990900=Demo unsecured source"
		var asiIssuanceResources any = strings.ReplaceAll(issuanceResources, "%v",
			m.configOr("Parameters:issuer-public-url", "http://localhost:9429"))
		if issuerPublicURL != nil {
			asiIssuanceResources = aspire.RefExpr(issuanceResources, issuerPublicURL, issuerPublicURL, issuerPublicURL)
		}
		if configured := m.config("Gbo:AsiIssuanceResources"); configured != "" {
			asiIssuanceResources = configured
		}
		asiAuthorizationServer := m.dockerfile("asi-authorization-server", "../services/asi-authorization-server", "").
			WithHttpEndpoint(aspire.HttpEndpointPort(9425), aspire.HttpEndpointTargetPort(4021), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
			WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz")).
			WithEnvironment("AZSP_ISSUER", asiAuthorizationServerURL).
			WithEnvironment("AZSP_RESOURCES", asiProviderURL+"/brp/authsrc-api=Basisregistratie Personen (mock)").
			WithEnvironment("AZSP_ISSUANCE_RESOURCES", asiIssuanceResources).
			WithEnvironment("AZSP_TRUST_ANCHORS_FILE", "/trust/reader-ca-cert.pem").
			WithEnvironment("AZSP_ENTITLEMENT_RECHECK_INTERVAL", "1h").
			WithEnvironment("AZSP_REQUIRE_AUTHORIZATION_DETAILS", m.configOr("Gbo:AsiRequireAuthorizationDetails", "false")).
			// The NL Wallet and the EUDI wallets log in through the same
			// verifier, eudi-wallet-verifier: its internal API, its wallet API
			// for the session status, and the API key that
			// `provision.sh asi-eudi-wallet-verifier` writes to a directory of
			// its own (not the verifier's configuration, which holds its
			// private keys). Without the key no wallet is offered.
			WithEnvironment("AZSP_WALLET_VERIFIER_URL", "http://eudi-wallet-verifier:8002").
			WithEnvironment("AZSP_WALLET_VERIFIER_STATUS_URL", "http://eudi-wallet-verifier:8001").
			WithEnvironment("AZSP_WALLET_VERIFIER_API_KEY_FILE", "/eudi-wallet-verifier/api-key").
			WithBindMount(filepath.Join(developmentCaDir, "reader-ca-cert.pem"), "/trust/reader-ca-cert.pem", aspire.BindMountIsReadOnly(true)).
			WithBindMount(filepath.Join(secretsDir, "asi-authorization-server-eudi-wallet"), "/eudi-wallet-verifier", aspire.BindMountIsReadOnly(true))

		asiProvider := goServiceHealth("/healthz", "asi-provider", "services/asi-provider/Dockerfile", 4020, "", 9424).
			WithEnvironment("ASIP_PUBLIC_URL", asiProviderURL).
			WithEnvironment("ASIP_AUTHORIZATION_SERVER", asiAuthorizationServerURL).
			WithEnvironment("ASIP_AUTHORIZATION_SERVER_INTERNAL_URL", "http://asi-authorization-server:4021").
			WithEnvironment("ASIP_OUTWAY_URL", "http://asip-outway:8080").
			WithEnvironment("ASIP_SOURCE_REGISTRY_DATABASE_URL", sourceRegistryReaderURL).
			WithEnvironment("ASIP_SEAL_KEY_FILE", "/seal/seal-key.pem").
			WithEnvironment("ASIP_SEAL_CERT_FILE", "/seal/seal-cert.pem").
			WithBindMount(filepath.Join(secretsDir, "asi-provider"), "/seal", aspire.BindMountIsReadOnly(true)).
			WaitForCompletion(sealCertificate).
			WaitForCompletion(sourceRegistryMigrations).
			WaitFor(asiAuthorizationServer)
		afterFsc(asiProvider)

		asiDiscovery := m.dockerfile("asi-discovery-stub", "../services/asi-discovery-stub", "").
			WithHttpEndpoint(aspire.HttpEndpointPort(9426), aspire.HttpEndpointTargetPort(4022), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
			WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz")).
			WithEnvironment("DIP_SOURCES", "http://asi-provider:4020/brp/dataservices").
			WaitFor(asiProvider)

		m.dockerfile("qtsp-reference", "../services/qtsp-reference", "").
			WithHttpEndpoint(aspire.HttpEndpointPort(9427), aspire.HttpEndpointTargetPort(4023), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
			WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz")).
			WithEnvironment("QTSP_PUBLIC_URL", qtspURL).
			WithEnvironment("QTSP_DIP_URL", "http://asi-discovery-stub:4022").
			WithEnvironment("QTSP_URL_MAP", asiProviderURL+"=http://asi-provider:4020,"+asiAuthorizationServerURL+"=http://asi-authorization-server:4021").
			WithEnvironment("QTSP_KEY_FILE", "/qtsp/qtsp-key.pem").
			WithEnvironment("QTSP_CERT_FILE", "/qtsp/qtsp-cert.pem").
			WithEnvironment("QTSP_SEAL_TRUST_ANCHORS", "/anchors/issuer-ca-cert.pem").
			// Wallet login (usecase qtsp-login) on eudi-wallet-verifier, with
			// the authorization server's API key, a demo shortcut. Without the
			// key no wallet login is offered.
			WithEnvironment("QTSP_WALLET_VERIFIER_URL", "http://eudi-wallet-verifier:8002").
			WithEnvironment("QTSP_WALLET_VERIFIER_STATUS_URL", "http://eudi-wallet-verifier:8001").
			WithEnvironment("QTSP_WALLET_VERIFIER_API_KEY_FILE", "/eudi-wallet-verifier/api-key").
			// After an accepted ASI result the QTSP makes a pre-authorized
			// offer at the credential issuer: one QR for every wallet. The
			// issuer fetches the statement from the callback over pinned
			// internal TLS.
			WithEnvironment("QTSP_ISSUANCE_ADDR", ":4443").
			WithEnvironment("QTSP_ISSUANCE_TLS_KEY_FILE", "/issuance/tls-key.der.b64").
			WithEnvironment("QTSP_ISSUANCE_TLS_CERT_FILE", "/issuance/tls-cert.der.b64").
			WithEnvironment("QTSP_ISSUANCE_CALLBACK_PATH_FILE", "/issuance/callback-path").
			// An empty Gbo:QtspIssuerOffersUrl turns the wallet action off.
			WithEnvironment("QTSP_ISSUER_OFFERS_URL", m.configUnsetOr("Gbo:QtspIssuerOffersUrl", "http://eudi-credential-issuer:8081/offers")).
			WithEnvironment("QTSP_ISSUER_PROFILE", m.configOr("Gbo:QtspIssuerProfile", "eudi")).
			WithBindMount(filepath.Join(secretsDir, "asi-qtsp"), "/qtsp", aspire.BindMountIsReadOnly(true)).
			WithBindMount(filepath.Join(developmentCaDir, "issuer-ca-cert.pem"), "/anchors/issuer-ca-cert.pem", aspire.BindMountIsReadOnly(true)).
			WithBindMount(filepath.Join(secretsDir, "asi-authorization-server-eudi-wallet"), "/eudi-wallet-verifier", aspire.BindMountIsReadOnly(true)).
			WithBindMount(filepath.Join(secretsDir, "qtsp-reference"), "/issuance", aspire.BindMountIsReadOnly(true)).
			WaitForCompletion(qtspCertificate).
			WaitForCompletion(qtspIssuanceCertificates).
			WaitFor(asiDiscovery)

		// The wallet verifier of the authorization server and the reference
		// QTSP, for the NL Wallet and the EUDI wallets, runs once it is
		// provisioned (README, ASI section); without it they offer DigiD
		// (mock) only.
		eudiWalletVerifierDir := filepath.Join(secretsDir, "asi-eudi-wallet-verifier")
		if fileExists(filepath.Join(eudiWalletVerifierDir, "config.json")) {
			// Copies the provisioned files for the verifier's user (1000). It
			// needs no network, but Aspire attaches every container to its own,
			// which Docker refuses for a container with --network none.
			verifierRuntime := m.dockerfile("eudi-wallet-verifier-runtime", "..", "services/eudi-adapter/Dockerfile").
				WithArgs([]string{"./eudi-adapter", "project-runtime", "--from=/provisioned", "--to=/runtime", "--owner=1000"}).
				WithBindMount(eudiWalletVerifierDir, "/provisioned", aspire.BindMountIsReadOnly(true)).
				WithVolume("/runtime", aspire.VolumeName("gbo-eudi-wallet-verifier-runtime"))
			m.dockerfile("eudi-wallet-verifier", "..", "services/eudi-wallet-verifier/Dockerfile").
				WithHttpEndpoint(aspire.HttpEndpointPort(9432), aspire.HttpEndpointTargetPort(8001), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
				WithEnvironment("EUDI_WALLET_VERIFIER_CONFIG", "/config/config.json").
				WithVolume("/config", aspire.VolumeName("gbo-eudi-wallet-verifier-runtime"), aspire.VolumeIsReadOnly(true)).
				WaitForCompletion(verifierRuntime)
		}
	}

	// ── OpenFTV Manager owning policy distribution (manager) ─────────────
	if on("manager") {
		keycloakAdminPassword := m.generated("keycloak-admin-password")
		auditorPassword := m.generated("ftv-manager-auditor-password")
		deployPassword := m.generated("ftv-manager-deploy-password")
		oidcAuthority := m.configOr("Gbo:FtvOidcAuthority", publicURL(9284)+"/realms/gbo")
		managerURL := m.configOr("Gbo:FtvManagerUrl", publicURL(9280))

		keycloak := m.container("keycloak", "quay.io/keycloak/keycloak", "26.8.4").
			WithImageSHA256("d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165").
			WithHttpEndpoint(aspire.HttpEndpointPort(9284), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
			WithHttpHealthCheck(aspire.HttpHealthCheckPath("/realms/gbo")).
			WithArgs([]string{"start-dev", "--import-realm", "--http-port=8080"}).
			WithEnvironment("KC_BOOTSTRAP_ADMIN_USERNAME", "admin").
			WithEnvironment("KC_BOOTSTRAP_ADMIN_PASSWORD", keycloakAdminPassword).
			WithEnvironment("FTV_MANAGER_AUDITOR_PASSWORD", auditorPassword).
			WithEnvironment("FTV_MANAGER_DEPLOY_PASSWORD", deployPassword).
			// A fixed frontend URL: the browser-facing authority without the
			// realm path. Every token carries the issuer under it, whichever
			// URL the client used, and the Manager accepts only that issuer
			// (MANAGER_OIDC_ISSUER). Behind a TLS-terminating proxy the login
			// form posts to this https URL too, so no X-Forwarded-* headers.
			WithEnvironment("KC_HOSTNAME", strings.TrimSuffix(oidcAuthority, "/realms/gbo")).
			WithEnvironment("KC_HTTP_ENABLED", "true").
			WithBindMount(m.repo("services/openftv-manager-ui/keycloak/realm-gbo.json"), "/opt/keycloak/data/import/realm-gbo.json", aspire.BindMountIsReadOnly(true))

		// The OpenFTV version must match the PDP's OPENFTV_REF; CI checks it.
		openftvManager := m.container("openftv-manager", "registry.gitlab.com/digilab.overheid.nl/ecosystem/ftv/open-ftv/manager", "v0.1.0").
			WithHttpEndpoint(aspire.HttpEndpointPort(9280), aspire.HttpEndpointTargetPort(8443), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
			WithHttpEndpoint(aspire.HttpEndpointPort(9281), aspire.HttpEndpointTargetPort(9443), aspire.HttpEndpointName("internal"), aspire.HttpEndpointIsProxied(false)).
			WithHttpEndpoint(aspire.HttpEndpointPort(9282), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("health"), aspire.HttpEndpointIsProxied(false)).
			WithHttpHealthCheck(aspire.HttpHealthCheckPath("/healthz"), aspire.HttpHealthCheckEndpointName("health")).
			WithEnvironment("MANAGER_DATABASE_URL", databaseURL("postgres", "ftv", ftvPostgresPassword, "postgres-ftv:5432/ftv_manager?sslmode=disable")).
			WithEnvironment("MANAGER_POLICIES_STORE", "/authz").
			WithEnvironment("MANAGER_POLICIES_STORE_RECURSE", "true").
			WithEnvironment("MANAGER_AUTHORIZATION_AUTHENTICATE", "true").
			WithEnvironment("MANAGER_AUTHORIZATION_FAIL_CLOSED_ON_EMPTY", "true").
			WithEnvironment("MANAGER_TAGS_PATH", "/tags").
			WithEnvironment("MANAGER_BUNDLE_CONFIGS", "/bundles").
			WithEnvironment("MANAGER_INTERNAL_PORT", "9443").
			WithEnvironment("MANAGER_LOG_LEVEL", "info").
			WithEnvironment("MANAGER_OIDC_ISSUER", oidcAuthority).
			WithEnvironment("MANAGER_OIDC_JWKS_URL", "http://keycloak:8080/realms/gbo/protocol/openid-connect/certs").
			WithEnvironment("MANAGER_OIDC_AUDIENCE", "openftv-manager-api").
			WithEnvironment("MANAGER_OIDC_ROLES_CLAIM", "roles").
			WithEnvironment("MANAGER_ADL_PG_URL", databaseURL("postgres", "ftv", ftvPostgresPassword, "postgres-ftv:5432/ftv_adl?sslmode=disable")).
			WithBindMount(m.repo("services/openftv-manager/authz"), "/authz", aspire.BindMountIsReadOnly(true)).
			WithBindMount(m.repo("services/openftv-manager/bundles"), "/bundles", aspire.BindMountIsReadOnly(true)).
			WithBindMount(m.repo("services/openftv-manager/tags"), "/tags", aspire.BindMountIsReadOnly(true)).
			WaitFor(ftvManagerDb).
			WaitForCompletion(postgresFtvInit).
			WaitFor(keycloak)

		m.container("openftv-manager-ui", "registry.gitlab.com/digilab.overheid.nl/ecosystem/ftv/open-ftv/management-interface", "v0.1.0").
			WithHttpEndpoint(aspire.HttpEndpointPort(9283), aspire.HttpEndpointTargetPort(8080), aspire.HttpEndpointName("http"), aspire.HttpEndpointIsProxied(false)).
			WithEnvironment("VITE_PAP_BASE_URL", managerURL).
			WithEnvironment("VITE_PIP_BASE_URL", managerURL).
			WithEnvironment("VITE_OIDC_AUTHORITY", oidcAuthority).
			WithEnvironment("VITE_OIDC_CLIENT_ID", "openftv-manager-ui").
			WithEnvironment("MANAGER_MAX_LOGO_SIZE", "102400").
			WaitFor(openftvManager)

		// Pushes policies/ into the Manager; the PDP then starts and pulls
		// the bundle. Rerun from the dashboard after editing policies, then
		// restart openftv-pdp.
		managerSeed := m.executable("manager-seed", "python3", m.repoRoot,
			"scripts/seed-openftv-manager.py", "--url", "http://localhost:9280").
			WithEnvironment("FTV_MANAGER_DEPLOY_PASSWORD", deployPassword).
			WaitForCompletion(policyCheck).
			WaitFor(openftvManager)
		openftvPdp.WaitForCompletion(managerSeed)
	}

	// ── Public tunnel for the wallet (Gbo:CloudflareTunnel) ──────────────
	// The overlay docker-compose.cloudflare-tunnel.yml was: cloudflared with
	// a tunnel token, routing the public issuer, trust host, EUDI adapter and
	// ASI hostnames here.
	if strings.EqualFold(m.config("Gbo:CloudflareTunnel"), "true") {
		tunnelToken := b.AddParameter("cloudflare-tunnel-token", aspire.AddParameterSecret(true))
		tunnel := m.containerArgs(m.container("eudi-tunnel", "cloudflare/cloudflared", "latest"),
			"tunnel", "--no-autoupdate", "run", "--token", tunnelToken)
		for _, name := range []string{"eudi-adapter", "eudi-wallet-verifier", "asi-authorization-server", "eudi-credential-issuer", "trust-host", "test-relying-party"} {
			if r, ok := m.resources[name]; ok {
				tunnel.WaitFor(r.handle)
			}
		}
	}

	// ── Frontends: Vite dev servers on the host ──────────────────────────
	// The fixed host ports are set under Settings.
	allowedHosts := publicHost
	if extra := m.config("Gbo:ExtraAllowedHosts"); extra != "" {
		allowedHosts += "," + extra
	}

	// The installers run `npm ci`, which needs npm 11 (Node.js 24 or newer,
	// as in CI and the frontend images): npm 10 reads the lockfiles as out
	// of sync. Aspire's installer runs the first `npm` on the PATH that
	// `aspire run` was started with, so that one has to be new enough; the
	// AppHost stops with a hint when it is not.
	const minimumNodeMajor = 24
	if m.runMode {
		checkNodeOnPath(minimumNodeMajor)
	}

	frontend := func(name string, port int) aspire.ViteAppResource {
		app := b.AddViteApp(name, "../"+name).
			// npm ci: install exactly the lockfile, never rewrite it.
			WithNpm(aspire.NpmInstall(true), aspire.NpmInstallCommand("ci")).
			// Not proxied: the dev server itself listens on the fixed port, so
			// the links between the frontends (and the consent redirect to the
			// consumer mock port + 1) hit the app, not a proxy in front of it.
			WithEndpointCallback("http", func(e aspire.EndpointUpdateContext) {
				p, proxied := port, false
				e.SetPort(&p)
				e.SetTargetPort(&p)
				e.SetIsProxied(&proxied)
			}).
			WithEnvironment("__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS", allowedHosts)
		m.register(name, app, ownBuild,
			func(p aspire.Resource) { app.WithParentRelationship(p) },
			func(tags []string, order int) { app.WithTags(tags).WithDisplayOrder(order) })
		m.setTrait(name, func(n, v string) { app.WithTrait(n, v) })
		return app
	}

	developerPortal := frontend("developer-portal", devPortalPort).
		WithEnvironment("DEV_API_TARGET", devPortalBackend.GetEndpoint("http")).
		WithEnvironment("BD_GRAPHQL_TARGET", graphqlServer.GetEndpoint("http")).
		WithEnvironment("BRP_GRAPHQL_TARGET", brpGraphqlServer.GetEndpoint("http")).
		// Trace links open the dashboard; it has no log search by trace id,
		// so the Grafana link is left out.
		WithEnvironment("VITE_JAEGER_PUBLIC_URL", dashboardPublicURL+"/traces/detail/{traceId}").
		WithEnvironment("VITE_GRAFANA_PUBLIC_URL", "").
		WaitFor(devPortalBackend)
	// The portal proxies to whichever backends the profiles start.
	for _, t := range []struct {
		variable string
		target   aspire.ContainerResource
	}{
		{"PORTAL_API_TARGET", consentPortalBackend},
		{"DVTP_API_TARGET", dienstverlenerBackend},
		{"IR_API_TARGET", irBackend},
		{"LVG_GRAPHQL_TARGET", lvgGraphqlServer},
	} {
		if t.target != nil {
			developerPortal.WithEnvironment(t.variable, t.target.GetEndpoint("http"))
		}
	}

	dvtpAvailable := "false"
	if on("dvtp") {
		dvtpAvailable = "true"
	}
	landingPage := frontend("landing-page", landingPort).
		WithEnvironment("VITE_DIENSTVERLENER_URL", publicURL(dvMockPort)).
		WithEnvironment("VITE_INSTALLATIE_REGISTER_URL", publicURL(keyperPort)).
		// The QTSP runs with the asi profile only; without it the link is dead.
		WithEnvironment("VITE_QTSP_URL", m.configOr("Gbo:QtspPublicUrl", publicURL(9427))).
		WithEnvironment("VITE_TOESTEMMINGSPORTAAL_URL", publicURL(consentPortalPort)).
		WithEnvironment("VITE_DEVELOPER_PORTAL_URL", publicURL(devPortalPort)).
		WithEnvironment("VITE_JAEGER_PUBLIC_URL", dashboardPublicURL+"/traces").
		WithEnvironment("VITE_GRAFANA_PUBLIC_URL", dashboardPublicURL+"/structuredlogs").
		WithEnvironment("VITE_FSC_CONTROLLER_BRON_URL", publicURL(8095)).
		WithEnvironment("VITE_FSC_CONTROLLER_DVTP_URL", publicURL(8096)).
		WithEnvironment("VITE_FSC_CONTROLLER_EUDI_URL", publicURL(8094)).
		// The EDI issuer's Controller only runs with the EUDI profiles; the
		// page leaves its link out otherwise.
		WithEnvironment("VITE_EUDI_FSC_AVAILABLE", strconv.FormatBool(ediOn)).
		WithEnvironment("VITE_VERSION_STRING", m.config("Gbo:VersionString")).
		// Without the dvtp profile the consumer mock, consent portal and
		// Installatie Register do not run; the page then shows their start
		// buttons as unavailable instead of linking to a dead port.
		WithEnvironment("VITE_DVTP_AVAILABLE", dvtpAvailable)

	if on("dvtp") {
		frontend("dienstverlener-mock", dvMockPort).
			WithEnvironment("DV_API_TARGET", dienstverlenerBackend.GetEndpoint("http")).
			WaitFor(dienstverlenerBackend)
		frontend("toestemmingsportaal-frontend", consentPortalPort).
			WithEnvironment("PORTAL_API_TARGET", consentPortalBackend.GetEndpoint("http")).
			WaitFor(consentPortalBackend)
		frontend("keyper-mock", keyperPort).
			WithEnvironment("IR_API_TARGET", irBackend.GetEndpoint("http")).
			WithEnvironment("VITE_CONSENT_PORTAL_URL", publicURL(consentPortalPort)).
			WaitFor(irBackend)
	}

	// The EUDI adapter, when the eudi profile runs, and the credential
	// issuer's public URL: the pages show the wallet links of its disclosure
	// offers, and without it say that there is no link. VITE_* ends up in
	// the browser (no secrets).
	if eudiAdapter != nil {
		developerPortal.WithEnvironment("EUDI_API_TARGET", eudiAdapter.GetEndpoint("http"))
		landingPage.
			WithEnvironment("EUDI_API_TARGET", eudiAdapter.GetEndpoint("http")).
			WaitFor(eudiAdapter)
	}
	if issuerPublicURL != nil {
		developerPortal.WithEnvironment("VITE_OWN_ISSUER_PUBLIC_URL", issuerPublicURL)
		landingPage.WithEnvironment("VITE_OWN_ISSUER_PUBLIC_URL", issuerPublicURL)
	}

	// ── Grouping in the dashboard ────────────────────────────────────────
	// Visual only: a child is listed under its parent in the dashboard and
	// keeps its own lifecycle, waits and ports. Each FSC peer folds under its
	// Controller, the run-once helpers under the resource they prepare.
	for _, peer := range []string{"directory", "edi", "bd", "hv", "cr", "pdp", "ir", "brp", "int", "asip"} {
		for _, part := range []string{"certs", "migrations-controller", "migrations-manager", "migrations-txlog-api", "manager", "txlog-api", "inway", "outway"} {
			m.nestUnder(peer+"-"+part, peer+"-controller")
		}
	}
	m.nestUnder("directory-ui", "directory-controller")
	for _, name := range m.seeds {
		m.nestUnder(name, "directory-controller")
	}
	pkiParent := "openftv-pdp"
	if _, ok := m.resources["certportal"]; ok {
		pkiParent = "certportal"
	}
	for _, cp := range [][2]string{
		{"cfssl", "certportal"}, {"fsc-root-ca", "certportal"},
		{"pki-tools-image", pkiParent},
		{"postgres-ftv-init", "postgres-ftv"},
		{"pdp-cert", "openftv-pdp"}, {"policy-check", "openftv-pdp"},
		{"source-registry-bootstrap", "postgres-eudi"}, {"source-registry-migrations", "postgres-eudi"},
		{"credential-issuer-db-bootstrap", "postgres-eudi"},
		{"provision-belastingdienst-certificates", "source-reconciler"}, {"provision-rvig-certificates", "source-reconciler"},
		{"provision-demo-unsecured-certificates", "source-reconciler"},
		{"credential-issuer-migrations", "eudi-credential-issuer"}, {"credential-issuer-materialize", "eudi-credential-issuer"},
		{"eudi-wallet-verifier-runtime", "eudi-wallet-verifier"},
		{"test-relying-party-runtime", "test-relying-party"},
		{"business-wallet-runtime", "business-wallet-demo"},
		{"qerds-keys", "qerds-sender"},
		{"provision-asip-seal-certificate", "asi-provider"}, {"provision-asip-qtsp-certificate", "qtsp-reference"},
		{"provision-qtsp-issuance-certificates", "qtsp-reference"},
		{"manager-seed", "openftv-manager"}, {"openftv-manager-ui", "openftv-manager"},
	} {
		m.nestUnder(cp[0], cp[1])
	}

	// ── Groups in the dashboard ──────────────────────────────────────────
	// Every resource carries one tag, and the groups sort in this order:
	// "own build" (the services and frontends built from this repository),
	// "off the shelf" (published components: Postgres, OpenFSC, cfssl,
	// Keycloak, the OpenFTV Manager, nginx and cloudflared), "monitoring" (the collector and the
	// dashboard-api endpoint) and "setup"
	// (run-once steps). A resource gets its group from how it is added
	// (Dockerfile: own build, image: off the shelf, host process: setup);
	// the exceptions are listed here.
	m.classify("otel-collector", monitoring)
	m.classify("dashboard-api", monitoring)
	// Released OpenFTV built here with the GBO mapper patch
	// (services/openftv-pdp/Dockerfile): both groups, sorted with the own
	// builds.
	m.alsoTag("openftv-pdp", offTheShelf)
	// The page, with walt.id's wallet in the same image.
	m.alsoTag("business-wallet-demo", offTheShelf)
	for name := range m.resources {
		if strings.HasPrefix(name, "fsc-seed-") || strings.Contains(name, "-migrations") ||
			strings.HasSuffix(name, "-bootstrap") || strings.HasSuffix(name, "-materialize") {
			m.classify(name, setup)
		}
	}
	for _, name := range []string{"postgres-ftv-init", "source-reconciler", "eudi-wallet-verifier-runtime", "test-relying-party-runtime", "business-wallet-runtime", "qerds-keys"} {
		m.classify(name, setup)
	}
	// Setup steps hide once they succeed (labelAll), except the ones people
	// rerun by hand: the policy seed after editing policies, and the
	// materialize step after a certificate or configuration change (see
	// docs/debugging-eudi-wallet.md, "Restarting a resource versus restarting the AppHost").
	for _, name := range []string{"manager-seed", "credential-issuer-materialize"} {
		m.keepVisible[name] = true
	}
	m.labelAll()

	// ── Networks: which organisation each resource belongs to ────────────
	// A "network" trait per resource (dashboard: the resource's Properties),
	// so it is clear what would run on whose network in reality. A label
	// only: the Docker networks that keep the FSC listeners and the source
	// APIs apart are those of isolate and join (model.go). Grounded in the
	// GBO Globaal Ontwerp, section 5 (every source holder runs its own access
	// layer, policy checks and FSC Inway) and this repository's docs. Demo
	// shortcuts, where one resource serves several organisations, get no
	// network: fsc-postgres (all FSC peers, as on main), decryption-component
	// (each source runs its own in reality: docs/consent-flow.md), the
	// fsc-seed-* steps and the consent-authorization-admission check before
	// them (each acts for two organisations). RvIG and LVG
	// publish through the Belastingdienst FSC peer, also a demo shortcut, so
	// that peer stays with the Belastingdienst.
	conflicts := m.setNetworks([]network{
		{org: "Belastingdienst", names: []string{"graphql-server", "bron-sidecar", "logboek-bd", "logboek-levering-bd"}, prefixes: []string{"bd-"}},
		{org: "RvIG", names: []string{"logboek-brp", "logboek-levering-brp"}, prefixes: []string{"brp-"}},
		{org: "LVG", prefixes: []string{"lvg-"}, names: []string{"logboek-lvg", "logboek-levering-lvg"}},
		{org: "Hypotheek-BV", names: []string{"dienstverlener-backend", "dienstverlener-mock", "logboek-afnemer"}, prefixes: []string{"hv-"}},
		{org: "Installatie Register", names: []string{"keyper-mock", "logboek-ir"}, prefixes: []string{"ir-"}},
		{org: "GBO toestemming", names: []string{"consent-register", "logboek-toestemming", "consent-portal-backend", "toestemmingsportaal-frontend", "data-usage-index"}, prefixes: []string{"cr-"}},
		{org: "GBO PDP", names: []string{"openftv-pdp", "policy-check", "postgres-ftv", "postgres-ftv-init", "ftv-manager-db", "ftv-adl-db",
			"dvtp-onboarding-register", "openftv-manager", "openftv-manager-ui", "keycloak", "manager-seed"}, prefixes: []string{"pdp-"}},
		{org: "BSNk", names: []string{"bsnk-mock"}},
		{org: "FSC directory", prefixes: []string{"directory-"}},
		{org: "FSC CA", names: []string{"certportal", "cfssl", "fsc-root-ca", "pki-tools-image"}},
		{org: "EDI issuer", names: []string{"eudi-adapter", "logboek-eudi-adapter", "postgres-eudi", "source-registry-db",
			"source-registry-bootstrap", "source-registry-migrations", "source-reconciler",
			"provision-belastingdienst-certificates", "provision-rvig-certificates", "provision-demo-unsecured-certificates",
			"eudi-credential-issuer", "credential-issuer-db", "credential-issuer-db-bootstrap", "credential-issuer-migrations",
			"credential-issuer-materialize", "test-pid-source"}, prefixes: []string{"edi-"}},
		{org: "Demo unsecured source", names: []string{"unsecured-graphql-server"}},
		{org: "ASIP", names: []string{"asi-provider", "asi-authorization-server", "asi-discovery-stub",
			"eudi-wallet-verifier", "eudi-wallet-verifier-runtime", "provision-asip-seal-certificate"}, prefixes: []string{"asip-"}},
		{org: "QTSP", names: []string{"qtsp-reference", "provision-asip-qtsp-certificate", "provision-qtsp-issuance-certificates"}},
		{org: "Integrator", names: []string{"integrator-backend"}, prefixes: []string{"int-"}},
		{org: "GBO trust lists", names: []string{"trust-host"}},
		{org: "Test relying parties", names: []string{"test-relying-party", "test-relying-party-runtime"}},
		{org: "Company with a business wallet", names: []string{"business-wallet-demo", "business-wallet-runtime"}},
		{org: "Registered delivery test", prefixes: []string{"qerds-"}},
	})
	if len(conflicts) > 0 {
		log.Fatalf("resources in more than one network: %s", strings.Join(conflicts, "; "))
	}

	// ── Grouping in Docker Desktop and OrbStack ──────────────────────────
	// Both group containers by the compose project label. Every container the
	// AppHost starts carries it, with its resource name as the service. The
	// project name is its own, so `docker compose -p gbo-demo down` cannot
	// touch these containers.
	const composeProject = "gbo-demo-aspire"
	for _, c := range m.containers {
		c.runtimeArgs([]string{
			"--label", "com.docker.compose.project=" + composeProject,
			"--label", "com.docker.compose.service=" + c.name,
		})
	}
}

// randomHex returns n random bytes, hex encoded.
func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		log.Fatal(err)
	}
	return hex.EncodeToString(buf)
}
