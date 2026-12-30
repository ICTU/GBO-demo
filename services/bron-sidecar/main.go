// Package main implements the bron-sidecar — a gateway sitting between the
// FSC-Inway and the source service. The Inway proxies a request only after the
// PDP has allowed it, so everything here runs after the authorization
// decision — provided nothing but the Inway can reach the sidecar. The
// deployment has to make sure of that: a caller that reaches the sidecar
// directly skips the PDP. In the demo the sidecar shares a network with the
// Inways and with what serves the source, and with nothing else. It is part
// of the source: the request arrives here exactly as the PDP judged it. Its
// role:
//
//  0. Refuse every request outside the FTV GraphQL profile's transport
//     subset: POST with a JSON body on the one GraphQL path (transport.go).
//  1. Refuse a list in the configured subject variable. For a single
//     subject, look at the evidence the request carries:
//     - a consent token → the query names its subject with a placeholder.
//     Take the value of the form it asks for, made for this source, out of
//     the token, have the source's own decryption component read it, and put
//     the BSN or the source's own pseudonym in the placeholder's place. No
//     call to BSNk.
//     - no consent token → pass-through (the BSN is already in the query)
//  2. The source service (behind the sidecar) stays unchanged — it gets the
//     form its API takes, whatever the consumer sent.
//
// What this gives:
//   - In the DvTP flow the BSN stays out of the authorization envelope: the
//     consumer holds no identifier of the citizen, and only this sidecar
//     turns the token's value into a BSN. The EUDI flow sends a plain BSN,
//     which the PDP does see (TODO(#368): keep it out of the PDP's decision
//     logs).
//   - The sidecar is source-owned; the PDP does not perform data transformation
//     (gateway responsibility, not policy responsibility)
//
// The substitution itself is in the substitution package, apart from this
// handler, and reaches the decryption component through the decryption
// package.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"gbo-demo/bron-sidecar/decryption"
	"gbo-demo/bron-sidecar/substitution"
	"gbo-demo/bron-sidecar/usageindex"
	ldv "gbo-demo/ldv-client"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"errors"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/lexer"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp/filters"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
	"os/signal"
	"syscall"
)

// readHeaderTimeout bounds how long a client may take to send its request
// headers, so a stalled connection cannot hold a handler open.
const readHeaderTimeout = 10 * time.Second

// shutdownTimeout bounds the drain after SIGTERM: stop accepting, let
// in-flight requests finish, then close whatever is left.
const shutdownTimeout = 15 * time.Second

// ldvDeliveryInterval is how often the LDV spool is drained. Records are
// durable the moment they are written, so this governs only how quickly they
// reach the logbook, not whether they do.
const ldvDeliveryInterval = 2 * time.Second

type config struct {
	Port string
	// ListenHosts are the hosts the listener binds to, comma-separated.
	// Empty: every interface. On the AppHost each names this container on the
	// network it shares only with an Inway that publishes it, so nothing but
	// those Inways reaches the sidecar: not the source services, not the
	// Outway (docs/fsc-service-isolation.md). More than one when more
	// than one Inway publishes the source.
	ListenHosts string
	UpstreamURL string // source service (e.g. http://graphql-server:4000)
	// OwnPeerOIN is this source's OIN: the party an encrypted identity must
	// be made for.
	OwnPeerOIN string
	// PseudonymVars names the one GraphQL subject variable (default "bsn").
	PseudonymVars string
	// DecryptionURL is the source's own decryption component.
	DecryptionURL string
	// SubjectKeysDir holds the source's decryption keys and BSNk's scheme
	// keys. Empty means this source has none and answers no consent-based
	// request.
	SubjectKeysDir string
	// LDVDecryptionActivity and LDVForwardActivity name this sidecar's two
	// Dataverwerkingen in its Verantwoordelijke's register. They are
	// configuration because the same image runs in front of every bron, and
	// each bron's register names its activities in its own terms.
	LDVDecryptionActivity string
	LDVForwardActivity    string
	// CompanyVar names the GraphQL variable that names a company, and
	// LDVCompanyForwardActivity the activity its forward is logged under:
	// both, or neither for a source that knows citizens only. The sidecar
	// never fills this variable in.
	CompanyVar                string
	LDVCompanyForwardActivity string
	// GraphQLPath is the one path GraphQL is served on (transport.go).
	GraphQLPath string
	// Deliveries under a consent. After a 200 on a request with
	// a consent token the sidecar registers the trace at the data usage
	// index and writes a delivery record in a logbook of its own, apart from
	// the source's logbook. All four of these, or none: without them this
	// source records no deliveries, like a source without a logbook writes
	// no records.
	//
	// UsageIndexURL is this source peer's Outway grant link for the index,
	// and UsageLogbookID the logbook ID a registration names: the Peer ID
	// plus the name of the delivery logbook's read service.
	UsageIndexURL  string
	UsageLogbookID string
	// DeliveryLogbookURL is the delivery logbook, and DeliveryActivity the
	// processing activity a delivery is recorded under.
	DeliveryLogbookURL string
	DeliveryActivity   string
	// LDVWriteToken and LDVPseudonymKey are shared with the source's
	// logbook: one Verantwoordelijke, one pseudonym space.
	LDVWriteToken   string
	LDVPseudonymKey string
}

func loadConfig() config {
	return config{
		Port:           getEnv("PORT", "4011"),
		ListenHosts:    os.Getenv("FSC_LISTEN_HOST"),
		UpstreamURL:    getEnv("UPSTREAM_URL", "http://graphql-server:4000"),
		OwnPeerOIN:     getEnv("OWN_PEER_OIN", "99999999900000000200"),
		PseudonymVars:  getEnv("PSEUDONYM_VARS", "bsn"),
		DecryptionURL:  getEnv("DECRYPTION_URL", "http://decryption-component:4003"),
		SubjectKeysDir: getEnv("SUBJECT_KEYS_DIR", ""),

		LDVDecryptionActivity: getEnv("LDV_DECRYPTION_ACTIVITY", ""),
		LDVForwardActivity:    getEnv("LDV_FORWARD_ACTIVITY", ""),
		CompanyVar:            os.Getenv("LDV_COMPANY_VAR"),
		GraphQLPath:           getEnv("GRAPHQL_PATH", defaultGraphQLPath),

		LDVCompanyForwardActivity: os.Getenv("LDV_COMPANY_FORWARD_ACTIVITY"),
		UsageIndexURL:             os.Getenv("DATA_USAGE_INDEX_URL"),
		UsageLogbookID:            os.Getenv("DATA_USAGE_LOGBOOK_ID"),
		DeliveryLogbookURL:        os.Getenv("DELIVERY_LOGBOOK_URL"),
		DeliveryActivity:          os.Getenv("DELIVERY_ACTIVITY"),
		LDVWriteToken:             os.Getenv("LDV_WRITE_TOKEN"),
		LDVPseudonymKey:           os.Getenv("LDV_SUBJECT_PSEUDONYM_KEY"),
	}
}

// deliveryRegistrar records, at the data usage index, that this source
// delivered data under a consent in a trace. The port of the one
// trust boundary the sidecar crosses after the forward; the adapter is
// usageindex.
type deliveryRegistrar interface {
	Register(ctx context.Context, traceID, consentID string) error
}

// deliveryRecordName is the name of the record a delivery leaves.
const deliveryRecordName = "dataverwerking.levering-onder-toestemming"

// deliveries records each delivery under a consent: the registration at the
// index and the record in the delivery logbook.
type deliveries struct {
	registrar deliveryRegistrar
	logbook   *ldv.Client
	activity  string
}

// newDeliveries wires what the configuration asks for, or nil when this
// source records no deliveries. Half a configuration is refused: a sidecar
// that registered without a record, or recorded without a registration,
// would show the citizen nothing while looking configured.
func newDeliveries(cfg config, client *http.Client) (*deliveries, error) {
	settings := []string{cfg.UsageIndexURL, cfg.UsageLogbookID, cfg.DeliveryLogbookURL, cfg.DeliveryActivity}
	set := 0
	for _, value := range settings {
		if value != "" {
			set++
		}
	}
	if set == 0 {
		return nil, nil
	}
	if set != len(settings) {
		return nil, errors.New("DATA_USAGE_INDEX_URL, DATA_USAGE_LOGBOOK_ID, DELIVERY_LOGBOOK_URL and DELIVERY_ACTIVITY must be set together")
	}
	// No outbox: the write is synchronous, so the record is in the logbook
	// before the data leaves and the register's read-back finds it.
	logbook, err := ldv.New(ldv.Config{
		ServiceName:  getEnv("OTEL_SERVICE_NAME", "bron-sidecar"),
		LogbookURL:   cfg.DeliveryLogbookURL,
		WriteToken:   cfg.LDVWriteToken,
		PseudonymKey: cfg.LDVPseudonymKey,
	})
	if err != nil {
		return nil, fmt.Errorf("configuring the delivery logbook: %w", err)
	}
	return &deliveries{
		registrar: usageindex.Client{URL: cfg.UsageIndexURL, LogbookID: cfg.UsageLogbookID, HTTP: client},
		logbook:   logbook,
		activity:  cfg.DeliveryActivity,
	}, nil
}

// record registers the trace, then writes the delivery record. Both must
// succeed before the data goes out.
//
// The registration comes first. The register counts every record under a
// registered trace as a use, so a record left by a delivery whose
// registration then failed would show as a use once an earlier delivery had
// registered the trace. This way a record exists only for a delivery the
// index confirmed; a registration whose record never landed gives no use.
//
// The record names the citizen by the same logbook-local pseudonym as the
// forward record, and never the consent: the consent ID goes to the index
// only. Known limitation: a consumer that reuses one trace ID under two
// consents makes each delivery show as a use of both, because the register
// finds uses by trace. Adding the span ID to the registration would fix it.
func (d *deliveries) record(ctx context.Context, forward ldvOperation, consentID, named string) error {
	if consentID == "" {
		return errors.New("the consent token carries no consent_id")
	}
	if named == "" {
		return errors.New("the request named no data subject")
	}
	subjectID, err := d.logbook.LocalPseudonym(named)
	if err != nil {
		return err
	}
	if err := d.registrar.Register(ctx, forward.traceID, consentID); err != nil {
		return fmt.Errorf("register the trace: %w", err)
	}
	return d.logbook.Write(ctx, ldv.Record{
		TraceID:      forward.traceID,
		SpanID:       ldv.SpanID(),
		ParentSpanID: forward.spanID,
		Name:         deliveryRecordName,
		Status:       ldv.StatusOK,
		StartTime:    forward.startTime,
		EndTime:      time.Now().UTC(),
		Attributes:   ldv.Attributes(d.activity, subjectID, ldv.SubjectTypePseudonym, forward.processor, map[string]any{}),
	})
}

func getEnv(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

// consentTokenFrom reads the Bearer token in Authorization as consent.token in
// policies/gbo/consent.rego does, from the values joined as the Inway joins them.
func consentTokenFrom(h http.Header) string {
	scheme, token, _ := strings.Cut(strings.TrimSpace(strings.Join(h.Values("Authorization"), ",")), " ")
	if strings.ToLower(scheme) != "bearer" {
		return ""
	}
	return token
}

// forwardHandler puts the citizen of the consent in the placeholder's place
// when the request carries a consent token, and forwards to the upstream.
// Only the configured subject variable is rewritten. The query stays unchanged.
//
// It is also where two of this Verantwoordelijke's Dataverwerkingen are
// logged to its Logboek Dataverwerkingen: the decryption of the identity and
// the forward itself. When a logbook is configured, a record that cannot be
// spooled in the LDV outbox fails the request — the response is withheld
// rather than returned unlogged. The logbook's own refusal comes later, when
// the outbox delivers the record, and no longer fails the request.
//
// After a 200 under a consent the delivery is registered at the data usage
// index and recorded in the delivery logbook (deliveries.record), after the
// forward record and before the response leaves: a delivery that cannot be
// registered and recorded is withheld like an unlogged one.
func forwardHandler(cfg config, client *http.Client, logbook *ldv.Client, substitute substitution.Substituter, delivered *deliveries) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		span := trace.SpanFromContext(r.Context())

		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}

		// The evidence decides, not a contract property: a consent token
		// means the subject is to be taken from it.
		consentToken := consentTokenFrom(r.Header)
		underConsent := consentToken != ""
		span.SetAttributes(attribute.Bool("gbo.sidecar.consent_token", underConsent))

		slog.Info("sidecar request",
			"method", r.Method, "path", r.URL.Path,
			"consent_token", underConsent,
			"body_len", len(body),
		)

		// The forward is the outer Dataverwerking; its span is the parent of
		// the decryption below and of whatever the source logs downstream, so
		// the whole request reads as one tree in the logboek.
		traceID := ldv.TraceID(r.Context(), r.Header)
		forward := ldvOperation{
			traceID: traceID,
			spanID:  ldv.SpanID(),
			// §3.3.1: when the caller was in the same trace, its span is this
			// record's parent — across FSC, in the caller's own logbook.
			parentSpanID: ldv.ParentSpanFor(r.Header, traceID),
			startTime:    time.Now().UTC(),
		}
		// A bron without a logbook is a supported configuration, so the
		// client is legitimately nil here and must not be dereferenced.
		if logbook != nil {
			forward.processor = logbook.ForeignProcessor(r)
		}

		// Resolve the subject once for the source and all LDV records.
		decryptionStart := time.Now().UTC()
		result, substituteErr := substitute.Apply(r.Context(), body, consentToken)
		if errors.Is(substituteErr, substitution.ErrSubjectList) {
			http.Error(w, substitution.ErrSubjectList.Error(), http.StatusBadRequest)
			return
		}

		// Reading the identity is itself a Dataverwerking, including when
		// it fails. A request without a subject decrypted nothing.
		if underConsent && (result.Subject != "" || (substituteErr != nil && result.ConsentID != "")) {
			if err := logDecryption(r.Context(), logbook, cfg, forward, result, substituteErr, decryptionStart); err != nil {
				ldv.LogFailure("dataverwerking.identiteit-ontsleuteling", err)
				http.Error(w, "the decryption could not be logged; refusing the request", http.StatusInternalServerError)
				return
			}
		}
		if substituteErr != nil {
			slog.Error("subject substitution failed", "err", substituteErr.Error())
			http.Error(w, "the subject of the consent could not be filled in", http.StatusBadRequest)
			return
		}
		if underConsent {
			span.SetAttributes(attribute.Bool("gbo.sidecar.subject_substituted", result.Subject != ""))
		}

		// Forward to upstream with original headers (except Host).
		req, err := http.NewRequestWithContext(r.Context(), r.Method, cfg.UpstreamURL+r.URL.Path, bytes.NewReader(result.Body))
		if err != nil {
			http.Error(w, "build upstream request: "+err.Error(), http.StatusInternalServerError)
			return
		}
		for k, vv := range r.Header {
			if strings.EqualFold(k, "Host") {
				continue
			}
			for _, v := range vv {
				req.Header.Add(k, v)
			}
		}
		otel.GetTextMapPropagator().Inject(r.Context(), propagation.HeaderCarrier(req.Header))

		// Hand the source its position in the trace, so it files its records
		// under the same trace and below this one. On the standard
		// traceparent (§3.1), which also replaces whatever OTel injected
		// above: the LDV trace id is the one the whole chain shares, and two
		// different trace ids on one request is the problem this avoids.
		if logbook != nil {
			ldv.InjectTraceparent(req.Header, ldv.TraceContext{
				TraceID: forward.traceID, SpanID: forward.spanID, Sampled: true,
			})
			passSubject(req.Header, logbook, result.Subject)
		}

		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, "upstream unreachable: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		// The forward has happened; log it before the response leaves this
		// process. The record goes to the local outbox, which delivers it to
		// the logbook later; the caller gets an error instead of data only
		// when that outbox write fails, not when a logbook does not confirm.
		if err := logForward(r.Context(), logbook, cfg, forward, result.Subject, companyNamed(body, cfg.CompanyVar), resp.StatusCode); err != nil {
			ldv.LogFailure("dataverwerking.bronquery-doorgifte", err)
			http.Error(w, "the forward could not be logged; withholding the response", http.StatusInternalServerError)
			return
		}

		// A delivery under a consent: the source answered 200 to a request
		// that carried a consent token. Anything else delivered nothing
		// under the consent and leaves no registration and no record.
		if delivered != nil && underConsent && resp.StatusCode == http.StatusOK {
			if err := delivered.record(r.Context(), forward, result.ConsentID, result.Subject); err != nil {
				slog.Error("the delivery could not be recorded; withholding the response", "err", err.Error())
				span.SetAttributes(attribute.Bool("gbo.sidecar.delivery_recorded", false))
				http.Error(w, "the delivery could not be recorded; withholding the response", http.StatusInternalServerError)
				return
			}
			span.SetAttributes(attribute.Bool("gbo.sidecar.delivery_recorded", true))
		}

		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}
}

// logDecryption records one reading of an encrypted value. The record names
// the Betrokkene by this source's logbook-local pseudonym, derived from what
// the reading produced — the BSN or the source's BSNk pseudonym, never either
// itself. A value that could not be read produced nothing to derive from; the
// record is then named by a pseudonym of the consent, which is still local
// and still names one citizen.
//
// The record points to no other logbook: the source read the value itself,
// with its own keys.
func logDecryption(ctx context.Context, logbook *ldv.Client, cfg config, forward ldvOperation, result substitution.Result, decryptErr error, start time.Time) error {
	if logbook == nil {
		return nil
	}
	named := result.Subject
	if named == "" {
		named = "consent:" + result.ConsentID
	}
	subjectID, err := logbook.LocalPseudonym(named)
	if err != nil {
		return err
	}
	return logbook.Write(ctx, ldv.Record{
		TraceID:      forward.traceID,
		SpanID:       ldv.SpanID(),
		ParentSpanID: forward.spanID,
		Name:         "dataverwerking.identiteit-ontsleuteling",
		Status:       ldv.Status(decryptErr),
		StartTime:    start,
		EndTime:      time.Now().UTC(),
		Attributes:   ldv.Attributes(cfg.LDVDecryptionActivity, subjectID, ldv.SubjectTypePseudonym, forward.processor, map[string]any{}),
	})
}

// passSubject hands the source the sidecar's name for the Betrokkene. The
// source receives a BSN or its own pseudonym and would otherwise derive a
// reference of its own; passing this one on keeps both components naming the
// Betrokkene alike. Only a citizen's: the source cannot tell whose reference
// it gets, and derives a company's itself.
func passSubject(header http.Header, logbook *ldv.Client, subject string) {
	if subject == "" {
		return
	}
	if pseudonym, err := logbook.LocalPseudonym(subject); err == nil {
		header.Set(ldv.HeaderSubjectID, pseudonym)
		header.Set(ldv.HeaderSubjectIDType, ldv.SubjectTypePseudonym)
	}
}

// companyNamed is the company the request names in its variable, or empty.
// The PDP lets a company through only in that variable (EUD0003). A value the
// query does not use names nobody: a caller may send the same variables with
// every query.
func companyNamed(body []byte, variable string) string {
	if variable == "" {
		return ""
	}
	var request struct {
		Query     string                     `json:"query"`
		Variables map[string]json.RawMessage `json:"variables"`
	}
	var company string
	if json.Unmarshal(body, &request) == nil && usesVariable(request.Query, variable) {
		_ = json.Unmarshal(request.Variables[variable], &company)
	}
	return company
}

// usesVariable reports whether query names $variable. The PDP refuses a query
// that declares a variable without using it. It reads tokens, as GraphQL
// allows spaces and comments inside `$variable`. A query it cannot read counts
// as one that does: a record too many, never one too few.
func usesVariable(query, variable string) bool {
	tokens := lexer.New(&ast.Source{Input: query})
	for afterDollar := false; ; {
		token, err := tokens.ReadToken()
		switch {
		case err != nil:
			return true
		case token.Kind == lexer.EOF:
			return false
		case token.Kind == lexer.Comment:
			continue
		case afterDollar && token.Kind == lexer.Name && token.Value == variable:
			return true
		}
		afterDollar = token.Kind == lexer.Dollar
	}
}

// logForward spools the forward record before the response leaves: one per
// Betrokkene, the citizen and the company each under their own activity. LDV
// counts a legal person as a Betrokkene. A request that names neither has
// nothing to record.
func logForward(ctx context.Context, logbook *ldv.Client, cfg config, forward ldvOperation, citizen, company string, statusCode int) error {
	if logbook == nil {
		return nil
	}
	spanID, parentSpanID := forward.spanID, forward.parentSpanID
	for _, about := range []struct{ activity, subject string }{
		{cfg.LDVForwardActivity, citizen}, {cfg.LDVCompanyForwardActivity, company},
	} {
		if about.subject == "" {
			continue
		}
		subjectID, err := logbook.LocalPseudonym(about.subject)
		if err != nil {
			return err
		}
		if err := logbook.Write(ctx, ldv.Record{
			TraceID:      forward.traceID,
			SpanID:       spanID,
			ParentSpanID: parentSpanID,
			Name:         "dataverwerking.bronquery-doorgifte",
			Status:       ldv.StatusFromHTTP(statusCode),
			StartTime:    forward.startTime,
			EndTime:      time.Now().UTC(),
			Attributes:   ldv.Attributes(about.activity, subjectID, ldv.SubjectTypePseudonym, forward.processor, map[string]any{}),
		}); err != nil {
			return err
		}
		// A second record has its own span, below the forward.
		spanID, parentSpanID = ldv.SpanID(), forward.spanID
	}
	return nil
}

// ldvOperation is the identity and timing of one Dataverwerking while it is
// still in progress.
type ldvOperation struct {
	traceID      string
	spanID       string
	parentSpanID string
	startTime    time.Time
	processor    string
}

func initTracer(ctx context.Context) (func(context.Context) error, error) {
	endpoint := getEnv("OTEL_EXPORTER_OTLP_ENDPOINT", "localhost:4317")
	serviceName := getEnv("OTEL_SERVICE_NAME", "bron-sidecar")

	exp, err := otlptracegrpc.New(ctx, otlpTraceOptions(endpoint)...)
	if err != nil {
		return nil, err
	}
	res, err := resource.New(ctx, resource.WithAttributes(semconv.ServiceName(serviceName)))
	if err != nil {
		return nil, err
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp, sdktrace.WithBatchTimeout(100*time.Millisecond)),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{},
	))
	return tp.Shutdown, nil
}

var graphQLVariableName = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)

// newSubstituter wires the substitution to the source's decryption component
// and keys. A source without keys gets a component that refuses, so that a
// consent-based request fails instead of reaching the source unsubstituted.
func newSubstituter(cfg config, client *http.Client) (substitution.Substituter, error) {
	variable := strings.TrimSpace(cfg.PseudonymVars)
	if !graphQLVariableName.MatchString(variable) {
		return substitution.Substituter{}, errors.New("PSEUDONYM_VARS must contain exactly one GraphQL variable name")
	}
	if (cfg.CompanyVar == "") != (cfg.LDVCompanyForwardActivity == "") {
		return substitution.Substituter{}, errors.New("LDV_COMPANY_VAR and LDV_COMPANY_FORWARD_ACTIVITY must be set together")
	}
	if cfg.CompanyVar != "" && (!graphQLVariableName.MatchString(cfg.CompanyVar) || cfg.CompanyVar == variable) {
		return substitution.Substituter{}, errors.New("LDV_COMPANY_VAR must be one GraphQL variable name, other than that of PSEUDONYM_VARS")
	}

	component := decryption.Component{URL: cfg.DecryptionURL, Client: client}
	if cfg.SubjectKeysDir != "" {
		keys, schemeKeys, err := decryption.LoadKeys(cfg.SubjectKeysDir)
		if err != nil {
			return substitution.Substituter{}, err
		}
		component.Keys, component.SchemeKeys = keys, schemeKeys
	}
	return substitution.Substituter{
		OwnOIN:    cfg.OwnPeerOIN,
		Variable:  variable,
		Decrypter: component,
	}, nil
}

// newMux builds the routing tree for the sidecar. Extracted from main so
// integration tests can wire the handlers to an httptest.Server (with stub
// upstream and decryption component URLs in cfg) without starting the real
// listener.
//
// The transport check sits in front of the ServeMux, which would otherwise
// clean the path (//graphql → /graphql) before anything could compare it.
func newMux(cfg config, client *http.Client, logbook *ldv.Client) (http.Handler, error) {
	substitute, err := newSubstituter(cfg, client)
	if err != nil {
		return nil, err
	}
	delivered, err := newDeliveries(cfg, client)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	graphQLPath := cfg.GraphQLPath
	if graphQLPath == "" {
		graphQLPath = defaultGraphQLPath
	}
	forward := transportOnly(graphQLPath, forwardHandler(cfg, client, logbook, substitute, delivered))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			mux.ServeHTTP(w, r)
			return
		}
		forward.ServeHTTP(w, r)
	}), nil
}

// fatal logs and ends the process. main is the only place in this service
// that exits; everything else returns an error.
func fatal(msg string, err error) {
	slog.Error(msg, "err", err.Error())
	os.Exit(1)
}

func main() {
	// One image, one instance per bron (bron-sidecar for the BD bron,
	// brp-sidecar for the BRP bron). Take the identity from the environment so
	// logs and spans name the instance that ran, not the image — the
	// dev-portal matches the sidecar-span on it.
	serviceName := getEnv("OTEL_SERVICE_NAME", "bron-sidecar")
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", serviceName))
	cfg := loadConfig()

	ctx := context.Background()
	shutdown, err := initTracer(ctx)
	if err != nil {
		slog.Warn("tracer init failed", "err", err.Error())
	} else {
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := shutdown(shutdownCtx); err != nil {
				slog.Error("tracer shutdown error", "err", err.Error())
			}
		}()
	}

	client := &http.Client{Timeout: 15 * time.Second}

	// Either this bron is part of a Verantwoordelijke's LDV chain, or it is
	// not and writes no records. The activity references are configuration:
	// the same image runs in front of every bron, and each bron's register
	// names its processings in its own terms. A reference the logbook does not
	// know is refused when the outbox delivers the record, after the request
	// has succeeded.
	logbook, err := ldv.New(ldv.Config{
		ServiceName:  serviceName,
		LogbookURL:   os.Getenv("LDV_LOGBOOK_URL"),
		WriteToken:   os.Getenv("LDV_WRITE_TOKEN"),
		PseudonymKey: os.Getenv("LDV_SUBJECT_PSEUDONYM_KEY"),
	})
	if err != nil {
		fatal("configuring the logboek client", err)
	}
	if logbook == nil {
		slog.Warn("no LDV_LOGBOOK_URL configured; this bron writes no Logboek Dataverwerkingen records")
	}
	if logbook != nil {
		// A local spool: durable here, delivered afterwards. The logbook is
		// no longer on the critical path of every forwarded request.
		outbox, err := ldv.OpenOutbox(getEnv("LDV_OUTBOX_PATH", "/data/ldv-outbox.jsonl"), logbook)
		if err != nil {
			fatal("opening the LDV outbox", err)
		}
		defer func() { _ = outbox.Close() }()
		logbook.UseOutbox(outbox)
		go outbox.Run(ctx, ldvDeliveryInterval)
	}

	// A source that answers consent-based requests cannot start without its
	// keys: it would pass the placeholder on to the source instead.
	mux, err := newMux(cfg, client, logbook)
	if err != nil {
		fatal("configuring the sidecar", err)
	}
	if cfg.UsageIndexURL == "" {
		slog.Warn("no DATA_USAGE_INDEX_URL configured; this bron records no deliveries under a consent")
	}
	if cfg.SubjectKeysDir == "" {
		slog.Warn("no SUBJECT_KEYS_DIR configured; this bron refuses consent-based requests")
	}

	srv := &http.Server{
		Handler:           otelhttp.NewHandler(mux, serviceName, otelhttp.WithFilter(filters.Not(filters.Path("/health")))),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	listeners, err := listen(cfg.ListenHosts, cfg.Port)
	if err != nil {
		fatal("listen", err)
	}
	slog.Info("sidecar starting",
		"upstream", cfg.UpstreamURL,
		"decryption_component", cfg.DecryptionURL,
		"subject_vars", cfg.PseudonymVars,
	)
	serve(srv, listeners)
}

// listen opens a listener on port for each of the comma-separated hosts, or
// one on every interface when hosts is empty. A host that does not resolve
// fails the start: listening everywhere instead would undo the isolation.
func listen(hosts, port string) ([]net.Listener, error) {
	names := strings.FieldsFunc(hosts, func(r rune) bool { return r == ',' || r == ' ' })
	if len(names) == 0 {
		names = []string{""}
	}
	var listeners []net.Listener
	for _, host := range names {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
		if err != nil {
			for _, open := range listeners {
				_ = open.Close()
			}
			return nil, err
		}
		listeners = append(listeners, ln)
	}
	return listeners, nil
}

// serve runs the server on the listeners until the process is asked to stop,
// then drains it. Without this a SIGTERM (stopping the AppHost, a Kubernetes
// rollout) killed in-flight requests outright.
func serve(srv *http.Server, listeners []net.Listener) {
	for _, ln := range listeners {
		go func() {
			if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				fatal("serve", err)
			}
		}()
		slog.Info("listening", "addr", ln.Addr().String())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	stop()

	slog.Info("shutting down")
	drainCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(drainCtx); err != nil {
		slog.Warn("drain did not finish; closing remaining connections", "err", err.Error())
		_ = srv.Close()
	}
}

// otlpTraceOptions picks how the OTLP exporter reaches the collector. A bare
// host:port, as older deployments set it, keeps the
// plaintext gRPC connection this service always made. A URL, as Aspire sets
// it, is left to the SDK: it reads the scheme (http means plaintext), the
// headers and the certificate settings from the OTEL_EXPORTER_OTLP_*
// variables itself, which WithEndpoint and WithInsecure would override.
func otlpTraceOptions(endpoint string) []otlptracegrpc.Option {
	if endpoint == "" || strings.Contains(endpoint, "://") {
		return nil
	}
	return []otlptracegrpc.Option{otlptracegrpc.WithEndpoint(endpoint), otlptracegrpc.WithInsecure()}
}
