package main

import (
	"context"
	"encoding/json"
	"fmt"
	ldv "gbo-demo/ldv-client"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"errors"
	"github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/language/ast"
	"github.com/graphql-go/handler"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp/filters"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.21.0"
	"go.opentelemetry.io/otel/trace"
	"os/signal"
	"syscall"
)

// ── Data model ────────────────────────────────────────────────────────────────
// Bronprofiel BD (subset): the mock bron serves the IH-aangiften of an
// IngeschrevenPersoon. Amounts are Bedrag objects (waarde + valuta), as in
// the upstream schema (gbo-semantiek v0.3/graphql/bd.graphql).

type Bedrag struct {
	Waarde float64 `json:"waarde"`
	Valuta *string `json:"valuta"`
}

type AangifteIH struct {
	AangifteIdentificatie string  `json:"aangifteIdentificatie"`
	Belastingsoort        string  `json:"belastingsoort"`
	Belastingjaar         int     `json:"belastingjaar"`
	Status                string  `json:"status"`
	Indieningsdatum       *string `json:"indieningsdatum"`
	IngangsdatumAangifte  *string `json:"ingangsdatumAangifte"`
	EinddatumAangifte     *string `json:"einddatumAangifte"`
	Verzamelinkomen       *Bedrag `json:"verzamelinkomen"`
	Box1Inkomen           *Bedrag `json:"box1Inkomen"`
	Box2Inkomen           *Bedrag `json:"box2Inkomen"`
	Box3Inkomen           *Bedrag `json:"box3Inkomen"`
}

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
	Port               string
	MockDataPath       string
	CompaniesPath      string
	SourceMetadataPath string
	// LDVQuery describes how this bron names its verwerkingsactiviteiten.
	// The same image serves BD and the deliberately unsecured demo source,
	// so nothing about a register may be baked in.
	LDVQuery ldvQueryConfig
	// MetadataPort, when set, serves only the source-metadata document, on
	// a listener of its own: the endpoint of the FSC metadata service behind
	// the Inway. FSCListenHost is the host it binds to; empty is every
	// interface. The AppHost names this container on the network it
	// shares only with that Inway, so the source's own API (Port) is not an
	// FSC endpoint and the metadata listener is reachable only through the
	// Inway (docs/fsc-service-isolation.md).
	MetadataPort  string
	FSCListenHost string
	// APIListenHost is the host the source's own API (Port) binds to; empty
	// is every interface. The AppHost names this container on its
	// organisation's source network, so the Inway network it shares for the
	// metadata listener does not reach the API.
	APIListenHost string
}

func loadConfig() (config, error) {
	return config{
		Port:               getEnv("PORT", "4000"),
		MetadataPort:       os.Getenv("FSC_METADATA_PORT"),
		FSCListenHost:      os.Getenv("FSC_LISTEN_HOST"),
		APIListenHost:      os.Getenv("API_LISTEN_HOST"),
		MockDataPath:       getEnv("MOCKDATA_PATH", "mockdata/citizens.json"),
		CompaniesPath:      getEnv("COMPANIES_PATH", "mockdata/companies.json"),
		SourceMetadataPath: os.Getenv("GBO_SOURCE_METADATA_PATH"),
		LDVQuery: ldvQueryConfig{
			YearActivityTemplate: os.Getenv("LDV_YEAR_ACTIVITY_TEMPLATE"),
			VATActivity:          os.Getenv("LDV_VAT_ACTIVITY"),
		},
	}, nil
}

func loadSourceMetadataPublisher(cfg config) (*sourceMetadataPublisher, error) {
	if cfg.SourceMetadataPath == "" {
		return nil, nil
	}
	payload, err := os.ReadFile(cfg.SourceMetadataPath)
	if err != nil {
		return nil, fmt.Errorf("read source metadata: %w", err)
	}
	return newSourceMetadataPublisher(payload)
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

type Citizen struct {
	BSN                        string       `json:"bsn"`
	HeeftBelastingjaarAangifte []AangifteIH `json:"heeftBelastingjaarAangifte"`
}

// ── Mock data store ───────────────────────────────────────────────────────────

// loadMockData returns the citizen records indexed by BSN. The store is
// returned rather than assigned to a package variable so that main can hand
// it to the schema explicitly and tests can build one without touching
// process-wide state.
func loadMockData(path string) (map[string]Citizen, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var citizens []Citizen
	if err := json.Unmarshal(data, &citizens); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	store := make(map[string]Citizen, len(citizens))
	for _, c := range citizens {
		store[c.BSN] = c
	}
	slog.Info("mock data loaded", "citizens", len(store))
	return store, nil
}

// ── GraphQL schema ────────────────────────────────────────────────────────────

// stringScalar builds a custom scalar that behaves like a String (the mock
// does not enforce the upstream formaat-restricties). Serialize accepts
// both string and *string — the mock data model uses pointers for optional
// fields.
func stringScalar(name, description string) *graphql.Scalar {
	asString := func(value interface{}) interface{} {
		switch v := value.(type) {
		case string:
			return v
		case *string:
			if v != nil {
				return *v
			}
		}
		return nil
	}
	return graphql.NewScalar(graphql.ScalarConfig{
		Name:        name,
		Description: description,
		Serialize:   asString,
		ParseValue:  asString,
		ParseLiteral: func(valueAST ast.Value) interface{} {
			if sv, ok := valueAST.(*ast.StringValue); ok {
				return sv.Value
			}
			return nil
		},
	})
}

var bsnScalar = stringScalar("BSN", "Burgerservicenummer: 9 cijfers met geldige elfproef.")
var datumScalar = stringScalar("Datum", "Kalenderdatum in ISO 8601, precisie tot op de dag (jjjj-mm-dd).")
var valutaScalar = stringScalar("CodelijstISO4217", "Valuta-aanduiding conform ISO 4217 (drieletterige code, EUR).")

var bedragType = graphql.NewObject(graphql.ObjectConfig{
	Name: "Bedrag",
	Fields: graphql.Fields{
		"waarde": {Type: graphql.NewNonNull(graphql.Float)},
		"valuta": {Type: valutaScalar},
	},
})

// aangifteIHType is assigned in init() to break the var-init cycle:
// the interface's ResolveType points at the object, the object's
// Interfaces list points back at the interface.
var aangifteIHType *graphql.Object

var belastingjaarAangifteInterface = graphql.NewInterface(graphql.InterfaceConfig{
	Name: "BelastingjaarAangifte",
	Fields: graphql.Fields{
		"aangifteIdentificatie": {Type: graphql.NewNonNull(graphql.String)},
		"indieningsdatum":       {Type: datumScalar},
		"status":                {Type: graphql.NewNonNull(graphql.String)},
		"belastingjaar":         {Type: graphql.NewNonNull(graphql.Int)},
		"belastingsoort":        {Type: graphql.NewNonNull(graphql.String)},
		"ingangsdatumAangifte":  {Type: datumScalar},
		"einddatumAangifte":     {Type: datumScalar},
	},
	ResolveType: func(p graphql.ResolveTypeParams) *graphql.Object {
		// The mock bron only serves IH-aangiften.
		return aangifteIHType
	},
})

func init() {
	aangifteIHType = graphql.NewObject(graphql.ObjectConfig{
		Name: "AangifteIH",
		Interfaces: []*graphql.Interface{
			belastingjaarAangifteInterface,
		},
		Fields: graphql.Fields{
			"aangifteIdentificatie": {Type: graphql.NewNonNull(graphql.String)},
			"indieningsdatum":       {Type: datumScalar},
			"status":                {Type: graphql.NewNonNull(graphql.String)},
			"belastingjaar":         {Type: graphql.NewNonNull(graphql.Int)},
			"belastingsoort":        {Type: graphql.NewNonNull(graphql.String)},
			"ingangsdatumAangifte":  {Type: datumScalar},
			"einddatumAangifte":     {Type: datumScalar},
			"verzamelinkomen":       {Type: bedragType},
			"box1Inkomen":           {Type: bedragType},
			"box2Inkomen":           {Type: bedragType},
			"box3Inkomen":           {Type: bedragType},
		},
	})
}

var ingeschrevenPersoonType = graphql.NewObject(graphql.ObjectConfig{
	Name: "IngeschrevenPersoon",
	Fields: graphql.Fields{
		"bsn": {Type: graphql.NewNonNull(bsnScalar)},
		"heeftBelastingjaarAangifte": {
			Type: graphql.NewList(graphql.NewNonNull(belastingjaarAangifteInterface)),
			Args: graphql.FieldConfigArgument{
				// Demo-bron extension of the upstream BD schema: a year
				// filter. The PDP can only enforce per-year consent when
				// the selector travels inside the query.
				"belastingjaren": {Type: graphql.NewList(graphql.NewNonNull(graphql.Int))},
			},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				persoon, ok := p.Source.(Citizen)
				if !ok {
					return nil, nil
				}
				facts := queryFactsFrom(p.Context)
				jarenRaw, _ := p.Args["belastingjaren"].([]interface{})
				if len(jarenRaw) == 0 {
					// No filter: the processing covers every year served.
					years := make([]int, 0, len(persoon.HeeftBelastingjaarAangifte))
					for _, a := range persoon.HeeftBelastingjaarAangifte {
						years = append(years, a.Belastingjaar)
					}
					facts.noteYears(years)
					return persoon.HeeftBelastingjaarAangifte, nil
				}
				yearSet := make(map[int]bool, len(jarenRaw))
				requested := make([]int, 0, len(jarenRaw))
				for _, y := range jarenRaw {
					if yr, ok := y.(int); ok {
						yearSet[yr] = true
						requested = append(requested, yr)
					}
				}
				// The requested years, not the matched ones: asking about a
				// year is the Dataverwerking, whether or not it yielded an
				// aangifte.
				facts.noteYears(requested)
				var filtered []AangifteIH
				for _, a := range persoon.HeeftBelastingjaarAangifte {
					if yearSet[a.Belastingjaar] {
						filtered = append(filtered, a)
					}
				}
				return filtered, nil
			},
		},
	},
})

func buildSchema(tracer trace.Tracer, store map[string]Citizen, companies map[string]Company, now func() time.Time) (graphql.Schema, error) {
	queryType := graphql.NewObject(graphql.ObjectConfig{
		Name: "Query",
		Fields: graphql.Fields{
			"ingeschrevenPersoon": {
				Type: ingeschrevenPersoonType,
				Args: graphql.FieldConfigArgument{
					"bsn": {Type: graphql.NewNonNull(bsnScalar)},
				},
				Resolve: func(p graphql.ResolveParams) (interface{}, error) {
					ctx := p.Context
					_, span := tracer.Start(ctx, "resolve.ingeschrevenPersoon")
					defer span.End()

					bsn, _ := p.Args["bsn"].(string)
					citizen, exists := store[bsn]
					if !exists {
						return nil, nil
					}
					// The Betrokkene this query is about. Recorded here, at
					// the point the bron actually looks the person up, so the
					// LDV record describes the processing rather than the
					// request that asked for it.
					queryFactsFrom(ctx).noteSubject(bsn)
					return citizen, nil
				},
			},
			"btwRegistratie": btwRegistratieField(tracer, companies, now),
		},
	})

	// AangifteIH is only reachable through the interface's ResolveType, so
	// register it explicitly — otherwise `... on AangifteIH` fragments fail
	// with 'Unknown type'.
	return graphql.NewSchema(graphql.SchemaConfig{
		Query: queryType,
		Types: []graphql.Type{aangifteIHType},
	})
}

// ── OTel setup ────────────────────────────────────────────────────────────────

func initTracer(ctx context.Context) (func(context.Context) error, error) {
	endpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
	if endpoint == "" {
		endpoint = "localhost:4317"
	}
	serviceName := os.Getenv("OTEL_SERVICE_NAME")
	if serviceName == "" {
		serviceName = "graphql-server"
	}

	exp, err := otlptracegrpc.New(ctx, otlpTraceOptions(endpoint)...)
	if err != nil {
		return nil, err
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(serviceName)),
	)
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

// ── HTTP server ───────────────────────────────────────────────────────────────

// newMux builds the routing tree for the GraphQL server. Extracted from
// main so integration tests can wire the handlers to an httptest.Server
// without starting the real listener. Schema + tracer are constructed by
// main and injected here; loading mock data + env-reads stay in main.
func newMux(schema *graphql.Schema, tracer trace.Tracer, logbook *sourceLogbook, publishers ...http.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	if len(publishers) > 0 && publishers[0] != nil {
		mux.Handle("/.well-known/gbo", publishers[0])
	}

	// Both UIs off: the ones graphql-go/handler bundles are GraphiQL 0.11 and
	// the retired Prisma GraphQL Playground, neither of which can build a
	// query by clicking or draw the schema. The playground lives in the
	// developer-portal now (/playground there, one page for every bron), so
	// this server serves GraphQL and nothing else. Introspection needs no
	// flag — graphql-go answers __schema/__type queries unconditionally, which
	// is what the portal's Schema tab reads.
	gqlHandler := handler.New(&handler.Config{
		Schema:     schema,
		Pretty:     true,
		GraphiQL:   false,
		Playground: false,
	})

	// Wrap with OTel span
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		ctx, span := tracer.Start(r.Context(), "graphql.query")
		defer span.End()
		// The FSC-Inway proxies the Fsc-Transaction-Id through to the
		// backend. Store it as a span attribute so the dev-portal can use a
		// tag lookup to correlate the graphql trace with the adapter and pdp
		// traces (the FSC Inway sends the PDP no traceparent).
		if txID := r.Header.Get("Fsc-Transaction-Id"); txID != "" {
			span.SetAttributes(attribute.String("gbo.fsc.transaction_id", txID))
		}

		if logbook == nil {
			gqlHandler.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// The records are made durable in the local spool before this handler
		// returns, so the answer no longer has to be held back waiting on the
		// logbook. It is still buffered, because a record that cannot even be
		// spooled means the processing is unrecorded, and that must not be
		// answered with data.
		start := time.Now().UTC()
		factsCtx, facts := withQueryFacts(ctx)
		buffered := newBufferedResponse()
		gqlHandler.ServeHTTP(buffered, r.WithContext(factsCtx))

		if err := logbook.logQuery(factsCtx, r, facts, start, buffered.status); err != nil {
			http.Error(w, "the source query could not be logged; withholding the response", http.StatusInternalServerError)
			return
		}
		buffered.flushTo(w)
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	return mux
}

// fatal logs and ends the process. main is the only place in this service
// that exits; everything else returns an error.
func fatal(msg string, err error) {
	slog.Error(msg, "err", err.Error())
	os.Exit(1)
}

func main() {
	serviceName := getEnv("OTEL_SERVICE_NAME", "graphql-server")
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", serviceName))
	cfg, err := loadConfig()
	if err != nil {
		fatal("loading configuration from environment", err)
	}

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

	tracer := otel.Tracer("graphql-server")

	store, err := loadMockData(cfg.MockDataPath)
	if err != nil {
		fatal("loading mock data", err)
	}

	companies, err := loadCompanies(cfg.CompaniesPath)
	if err != nil {
		fatal("loading mock companies", err)
	}

	schema, err := buildSchema(tracer, store, companies, time.Now)
	if err != nil {
		fatal("building schema", err)
	}
	publisher, err := loadSourceMetadataPublisher(cfg)
	if err != nil {
		fatal("loading source metadata publisher", err)
	}
	// Either this bron is part of an LDV chain and cannot start without its
	// logbook, or it is not and writes no records. The unsecured demo source
	// runs the same image with no LDV_LOGBOOK_URL and takes the second path.
	client, err := ldv.New(ldv.Config{
		ServiceName:  serviceName,
		LogbookURL:   os.Getenv("LDV_LOGBOOK_URL"),
		WriteToken:   os.Getenv("LDV_WRITE_TOKEN"),
		PseudonymKey: os.Getenv("LDV_SUBJECT_PSEUDONYM_KEY"),
	})
	if err != nil {
		fatal("configuring the logboek client", err)
	}
	if client == nil {
		slog.Warn("no LDV_LOGBOOK_URL configured; this bron writes no Logboek Dataverwerkingen records")
	}

	// A local spool: the record is made durable here and delivered to the
	// logbook afterwards. Withholding a response never un-processed anything,
	// so what matters is that the record cannot be lost — and the logbook
	// stops being on the critical path of every request.
	if client != nil {
		outbox, err := ldv.OpenOutbox(getEnv("LDV_OUTBOX_PATH", "/data/ldv-outbox.jsonl"), client)
		if err != nil {
			fatal("opening the LDV outbox", err)
		}
		defer func() { _ = outbox.Close() }()
		client.UseOutbox(outbox)
		if pending, err := outbox.Pending(ctx); err == nil && pending > 0 {
			slog.Info("LDV records waiting from a previous run", "pending", pending)
		}
		go outbox.Run(ctx, ldvDeliveryInterval)
	}

	logbook := newSourceLogbook(client, cfg.LDVQuery)

	var mux *http.ServeMux
	if publisher == nil {
		mux = newMux(&schema, tracer, logbook)
	} else {
		mux = newMux(&schema, tracer, logbook, publisher)
	}

	srv := &http.Server{
		Addr:              net.JoinHostPort(cfg.APIListenHost, cfg.Port),
		Handler:           otelhttp.NewHandler(withAccessLog(mux), "graphql-server", otelhttp.WithFilter(filters.Not(filters.Path("/health")))),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	servers := []*http.Server{srv}
	if cfg.MetadataPort != "" {
		if publisher == nil {
			fatal("FSC_METADATA_PORT is set", errors.New("there is no source metadata to serve (GBO_SOURCE_METADATA_PATH)"))
		}
		servers = append(servers, &http.Server{
			Addr:              net.JoinHostPort(cfg.FSCListenHost, cfg.MetadataPort),
			Handler:           otelhttp.NewHandler(withAccessLog(newMetadataMux(publisher)), "graphql-server", otelhttp.WithFilter(filters.Not(filters.Path("/health")))),
			ReadHeaderTimeout: readHeaderTimeout,
		})
	}
	serve(servers...)
}

// serve runs the servers until the process is asked to stop, then drains
// them. Without this a SIGTERM (stopping the AppHost, a Kubernetes rollout)
// killed in-flight requests outright.
func serve(servers ...*http.Server) {
	for _, srv := range servers {
		go func() {
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				fatal("listen and serve", err)
			}
		}()
		slog.Info("listening", "addr", srv.Addr)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	stop()

	slog.Info("shutting down")
	drainCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(drainCtx); err != nil {
			slog.Warn("drain did not finish; closing remaining connections", "addr", srv.Addr, "err", err.Error())
			_ = srv.Close()
		}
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
