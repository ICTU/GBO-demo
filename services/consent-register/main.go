package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	ldv "gbo-demo/ldv-client"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"consent-register/activities"
	"consent-register/logbookreader"
	"consent-register/refresh"
	"consent-register/usageindex"
	"consent-register/uses"

	"github.com/google/uuid"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp/filters"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
)

// ScopeEntry is one source's part of a consent. It lives in the refresh core,
// which signs it again.
type ScopeEntry = refresh.ScopeEntry

// Consent stores only the consent-portal-specific subject reference. The
// encrypted values per party are accepted transiently while issuing the signed
// consent token, but are never assigned to this persisted model.
//
// A consent given through the pushed authorization flow also keeps the
// SHA-256 of its refresh token and the FSC peer of the client the token was
// issued to (package refresh). Neither is part of any answer.
type Consent struct {
	ConsentID        string       `json:"consent_id"`
	Status           string       `json:"status"`
	SubjectRef       string       `json:"subject_ref"`
	DienstverlenrOIN string       `json:"dienstverlener_oin"`
	Scopes           []string     `json:"scopes"`
	ScopeEntries     []ScopeEntry `json:"scope_entries,omitempty"`
	UseCase          string       `json:"use_case"`
	CreatedAt        time.Time    `json:"created_at"`
	ValidUntil       time.Time    `json:"valid_until"`

	RefreshTokenHash []byte `json:"-"`
	ClientPeer       string `json:"-"`
}

// errNotRevocable is what ConsentStore.Revoke returns for a consent that is
// no longer active: it was revoked already, or its validity has passed.
// Revoking it again would turn an expired consent into a revoked one and log
// a withdrawal that never happened.
var errNotRevocable = errors.New("consent is revoked or expired and cannot be revoked")

// revocableAt says whether the consent is still active at now: not revoked,
// and valid until after now. PostgreSQLStore.Revoke puts the same rule in its
// UPDATE.
func (c *Consent) revocableAt(now time.Time) bool {
	return c.Status != "REVOKED" && c.ValidUntil.After(now)
}

// defaultValiditySeconds is the consent lifetime when the request does not
// specify one. validity_seconds (a duration) is converted once at creation
// into valid_until (an absolute timestamp); the chain only uses valid_until.
const defaultValiditySeconds = 365 * 24 * 60 * 60 // 1 year

// readHeaderTimeout bounds how long a client may take to send its request
// headers, so a stalled connection cannot hold a handler open.
const readHeaderTimeout = 10 * time.Second

// shutdownTimeout bounds the drain after SIGTERM: stop accepting, let
// in-flight requests finish, then close whatever is left.
const shutdownTimeout = 15 * time.Second

// ldvDeliveryInterval is how often the LDV spool is drained.
const ldvDeliveryInterval = 2 * time.Second

type config struct {
	Port string
	// StatusPort is the listener published as an FSC service; it serves
	// only the status lookup (status.go).
	StatusPort  string
	StatusPeers map[string]bool
	// FSCListenHost is the host the status listener binds to. Empty: every
	// interface. The AppHost names this container on the network it shares
	// only with cr-inway, so nothing but the Inway reaches the listener
	// (docs/fsc-service-isolation.md).
	FSCListenHost string
	// Store is storeMemory or storePostgres.
	Store          string
	DatabaseURL    string
	SigningKeyPath string
	// SigningKeyID, when empty, is derived from the signing key.
	SigningKeyID  string
	TokenIssuer   string
	TokenAudience string
	// ProofLifetime bounds how long one consent proof is valid
	// (CONSENT_PROOF_LIFETIME, a duration such as 5m; default
	// defaultProofLifetime). Zero means a proof is valid until its consent
	// ends.
	ProofLifetime time.Duration
	// UsageIndexURL is the register Outway's grant link for the lookup
	// service of the data usage index. Without it the register answers
	// every uses request with the index-unavailable notice.
	UsageIndexURL string
	// UsesTimeout bounds one GET /consents/{id}/uses answer as a whole.
	UsesTimeout time.Duration
	// UsageSources names the source behind each logbook ID, and
	// UsageServiceProviders the party behind each OIN (parseSources).
	UsageSources          map[string]string
	UsageServiceProviders map[string]string
	// UsageReadServices maps a logbook ID to the register Outway's grant
	// link for that source's read service: logbook ID=URL pairs. A
	// registration whose logbook ID is not in it gives no use.
	UsageReadServices map[string]string
	// ActivityRegisterPath is the register file that describes the activity
	// URIs of a use (CONSENT_ACTIVITY_REGISTER_PATH).
	ActivityRegisterPath string
}

const (
	storeMemory   = "memory"
	storePostgres = "postgres"
)

// defaultProofLifetime is the lifetime of a consent proof when
// CONSENT_PROOF_LIFETIME is unset: short enough that a leaked proof, or one
// signed with a replaced signing key of this register, stops counting within
// minutes, while the client refreshes the proof with its refresh token for as
// long as the consent runs. The bound is about this register's key only: the
// encrypted values in a proof keep the BSNk key version each source had when
// they were made, until a refresh makes them again.
const defaultProofLifetime = 5 * time.Minute

func loadConfig() (config, error) {
	cfg := config{
		Port:           getEnv("PORT", "4002"),
		StatusPort:     getEnv("STATUS_PORT", "4012"),
		FSCListenHost:  os.Getenv("FSC_LISTEN_HOST"),
		Store:          os.Getenv("CONSENT_STORE"),
		DatabaseURL:    os.Getenv("DATABASE_URL"),
		SigningKeyPath: os.Getenv("CONSENT_SIGNING_KEY_PATH"),
		SigningKeyID:   os.Getenv("CONSENT_SIGNING_KEY_ID"),
		TokenIssuer:    getEnv("CONSENT_TOKEN_ISSUER", "https://consent-register.gbo.test"),
		TokenAudience:  getEnv("CONSENT_TOKEN_AUDIENCE", "gbo:dvtp:pdp"),
		ProofLifetime:  defaultProofLifetime,

		UsageIndexURL: os.Getenv("DATA_USAGE_INDEX_URL"),
		UsageSources:  parseSources(os.Getenv("CONSENT_USAGE_SOURCES")),

		UsageServiceProviders: parseSources(os.Getenv("CONSENT_USAGE_SERVICE_PROVIDERS")),
		UsageReadServices:     parseSources(os.Getenv("CONSENT_USAGE_READ_SERVICES")),
		ActivityRegisterPath:  os.Getenv("CONSENT_ACTIVITY_REGISTER_PATH"),
	}
	cfg.StatusPeers = make(map[string]bool)
	for _, peer := range strings.Fields(strings.ReplaceAll(os.Getenv("STATUS_PEERS"), ",", " ")) {
		if !fscPeerIDPattern.MatchString(peer) {
			return config{}, fmt.Errorf("STATUS_PEERS: expected a 20-character alphanumeric FSC peer ID, got %q", peer)
		}
		cfg.StatusPeers[peer] = true
	}
	if len(cfg.StatusPeers) == 0 {
		return config{}, errors.New("STATUS_PEERS must list at least one source PDP peer ID")
	}
	if v := os.Getenv("CONSENT_USES_TIMEOUT"); v != "" {
		timeout, err := time.ParseDuration(v)
		if err != nil || timeout <= 0 {
			return config{}, fmt.Errorf("CONSENT_USES_TIMEOUT must be a positive duration, not %q", v)
		}
		cfg.UsesTimeout = timeout
	}
	switch cfg.Store {
	case "":
		cfg.Store = storeMemory
		if cfg.DatabaseURL != "" {
			cfg.Store = storePostgres
		}
	case storeMemory:
		if cfg.DatabaseURL != "" {
			return config{}, errors.New("DATABASE_URL is set but CONSENT_STORE is memory")
		}
	case storePostgres:
		if cfg.DatabaseURL == "" {
			return config{}, errors.New("DATABASE_URL is required with CONSENT_STORE=postgres")
		}
	default:
		return config{}, fmt.Errorf("CONSENT_STORE must be %s or %s, not %q", storeMemory, storePostgres, cfg.Store)
	}
	if cfg.Store == storePostgres && cfg.SigningKeyPath == "" {
		return config{}, errors.New("CONSENT_SIGNING_KEY_PATH is required with a persistent consent store")
	}
	if value := os.Getenv("CONSENT_PROOF_LIFETIME"); value != "" {
		lifetime, err := time.ParseDuration(value)
		// A proof's exp is in whole seconds, so a shorter lifetime
		// would give a proof that has expired when it is issued.
		if err != nil || lifetime < 0 || (lifetime > 0 && lifetime < time.Second) {
			return config{}, fmt.Errorf("CONSENT_PROOF_LIFETIME must be 0 or a duration of at least 1s such as 5m, not %q", value)
		}
		cfg.ProofLifetime = lifetime
	}
	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

type Store struct {
	mu          sync.RWMutex
	consents    map[string]*Consent
	polymorphic map[string]Polymorphic
	// byRefreshToken maps the hex SHA-256 of a refresh token to its consent.
	byRefreshToken map[string]string
	// outbox holds LDV records awaiting delivery, alongside the consents so
	// the two are written under one lock — this store's equivalent of the
	// transaction the Postgres one uses.
	outbox       []OutboxEntry
	nextOutboxID int64
}

type ConsentFilter struct {
	SubjectRef string
	Scope      string
	Status     string
}

// ConsentStore is the consent register's storage, and — deliberately — its
// LDV outbox as well.
//
// The two live together because a consent and the record of the processing
// that created it must be written atomically. A file spool is durable but is a
// second store, and two stores cannot be committed together: there would
// always be a window in which a consent exists that nothing logged, or a
// record describes a mutation that never happened.
type ConsentStore interface {
	// Create stores a consent and its LDV record in one transaction.
	Create(ctx context.Context, consent *Consent, record []byte) error
	List(ctx context.Context, filter ConsentFilter) ([]*Consent, error)
	Get(ctx context.Context, consentID string) (*Consent, bool, error)
	// Revoke revokes a consent that is still active at now, and stores its
	// record in one transaction. The record is built from the revoked
	// consent, hence the function. A consent that is revoked already or has
	// expired is left as it is, with no record: errNotRevocable.
	Revoke(ctx context.Context, consentID string, now time.Time, record func(*Consent) ([]byte, error)) (*Consent, bool, error)

	// ByRefreshToken returns the consent whose refresh token has this
	// SHA-256, and whether there is one.
	ByRefreshToken(ctx context.Context, tokenHash []byte) (*Consent, bool, error)

	// AppendRecord stores a record with nothing to be atomic with — the
	// operations that read rather than mutate.
	AppendRecord(ctx context.Context, record []byte) error
	// PendingRecords returns spooled records oldest first.
	PendingRecords(ctx context.Context, limit int) ([]OutboxEntry, error)
	// MarkDelivered removes a record the logbook has accepted.
	MarkDelivered(ctx context.Context, id int64) error

	// PolymorphicFor returns the polymorphic values kept for a subject
	// reference, and whether there are any.
	PolymorphicFor(ctx context.Context, subjectRef string) (Polymorphic, bool, error)
	// KeepPolymorphic keeps the polymorphic values for a subject reference.
	// A reference keeps the first pair it got: two first consents given at
	// once both activate, and either pair serves.
	KeepPolymorphic(ctx context.Context, subjectRef string, values Polymorphic) error
}

// Polymorphic is what BSNk returned when the portal activated a citizen: the
// polymorphic identity and the polymorphic pseudonym. Only the portal can use
// them, and only by asking BSNk to transform them for a party. The register
// keeps them, under the portal's reference to the citizen, so that the portal
// activates a citizen once and not at every consent.
//
// They are never part of a consent: no consent, list or status answer
// carries them.
type Polymorphic struct {
	PI string `json:"pi"`
	PP string `json:"pp"`
}

// OutboxEntry is one spooled record awaiting delivery.
type OutboxEntry struct {
	ID     int64
	Record []byte
}

func NewStore() *Store {
	return &Store{
		consents:       make(map[string]*Consent),
		polymorphic:    make(map[string]Polymorphic),
		byRefreshToken: make(map[string]string),
	}
}

func (s *Store) PolymorphicFor(_ context.Context, subjectRef string) (Polymorphic, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	values, ok := s.polymorphic[subjectRef]
	return values, ok, nil
}

func (s *Store) KeepPolymorphic(_ context.Context, subjectRef string, values Polymorphic) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, kept := s.polymorphic[subjectRef]; !kept {
		s.polymorphic[subjectRef] = values
	}
	return nil
}

func (s *Store) Create(_ context.Context, consent *Consent, record []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// One lock covers both, which is this store's equivalent of the
	// transaction the Postgres one uses.
	s.consents[consent.ConsentID] = consent
	if len(consent.RefreshTokenHash) > 0 {
		s.byRefreshToken[hex.EncodeToString(consent.RefreshTokenHash)] = consent.ConsentID
	}
	s.appendLocked(record)

	return nil
}

// appendLocked spools a record. The caller holds the lock.
func (s *Store) appendLocked(record []byte) {
	if len(record) == 0 {
		return
	}
	s.nextOutboxID++
	s.outbox = append(s.outbox, OutboxEntry{ID: s.nextOutboxID, Record: record})
}

func (s *Store) AppendRecord(_ context.Context, record []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendLocked(record)
	return nil
}

func (s *Store) PendingRecords(_ context.Context, limit int) ([]OutboxEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit > len(s.outbox) {
		limit = len(s.outbox)
	}
	return append([]OutboxEntry(nil), s.outbox[:limit]...), nil
}

func (s *Store) MarkDelivered(_ context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for index, entry := range s.outbox {
		if entry.ID == id {
			s.outbox = append(s.outbox[:index], s.outbox[index+1:]...)
			return nil
		}
	}
	return nil
}

func (s *Store) List(_ context.Context, filter ConsentFilter) ([]*Consent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]*Consent, 0)

	for _, consent := range s.consents {
		if filter.SubjectRef != "" && consent.SubjectRef != filter.SubjectRef {
			continue
		}

		if filter.Status != "" && consent.Status != filter.Status {
			continue
		}

		if filter.Scope != "" {
			hasScope := false

			for _, scope := range consent.Scopes {
				if scope == filter.Scope {
					hasScope = true

					break
				}
			}

			if !hasScope {
				continue
			}
		}

		result = append(result, consent)
	}

	return result, nil
}

func (s *Store) Get(_ context.Context, consentID string) (*Consent, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	consent, ok := s.consents[consentID]

	return consent, ok, nil
}

func (s *Store) Revoke(_ context.Context, consentID string, now time.Time, record func(*Consent) ([]byte, error)) (*Consent, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	consent, ok := s.consents[consentID]
	if !ok {
		return nil, false, nil
	}
	if !consent.revocableAt(now) {
		return nil, true, errNotRevocable
	}

	revoked := *consent
	revoked.Status = "REVOKED"
	encoded, err := record(&revoked)
	if err != nil {
		return nil, false, err
	}
	*consent = revoked
	s.appendLocked(encoded)

	return consent, true, nil
}

// ByRefreshToken returns a copy of the consent a refresh token belongs to.
func (s *Store) ByRefreshToken(_ context.Context, tokenHash []byte) (*Consent, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	consent, ok := s.consents[s.byRefreshToken[hex.EncodeToString(tokenHash)]]
	if !ok {
		return nil, false, nil
	}
	copied := *consent
	return &copied, true, nil
}

func corsHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func initTracer() func(context.Context) error {
	endpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
	if endpoint == "" {
		return func(ctx context.Context) error { return nil }
	}
	serviceName := os.Getenv("OTEL_SERVICE_NAME")
	if serviceName == "" {
		serviceName = "consent-register"
	}
	exp, err := otlptracegrpc.New(context.Background(), otlpTraceOptions(endpoint)...)
	if err != nil {
		slog.Error("otel exporter init failed", "err", err.Error())
		return func(ctx context.Context) error { return nil }
	}
	res, _ := resource.New(context.Background(),
		resource.WithAttributes(semconv.ServiceName(serviceName)),
	)
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp, sdktrace.WithBatchTimeout(100*time.Millisecond)),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{},
	))
	return tp.Shutdown
}

// newMux builds the routing tree with the given store. Extracted from main
// so integration tests can wire the handlers to an httptest.Server without
// starting the real listener.
func newMux(store ConsentStore, issuer *ConsentIssuer, logbook *registerLogbook, usage uses.Service) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, issuer.JWKS())
	})

	mux.HandleFunc("/consents", handleConsents(store, issuer, logbook))

	mux.HandleFunc("/consents/", handleConsentByID(store, logbook, handleConsentUses(store, logbook, usage)))

	mux.HandleFunc("/subjects/", handlePolymorphic(store))

	mux.HandleFunc("/proofs/refresh/check", handleRefreshCheck(store))
	mux.HandleFunc("/proofs/refresh", handleRefreshSign(store, issuer, logbook))

	return mux
}

// handleConsents serves the collection: recording a new consent, and the
// citizen listing. Split out of newMux because a routing tree that also
// contains the handlers grows past what anyone can read at once — and past
// what gocyclo tolerates.
func handleConsents(store ConsentStore, issuer *ConsentIssuer, logbook *registerLogbook) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now().UTC()
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		switch r.Method {
		case http.MethodPost:
			createConsent(w, r, store, issuer, logbook, start)

		case http.MethodGet:
			// GET /consents?subject_ref=<portal-pseudonym>&scope=<scope>&status=<status>
			// subject_ref exists only for citizen-facing ownership/listing. It
			// is not an authorization input; the PDP uses the signed token.
			//
			// It is also mandatory. Without it this route read and returned
			// every citizen's consents — a Dataverwerking about all of them at
			// once, logged as none, because there was no single Betrokkene to
			// name. Nothing asks for that listing; the portal always scopes to
			// one citizen.
			subjectRef := r.URL.Query().Get("subject_ref")
			if strings.TrimSpace(subjectRef) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error": "subject_ref is required; an unscoped listing would read every citizen's consents",
				})
				return
			}
			scope := r.URL.Query().Get("scope")
			statusFilter := r.URL.Query().Get("status")
			result, err := store.List(r.Context(), ConsentFilter{
				SubjectRef: subjectRef,
				Scope:      scope,
				Status:     statusFilter,
			})
			if err != nil {
				slog.Error("list consents", "err", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list consents"})

				return
			}

			// Showing a citizen their own consents is a Dataverwerking too.
			// A listing without a subject_ref is an operational query rather
			// than inzage by a Betrokkene, and names nobody to log.
			if err := logbook.logConsentOperation(r.Context(), store, r,
				consentListActivity, "dataverwerking.toestemming-inzage",
				subjectRef, start, http.StatusOK,
				map[string]any{"dpl.gbo.consentCount": len(result)}); err != nil {
				refuseUnlogged(w)
				return
			}

			writeJSON(w, http.StatusOK, result)

		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}
}

// createConsent records a consent and issues its first proof: POST /consents.
//
// When the request names the FSC peer of the client (client_peer, the pushed
// authorization flow), the answer also carries a refresh token for that peer,
// and the consent keeps the token's SHA-256 and the peer. The encrypted values
// are signed into the proof and kept nowhere, with or without a client peer.
func createConsent(w http.ResponseWriter, r *http.Request, store ConsentStore, issuer *ConsentIssuer, logbook *registerLogbook, start time.Time) {
	var req struct {
		EncryptedSubject map[string]EncryptedSubject `json:"encrypted_subject"`
		SubjectRef       string                      `json:"subject_ref"`
		DienstverlenrOIN string                      `json:"dienstverlener_oin"`
		Scopes           []string                    `json:"scopes"`
		ScopeEntries     []ScopeEntry                `json:"scope_entries"`
		UseCase          string                      `json:"use_case"`
		ValiditySeconds  int                         `json:"validity_seconds"` // optional; consent lifetime
		// ClientPeer is the FSC peer the refresh token is bound to: the
		// client that pushed the request and redeems the code. Optional.
		ClientPeer string `json:"client_peer"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := validateEncryptedSubject(req.EncryptedSubject); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.SubjectRef == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "subject_ref is required"})
		return
	}
	if req.DienstverlenrOIN == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "dienstverlener_oin is required"})
		return
	}
	if req.ClientPeer != "" && !fscPeerIDPattern.MatchString(req.ClientPeer) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "client_peer is not an FSC peer ID of 20 characters"})
		return
	}
	validity := req.ValiditySeconds
	if validity <= 0 {
		validity = defaultValiditySeconds
	}
	// When scope_entries provided, derive flat scopes list for backward compat
	scopes := req.Scopes
	if len(req.ScopeEntries) > 0 {
		seen := make(map[string]bool)
		scopes = nil
		for _, se := range req.ScopeEntries {
			if !seen[se.ScopeID] {
				seen[se.ScopeID] = true
				scopes = append(scopes, se.ScopeID)
			}
		}
	}
	now := time.Now().UTC()
	c := &Consent{
		ConsentID:        "c-" + uuid.New().String(),
		Status:           "ACTIVE",
		SubjectRef:       req.SubjectRef,
		DienstverlenrOIN: req.DienstverlenrOIN,
		Scopes:           scopes,
		ScopeEntries:     req.ScopeEntries,
		UseCase:          req.UseCase,
		CreatedAt:        now,
		ValidUntil:       now.Add(time.Duration(validity) * time.Second),
	}
	var refreshToken string
	if req.ClientPeer != "" {
		token, hash, err := refresh.NewToken()
		if err != nil {
			slog.Error("issue refresh token", "consent_id", c.ConsentID, "err", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue refresh token"})
			return
		}
		refreshToken = token
		c.RefreshTokenHash = hash
		c.ClientPeer = req.ClientPeer
	}
	consentToken, expiresAt, err := issuer.Sign(*c, req.EncryptedSubject)
	if err != nil {
		slog.Error("sign consent token", "consent_id", c.ConsentID, "err", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue consent token"})
		return
	}
	// Recording a consent is itself a Dataverwerking of the GBO
	// voorziening. The record is built here and stored in the same
	// transaction as the consent, so neither can exist without the
	// other — a consent nothing logged, or a record for a consent
	// that was never created.
	//
	// It names the Betrokkene by the portal-scoped reference the
	// register stores, never by an encrypted value, which exists here
	// only inside the signed token.
	record, err := logbook.buildRecord(r,
		consentGrantActivity, "dataverwerking.toestemming-verlenen",
		c.SubjectRef, start, http.StatusCreated,
		map[string]any{
			"dpl.gbo.consentId": c.ConsentID,
		})
	if err != nil {
		slog.Error("build consent record", "err", err.Error())
		refuseUnlogged(w)
		return
	}
	if err := store.Create(r.Context(), c, record); err != nil {
		slog.Error("create consent", "err", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store consent"})
		return
	}

	writeJSON(w, http.StatusCreated, struct {
		*Consent
		ConsentToken string `json:"consent_token"`
		// ExpiresAt is the exp of the proof, so a caller need not parse it.
		ExpiresAt    time.Time `json:"expires_at"`
		RefreshToken string    `json:"refresh_token,omitempty"`
	}{Consent: c, ConsentToken: consentToken, ExpiresAt: expiresAt, RefreshToken: refreshToken})
}

// handleConsentByID serves a single consent: its detail and its revocation.
func handleConsentByID(store ConsentStore, logbook *registerLogbook, usesHandler func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now().UTC()
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		id := strings.TrimPrefix(r.URL.Path, "/consents/")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing consent_id"})
			return
		}

		// GET /consents/{id}/uses: when the consent was used (uses_http.go).
		if consentID, ok := strings.CutSuffix(id, "/uses"); ok && consentID != "" && !strings.Contains(consentID, "/") {
			usesHandler(w, r, consentID)
			return
		}

		// The status lookup is not served here: it has a listener of its own,
		// reached over FSC (status.go).
		if strings.Contains(id, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}

		switch r.Method {
		case http.MethodGet:
			c, ok, err := store.Get(r.Context(), id)
			if err != nil {
				slog.Error("get consent", "err", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not get consent"})

				return
			}

			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "consent not found"})

				return
			}

			if err := logbook.logConsentOperation(r.Context(), store, r,
				consentListActivity, "dataverwerking.toestemming-inzage",
				c.SubjectRef, start, http.StatusOK,
				map[string]any{"dpl.gbo.consentId": c.ConsentID}); err != nil {
				refuseUnlogged(w)
				return
			}

			writeJSON(w, http.StatusOK, c)

		case http.MethodDelete:
			// The record is built from the revoked consent, so it can only be
			// assembled once the revocation has happened — and it is written
			// in the same transaction, so it cannot happen without a record.
			c, ok, err := store.Revoke(r.Context(), id, start, func(revoked *Consent) ([]byte, error) {
				return logbook.buildRecord(r,
					consentRevokeActivity, "dataverwerking.toestemming-intrekken",
					revoked.SubjectRef, start, http.StatusOK,
					map[string]any{
						"dpl.gbo.consentId": revoked.ConsentID,
					})
			})
			if errors.Is(err, errNotRevocable) {
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":  err.Error(),
					"reason": "CONSENT_NOT_REVOCABLE",
				})

				return
			}
			if err != nil {
				slog.Error("revoke consent", "err", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke consent"})

				return
			}

			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "consent not found"})

				return
			}

			writeJSON(w, http.StatusOK, c)

		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}
}

// fatal logs and ends the process. main is the only place in this service
// that exits; everything else returns an error.
func fatal(msg string, err error) {
	slog.Error(msg, "err", err.Error())
	os.Exit(1)
}

func main() {
	serviceName := getEnv("OTEL_SERVICE_NAME", "consent-register")
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", serviceName))

	cfg, err := loadConfig()
	if err != nil {
		fatal("loading configuration from environment", err)
	}

	shutdown := initTracer()
	defer func() { _ = shutdown(context.Background()) }()

	store, closeStore, err := openConsentStore(context.Background(), cfg)
	if err != nil {
		fatal("initialising consent store", err)
	}
	defer closeStore()
	issuer, err := NewConsentIssuer(cfg)
	if err != nil {
		fatal("initialising consent token issuer", err)
	}

	// Either this register is part of GBO's LDV chain and cannot start
	// without its logbook, or it is not and writes no records.
	client, err := ldv.New(ldv.Config{
		ServiceName: serviceName,
		LogbookURL:  os.Getenv("LDV_LOGBOOK_URL"),
		WriteToken:  os.Getenv("LDV_WRITE_TOKEN"),
	})
	if err != nil {
		fatal("configuring the logboek client", err)
	}
	logbook := newRegisterLogbook(client)
	// No file spool here: the outbox lives in the consent store, so a record
	// and the mutation it describes commit together. Delivery runs from there.
	go logbook.runOutbox(context.Background(), store, ldvDeliveryInterval)
	if client == nil {
		slog.Warn("no LDV_LOGBOOK_URL configured; this register writes no Logboek Dataverwerkingen records")
	}

	usage := uses.Service{Sources: cfg.UsageSources, ServiceProviders: cfg.UsageServiceProviders, AnswerTimeout: cfg.UsesTimeout}
	if cfg.UsageIndexURL != "" {
		usage.Index = usageindex.Client{
			URL:  cfg.UsageIndexURL,
			HTTP: &http.Client{Timeout: 3 * time.Second, Transport: otelhttp.NewTransport(http.DefaultTransport)},
		}
	} else {
		slog.Warn("no DATA_USAGE_INDEX_URL configured; the uses of a consent cannot be shown")
	}
	if len(cfg.UsageReadServices) > 0 {
		usage.Logbooks = logbookreader.Client{
			Services: cfg.UsageReadServices,
			HTTP:     &http.Client{Transport: otelhttp.NewTransport(http.DefaultTransport)},
		}
	}

	if cfg.ActivityRegisterPath != "" {
		index, err := activities.Load(cfg.ActivityRegisterPath)
		if err != nil {
			slog.Warn("the register could not be read; every activity is shown as unavailable", "err", err.Error())
		}
		slog.Info("verwerkingsactiviteiten register read", "path", cfg.ActivityRegisterPath, "activities", index.Len())
		usage.Activities = index
	} else {
		slog.Warn("no CONSENT_ACTIVITY_REGISTER_PATH configured; the verwerkingsactiviteiten of a use cannot be described")
	}

	serve(
		&http.Server{
			Addr:              ":" + cfg.Port,
			Handler:           otelhttp.NewHandler(withAccessLog(newMux(store, issuer, logbook, usage)), serviceName, otelhttp.WithFilter(filters.Not(filters.Path("/health")))),
			ReadHeaderTimeout: readHeaderTimeout,
		},
		&http.Server{
			Addr:              net.JoinHostPort(cfg.FSCListenHost, cfg.StatusPort),
			Handler:           otelhttp.NewHandler(withAccessLog(newStatusMux(store, logbook, cfg.StatusPeers)), serviceName, otelhttp.WithFilter(filters.Not(filters.Path("/health")))),
			ReadHeaderTimeout: readHeaderTimeout,
		},
	)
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
