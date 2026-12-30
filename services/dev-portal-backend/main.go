// Package main implements the demo "dev-portal-backend" — the backend of the
// developer-portal frontend. It keeps two things of its own:
//   - scenarios: list of pre-defined (source-controlled in ./scenarios) and
//     user-saved (in /var/scenarios) requests the portal can load.
//   - history: append-only log of runs started from the portal.
//   - runs: one record per demo run, from the gbo.run.* span attributes or
//     posted by a consumer stand-in, streamed on /runs (runs.go).
//
// Besides those it reads what the chain recorded, for the portal's panels:
// PDP decisions from the Authorization Decision Log (with the console
// decision log from Loki), the policy source, FSC transaction logs and the
// Logboek Dataverwerkingen chains. It receives OTLP traces from the collector
// for the live architecture strip, relays the ASI tab's calls to the
// reference QTSP, and, when configured, the revocation and test PID calls to
// the credential issuer (revocation.go, testpid.go).
//
// Plus two passthrough endpoints that expose mock data from other services
// (citizens and organizations) so the builder does not need a separate
// hardcoded list — a single source of truth per dataset.
//
// The backend does NOT proxy the real chain calls. The frontend talks
// directly to consent-portal-backend (issuance) and dienstverlener-backend
// (use). This avoids polluting the trace with an extra hop.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"errors"
	"gbo-demo/dev-portal-backend/internal/lifecycle"
	"gbo-demo/dev-portal-backend/internal/lifecycle/demoapi"
	"gbo-demo/dev-portal-backend/internal/revocation"
	"gbo-demo/dev-portal-backend/internal/runs"
	"gbo-demo/dev-portal-backend/internal/testpid"
	"gbo-demo/dev-portal-backend/internal/testpid/issuerhttp"
	"github.com/google/uuid"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp/filters"
	"net"
	"os/signal"
	"syscall"
)

type config struct {
	Port               string
	VarDir             string
	PredefinedDir      string
	DvtpConsumerPeerID string
	IrConsumerPeerID   string
	CitizensFile       string
	OrganizationsFile  string
	LokiURL            string
	LokiDecisionQuery  string
	PoliciesDir        string
	RulesFile          string
	FscGroupID         string
	FscTxlogPeers      []fscTxlogPeer
	// LdvLogbooks are the Logboek Dataverwerkingen the chain view queries —
	// one per Verantwoordelijke, because that is where LDV puts them.
	LdvLogbooks []ldvLogbook
	// ActivityRegisterPath is the register file that describes the activity
	// URIs in the chain view.
	ActivityRegisterPath string
	LdvReadToken         string
	// ADLDatabaseURL reaches the Authorization Decision Log with a
	// SELECT-only role. Empty leaves the portal without its audit view.
	ADLDatabaseURL string
	// QtspURL reaches the reference QTSP's request API (asi.go). Empty
	// leaves the ASI tab without its form.
	QtspURL string
	// TestPIDOffersURL is the credential issuer's internal offer
	// endpoint (testpid.go). Empty, the default, leaves the portal without
	// its test PID block: anyone who reaches the portal could otherwise get
	// a test PID for any test person.
	TestPIDOffersURL string
	// TestPIDPersonsFile holds the BRP mock persons the issuer's
	// test-pid-source maps to PIDs.
	TestPIDPersonsFile string
	// CredentialIssuerInternalURL is the credential issuer's internal
	// API (revocation.go), where the portal makes offers with a reference
	// and revokes them. Empty, the default, leaves the portal without its
	// revocation panel: the API lets anyone revoke anything.
	CredentialIssuerInternalURL string
	// TestRPInternalURL is the internal API of the test relying party.
	// Empty, the default, leaves the lifecycle block without its
	// presentation form.
	TestRPInternalURL string
	// CredentialIssuerStatusURL is where that issuer serves its status
	// lists (/status/{provider}/{list}).
	CredentialIssuerStatusURL string
	// EudiOffersURL lists the offers the sources publish (the
	// eudi-adapter's /eudi-offers.json).
	EudiOffersURL string
}

const defaultDvtpConsumerPeerID = "99999999900000000300"

// defaultIrConsumerPeerID is the Installatie Register's Peer ID: the consumer
// of every scenario that asks for an LVG scope.
const defaultIrConsumerPeerID = "99999999900000001000"

// fscTxlogPeer describes one FSC-org whose txlog-api we may query.
// Demo shortcut: intra-org internal-cert used as client-cert. See
// handleFscTxlog in fsctxlog.go.
type fscTxlogPeer struct {
	Name        string // display label (edi, bd)
	URL         string
	Cert        string
	Key         string
	CA          string
	SendGroupID bool // txlog-api requires it; the peer-facing Manager derives the group from mTLS
}

func loadConfig() config {
	peers := []fscTxlogPeer{}
	for _, source := range []struct {
		Prefix      string
		Name        string
		SendGroupID bool
	}{
		{Prefix: "EDI", Name: "edi", SendGroupID: true},
		{Prefix: "HV", Name: "hv", SendGroupID: true},
		{Prefix: "IR", Name: "ir", SendGroupID: true},
		{Prefix: "ASIP", Name: "asip", SendGroupID: true},
		{Prefix: "BD", Name: "bd", SendGroupID: true},
		{Prefix: "BD_HV", Name: "bd-via-hv"},
		{Prefix: "BD_EDI", Name: "bd-via-edi"},
		{Prefix: "BD_ASIP", Name: "bd-via-asip"},
	} {
		url := os.Getenv("FSC_TXLOG_" + source.Prefix + "_URL")
		if url == "" {
			continue
		}
		peers = append(peers, fscTxlogPeer{
			Name:        source.Name,
			URL:         url,
			Cert:        os.Getenv("FSC_TXLOG_" + source.Prefix + "_CERT"),
			Key:         os.Getenv("FSC_TXLOG_" + source.Prefix + "_KEY"),
			CA:          os.Getenv("FSC_TXLOG_" + source.Prefix + "_CA"),
			SendGroupID: source.SendGroupID,
		})
	}
	return config{
		Port:                 getEnv("PORT", "4007"),
		VarDir:               getEnv("VAR_DIR", "/var"),
		PredefinedDir:        getEnv("PREDEFINED_DIR", "/scenarios"),
		DvtpConsumerPeerID:   getEnv("DVTP_CONSUMER_PEER_ID", defaultDvtpConsumerPeerID),
		IrConsumerPeerID:     getEnv("IR_CONSUMER_PEER_ID", defaultIrConsumerPeerID),
		CitizensFile:         getEnv("CITIZENS_FILE", "/citizens/citizens.json"),
		OrganizationsFile:    getEnv("ORGANIZATIONS_FILE", "/organizations.json"),
		LokiURL:              getEnv("LOKI_URL", "http://loki:3100"),
		LokiDecisionQuery:    getEnv("LOKI_DECISION_QUERY", `{compose_service="openftv-pdp"} |= "Decision Log"`),
		PoliciesDir:          getEnv("POLICIES_DIR", "/policies"),
		RulesFile:            getEnv("RULES_FILE", "/rules.json"),
		FscGroupID:           getEnv("FSC_GROUP_ID", "fsc-demo"),
		FscTxlogPeers:        peers,
		LdvLogbooks:          parseLdvLogbooks(os.Getenv("LDV_LOGBOOKS")),
		ActivityRegisterPath: os.Getenv("LDV_ACTIVITY_REGISTER_PATH"),
		LdvReadToken:         os.Getenv("LDV_READ_TOKEN"),
		ADLDatabaseURL:       os.Getenv("ADL_DATABASE_URL"),
		QtspURL:              strings.TrimRight(os.Getenv("QTSP_URL"), "/"),
		TestPIDOffersURL:     os.Getenv("TEST_PID_OFFERS_URL"),
		TestPIDPersonsFile:   getEnv("TEST_PID_PERSONS_FILE", "/test-pid-persons/personen.json"),

		CredentialIssuerInternalURL: strings.TrimRight(os.Getenv("CREDENTIAL_ISSUER_INTERNAL_URL"), "/"),
		TestRPInternalURL:           strings.TrimRight(os.Getenv("TEST_RP_INTERNAL_URL"), "/"),
		CredentialIssuerStatusURL:   strings.TrimRight(os.Getenv("CREDENTIAL_ISSUER_STATUS_URL"), "/"),
		EudiOffersURL:               os.Getenv("EUDI_OFFERS_URL"),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// ── HTTP helpers ─────────────────────────────────────────────────────────

func corsHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// ── Scenarios ────────────────────────────────────────────────────────────

// Scenario is the storage shape for both pre-defined and user-saved scenarios.
// expected_outcome is only used for UI labelling, not for runtime comparison.
type Scenario struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Desc            string          `json:"desc"`
	Tab             string          `json:"tab"` // a Tab of developer-portal/src/types.ts: "issuance" | "use" | "eudi-issuance" | "asi-verify"
	ExpectedOutcome string          `json:"expected_outcome,omitempty"`
	UserSaved       bool            `json:"user_saved"`
	Payload         json.RawMessage `json:"payload"`
}

var (
	userScenariosMu sync.RWMutex
)

func userScenariosDir(cfg config) string { return filepath.Join(cfg.VarDir, "scenarios") }

const maxScenarioIDLength = 128

// validScenarioID keeps user-provided IDs to a filename-safe ASCII subset.
// IDs are persisted as <id>.json and must never introduce a path component.
func validScenarioID(id string) bool {
	if id == "" || len(id) > maxScenarioIDLength {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func ensureDir(p string) error {
	return os.MkdirAll(p, 0o755)
}

func loadScenariosFromDir(dir string, userSaved bool) ([]Scenario, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Scenario
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var s Scenario
		if err := json.Unmarshal(data, &s); err != nil {
			continue
		}
		s.UserSaved = userSaved
		if s.ID == "" {
			s.ID = strings.TrimSuffix(e.Name(), ".json")
		}
		out = append(out, s)
	}
	return out, nil
}

// loadPredefinedScenarios injects deployment-specific values into the generic
// source-controlled scenarios. User-saved scenarios deliberately bypass this
// function so custom issuance payloads remain exactly as entered.
func loadPredefinedScenarios(cfg config) ([]Scenario, error) {
	scenarios, err := loadScenariosFromDir(cfg.PredefinedDir, false)
	if err != nil {
		return nil, err
	}
	for i := range scenarios {
		if scenarios[i].Tab != "issuance" {
			continue
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(scenarios[i].Payload, &payload); err != nil {
			return nil, fmt.Errorf("decode predefined scenario %q payload: %w", scenarios[i].ID, err)
		}
		peerID, err := json.Marshal(consumerPeerIDFor(cfg, payload["scopes"]))
		if err != nil {
			return nil, fmt.Errorf("encode DvTP consumer Peer ID: %w", err)
		}
		payload["dienstverlener_oin"] = peerID
		scenarios[i].Payload, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("encode predefined scenario %q payload: %w", scenarios[i].ID, err)
		}
	}
	return scenarios, nil
}

// consumerPeerIDFor picks the consumer a predefined issuance scenario grants
// its consent to. In the demo each source has one consumer: LVG's is the
// Installatie Register, every other scope's is Hypotheek-BV.
func consumerPeerIDFor(cfg config, rawScopes json.RawMessage) string {
	var scopes []string
	_ = json.Unmarshal(rawScopes, &scopes)
	for _, scope := range scopes {
		if strings.HasPrefix(scope, "lvg:") {
			return cfg.IrConsumerPeerID
		}
	}
	return cfg.DvtpConsumerPeerID
}

func handleScenarios(cfg config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		switch r.Method {
		case http.MethodOptions:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			pre, err := loadPredefinedScenarios(cfg)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			userScenariosMu.RLock()
			usr, _ := loadScenariosFromDir(userScenariosDir(cfg), true)
			userScenariosMu.RUnlock()
			result := append([]Scenario{}, pre...)
			result = append(result, usr...)
			if result == nil {
				result = []Scenario{}
			}
			writeJSON(w, http.StatusOK, result)
		case http.MethodPost:
			var s Scenario
			if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
				return
			}
			if s.Name == "" || s.Tab == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and tab required"})
				return
			}
			s.UserSaved = true
			if s.ID == "" {
				s.ID = "user-" + uuid.New().String()[:8]
			}
			if !validScenarioID(s.ID) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scenario id"})
				return
			}
			dir := userScenariosDir(cfg)
			if err := ensureDir(dir); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			userScenariosMu.Lock()
			defer userScenariosMu.Unlock()
			root, err := os.OpenRoot(dir)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			defer func() { _ = root.Close() }()
			data, _ := json.MarshalIndent(s, "", "  ")
			if err := root.WriteFile(s.ID+".json", data, 0o644); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, s)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}
}

func handleScenarioByID(cfg config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		id := strings.TrimPrefix(r.URL.Path, "/scenarios/")
		if !validScenarioID(id) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodDelete {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		userScenariosMu.Lock()
		defer userScenariosMu.Unlock()
		root, err := os.OpenRoot(userScenariosDir(cfg))
		if err != nil {
			if os.IsNotExist(err) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "scenario not found"})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer func() { _ = root.Close() }()
		if err := root.Remove(id + ".json"); err != nil {
			if os.IsNotExist(err) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "scenario not found"})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}

// ── History ──────────────────────────────────────────────────────────────

type HistoryRun struct {
	RunID        string          `json:"run_id"`
	ScenarioName string          `json:"scenario_name"`
	Tab          string          `json:"tab"`
	Payload      json.RawMessage `json:"payload"`
	TraceID      string          `json:"trace_id"`
	Outcome      string          `json:"outcome"` // "allow" | "deny" | "error"
	TS           string          `json:"ts"`
	// Filled for issuance runs: the consent_id the portal-backend returned, so
	// Use-form scenarios can re-use it without the user pasting hex strings.
	ConsentID string `json:"consent_id,omitempty"`
	// Filled by burger-FE bubble-POSTs so the dev-portal can render the
	// actual response body in its result-panel when watching a flow.
	// Self-triggered runs from dev-portal already have the body locally
	// and omit this field.
	Response json.RawMessage `json:"response,omitempty"`
	// Which developer's browser drove this run — the id watch-mode routes on.
	// Empty for a run nobody could attribute, and for pre-sessions entries.
	DemoSession string `json:"demo_session,omitempty"`
}

// upstreamTimeout bounds the calls this service makes to Loki and OPA. These
// handlers previously used http.DefaultClient, which has no timeout: one
// unresponsive upstream hung the request indefinitely.
const upstreamTimeout = 10 * time.Second

// readHeaderTimeout bounds how long a client may take to send its request
// headers, so a stalled connection cannot hold a handler open.
const readHeaderTimeout = 10 * time.Second

// shutdownTimeout bounds the drain after SIGTERM: stop accepting, let
// in-flight requests finish, then close whatever is left.
const shutdownTimeout = 15 * time.Second

// streamGrace is how long ordinary in-flight requests get to finish before
// the SSE streams are ended. Shutdown waits for active requests but does not
// cancel their contexts, so /events and /watch-next would otherwise hold the
// drain open for the full shutdownTimeout on every restart.
const streamGrace = 2 * time.Second

// upstreamClient is the shared client for those calls. The FSC txlog peers
// need their own mTLS clients and build them in fsctxlog.go.
var upstreamClient = &http.Client{Timeout: upstreamTimeout}

var historyMu sync.Mutex

func historyFile(cfg config) string { return filepath.Join(cfg.VarDir, "history.jsonl") }

func appendHistory(cfg config, run HistoryRun) error {
	historyMu.Lock()
	defer historyMu.Unlock()
	if err := ensureDir(cfg.VarDir); err != nil {
		return err
	}
	f, err := os.OpenFile(historyFile(cfg), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	line, _ := json.Marshal(run)
	_, err = fmt.Fprintln(f, string(line))
	return err
}

// readHistory returns the most recent runs, newest first. A non-empty session
// keeps that developer's runs plus every untagged one — same rule watch-mode
// uses: untagged means "nobody could say whose", not "somebody else's".
func readHistory(cfg config, limit int, session string) ([]HistoryRun, error) {
	historyMu.Lock()
	defer historyMu.Unlock()
	data, err := os.ReadFile(historyFile(cfg))
	if err != nil {
		if os.IsNotExist(err) {
			return []HistoryRun{}, nil
		}
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var out []HistoryRun
	for _, ln := range lines {
		if ln == "" {
			continue
		}
		var h HistoryRun
		if err := json.Unmarshal([]byte(ln), &h); err != nil {
			continue
		}
		if session != "" && h.DemoSession != "" && h.DemoSession != session {
			continue
		}
		out = append(out, h)
	}
	// Recent first
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	if out == nil {
		out = []HistoryRun{}
	}
	return out, nil
}

func handleHistory(cfg config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		switch r.Method {
		case http.MethodOptions:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			// ?session=<id> narrows the timeline to one developer's runs;
			// omitted, it returns everything, as any curl here still does.
			runs, err := readHistory(cfg, 100, r.URL.Query().Get("session"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, runs)
		case http.MethodPost:
			var run HistoryRun
			if err := json.NewDecoder(r.Body).Decode(&run); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
				return
			}
			if run.RunID == "" {
				run.RunID = uuid.New().String()
			}
			if run.TS == "" {
				run.TS = time.Now().UTC().Format(time.RFC3339)
			}
			if err := appendHistory(cfg, run); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, run)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}
}

// ── Passthrough: citizens + organizations ────────────────────────────────

// passthroughFile returns the file as-is (the frontend parses it itself).
// Prevents drift: the mockdata files (citizens, organizations) remain the
// single source of truth.
func passthroughFile(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		f, err := os.Open(path)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, f)
	}
}

// ── Decision lookup via Loki ────────────────────────────────────────────

// Next to the ADL (adl.go), the embedded OPA writes one "Decision Log" line
// per evaluation to stdout. Promtail ships them to Loki under the
// {compose_service="openftv-pdp"} label. The line carries the whole
// data.authz document, the policy's per-field detail included, which the ADL
// does not; the dev-portal shows it as observability. Entries are matched on
// the Fsc-Transaction-Id header the Inway passed to the PDP, as the ADL
// lookup does.

type lokiQueryResponse struct {
	Status string `json:"status"`
	Data   struct {
		Result []struct {
			Values [][2]string `json:"values"` // [ts_ns, line]
		} `json:"result"`
	} `json:"data"`
}

// traceIDOf returns the Fsc-Transaction-Id of an OpenFTV decision-log entry:
// the header in input.context.headers, its name in any case.
func traceIDOf(entry map[string]any) string {
	input, _ := entry["input"].(map[string]any)
	ctx, _ := input["context"].(map[string]any)
	headers, _ := ctx["headers"].(map[string]any)
	for name, value := range headers {
		if tid, ok := value.(string); ok && strings.EqualFold(name, "Fsc-Transaction-Id") {
			return tid
		}
	}
	return ""
}

// normalizeDecisionEntry reshapes an OpenFTV decision-log line into the
// entry-shape the dev-portal renders: {path, input, result:{decision,
// context}, decision_id}. OpenFTV logs result = {allow, reason,
// response}; our authz policy puts the legacy {decision, context}
// document (granted[]/denied_fields[]/reason_admin) in `response`, so
// we unwrap it here — the frontend contract stays unchanged.
func normalizeDecisionEntry(entry map[string]any) map[string]any {
	result, _ := entry["result"].(map[string]any)
	if result == nil {
		return entry
	}
	out := map[string]any{
		"decision_id": entry["decision_id"],
		"path":        entry["path"],
		"input":       entry["input"],
		"ts":          entry["timestamp"],
	}
	if resp, ok := result["response"].(map[string]any); ok {
		out["result"] = resp
	} else {
		out["result"] = map[string]any{"decision": result["allow"], "context": map[string]any{}}
	}
	return out
}

// decisionLookback bounds both lookups: plenty for the demo, and it keeps a
// query from scanning a whole store.
const decisionLookback = 30 * time.Minute

const adlQueryTimeout = 5 * time.Second

type decisionsResponse struct {
	Audit  decisionsAudit  `json:"audit"`
	Engine decisionsEngine `json:"engine"`
}

type decisionsAudit struct {
	Records []adlRecord `json:"records"`
	Error   string      `json:"error,omitempty"`
}

type decisionsEngine struct {
	Decisions []map[string]any `json:"decisions"`
	Error     string           `json:"error,omitempty"`
}

// handleDecisions returns what is recorded about the PDP decisions for one
// FSC transaction, from two sources kept apart on purpose:
//
//   - audit: the Authorization Decision Log, the authoritative record. It
//     holds the AuthZEN request and response, so the decision and, on a
//     denial, the reason code: OpenFTV transports nothing more.
//   - engine: the embedded OPA's console decision log from Loki, which also
//     carries the policy's per-field detail (granted[], denied_fields[],
//     steps). Observability: best-effort, short retention, and gone the day
//     the engine stops logging to the console.
//
// Each part reports its own error, so an unreachable Loki or an
// unconfigured ADL empties one block without hiding the other.
func handleDecisions(cfg config, adl adlStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		txID := r.URL.Query().Get("transaction_id")
		if txID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "transaction_id query param required"})
			return
		}
		since := time.Now().Add(-decisionLookback)
		out := decisionsResponse{
			Audit:  decisionsAudit{Records: []adlRecord{}},
			Engine: decisionsEngine{Decisions: []map[string]any{}},
		}

		// part=audit or part=engine asks for one part only, so a caller can
		// fetch each on its own schedule: the decision of record never waits
		// on Loki, and the engine detail never waits on the ADL.
		part := r.URL.Query().Get("part")

		if part != "engine" {
			out.Audit = auditPart(r.Context(), adl, txID, since)
		}
		if part == "audit" {
			writeJSON(w, http.StatusOK, out)
			return
		}

		entries, err := lokiDecisionsForTrace(r.Context(), cfg, txID, since)
		if err != nil {
			out.Engine.Error = err.Error()
		} else {
			for _, e := range entries {
				out.Engine.Decisions = append(out.Engine.Decisions, normalizeDecisionEntry(e))
			}
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// lokiDecisionsForTrace pulls every "Decision Log" line since `since` that
// matches the given Fsc-Transaction-Id and returns the parsed entries in
// chronological order (oldest first), deduplicated by decision_id.
//
// There is no rule-by-rule evaluation trace next to it: OpenFTV exposes no
// explain API, and replaying a recorded input would not reproduce the
// decision, because the policy fetches the consent status over the network
// while it evaluates. The per-field steps in the decision document are the
// explanation this portal gives.
func lokiDecisionsForTrace(ctx context.Context, cfg config, traceID string, since time.Time) ([]map[string]any, error) {
	now := time.Now()
	expr := cfg.LokiDecisionQuery
	u := fmt.Sprintf("%s/loki/api/v1/query_range?query=%s&start=%d&end=%d&limit=500&direction=forward",
		cfg.LokiURL, url.QueryEscape(expr), since.UnixNano(), now.UnixNano())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := upstreamClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("loki unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("loki %d: %s", resp.StatusCode, string(body))
	}
	var lr lokiQueryResponse
	if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
		return nil, fmt.Errorf("loki decode: %w", err)
	}
	type stamped struct {
		ts  string
		raw map[string]any
	}
	var rows []stamped
	for _, stream := range lr.Data.Result {
		for _, v := range stream.Values {
			var entry map[string]any
			if json.Unmarshal([]byte(repairDockerSplits(v[1])), &entry) != nil {
				continue
			}
			if traceIDOf(entry) == traceID {
				rows = append(rows, stamped{ts: v[0], raw: entry})
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ts < rows[j].ts })
	seen := make(map[string]bool)
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		id, _ := r.raw["decision_id"].(string)
		if id != "" && seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, r.raw)
	}
	return out, nil
}

// handleRules serves the pre-generated rules.json (per rule its rule_id,
// regime, package, covers_types, covers_fields and services) with each rule's Rego
// source, so the dev-portal's rule panel shows what the rule checks: the
// rule itself is the explanation. OpenFTV PDP has no data-API to evaluate
// data.gbo.rules live, so the file is generated from the Rego sources by
// scripts/gen-rules-json.sh (CI checks freshness).
func handleRules(cfg config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		rules, err := readRules(cfg.RulesFile)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		policies, err := readPolicyFiles(cfg.PoliciesDir)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "read policies: " + err.Error()})
			return
		}
		out := make([]map[string]any, 0, len(rules))
		for _, rule := range rules {
			if pkg, ok := rule["package"].(string); ok {
				if p, found := policyDeclaring(policies, pkg); found {
					rule["source_id"] = p.ID
					rule["source"] = p.Raw
				}
			}
			out = append(out, rule)
		}
		sort.Slice(out, func(i, j int) bool {
			return fmt.Sprint(out[i]["rule_id"]) < fmt.Sprint(out[j]["rule_id"])
		})
		writeJSON(w, http.StatusOK, out)
	}
}

// readRules reads rules.json: { "<package>": {rule_id, regime, package, ...} }.
func readRules(path string) ([]map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("rules.json unreadable (run scripts/gen-rules-json.sh): %w", err)
	}
	var byPackage map[string]map[string]any
	if err := json.Unmarshal(raw, &byPackage); err != nil {
		return nil, fmt.Errorf("rules.json decode: %w", err)
	}
	rules := make([]map[string]any, 0, len(byPackage))
	for _, rule := range byPackage {
		rules = append(rules, rule)
	}
	return rules, nil
}

// policyDeclaring returns the file that declares the given Rego package.
func policyDeclaring(policies []policyFile, pkg string) (policyFile, bool) {
	decl := regexp.MustCompile(`(?m)^package\s+` + regexp.QuoteMeta(pkg) + `\s*$`)
	for _, p := range policies {
		if decl.MatchString(p.Raw) {
			return p, true
		}
	}
	return policyFile{}, false
}

// policyFile is one Rego source file read from the policies directory.
type policyFile struct {
	ID  string // path relative to the policies dir, e.g. "gbo/engine.rego"
	Raw string
}

// readPolicyFiles walks cfg.PoliciesDir and reads every .rego file.
// Replaces OPA's /v1/policies listing: the OpenFTV PDP has no policy
// introspection API, so the dev-portal reads the same files the engine
// has mounted.
func readPolicyFiles(dir string) ([]policyFile, error) {
	var out []policyFile
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".rego") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		out = append(out, policyFile{ID: filepath.ToSlash(rel), Raw: string(raw)})
		return nil
	})
	return out, err
}

// handlePolicySource returns the raw Rego for a single policy file.
// Used for the "click rule → show snippet" feature. `id` query-param is
// the policy path relative to the policies dir (e.g. "gbo/engine.rego").
func handlePolicySource(cfg config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		id := r.URL.Query().Get("id")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id query param required"})
			return
		}
		if !fs.ValidPath(id) || !strings.HasSuffix(id, ".rego") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy id"})
			return
		}
		root, err := os.OpenRoot(cfg.PoliciesDir)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer func() { _ = root.Close() }()
		raw, err := root.ReadFile(filepath.FromSlash(id))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found: " + id})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id": id, "raw": string(raw)})
	}
}

// handlePolicySnippet locates the Rego file + line where a given reason-code
// string literal appears. Returns the raw file + matched line so the UI can
// render a snippet view centred on that line.
//
// With `rule` (a rule_id) it looks first in that rule's own file, then in
// the helper of its regime directory: the same code appears in several
// rules, and the one that refused is the one to show. Path is the policy
// package-path of the decision (e.g. "gbo/lib" maps to `package gbo.lib`).
func handlePolicySnippet(cfg config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		path := r.URL.Query().Get("path")
		code := r.URL.Query().Get("code")
		if path == "" || code == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path and code query params required"})
			return
		}
		pkgName := strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", ".")

		policies, err := readPolicyFiles(cfg.PoliciesDir)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "read policies: " + err.Error()})
			return
		}
		// Search most-specific-first. The goal is to land on the line that
		// EMITS this code as a deny reason, not on a lookup table:
		//   1. the refusing rule's own file, then its regime's helper
		//   2. file declaring the request's package AND containing the literal
		//   3. fall-through: any line containing the literal
		needle := fmt.Sprintf("%q", code)
		var picked struct {
			id, raw string
			line    int
		}
		if ruleID := r.URL.Query().Get("rule"); ruleID != "" {
			for _, pkg := range rulePackages(cfg.RulesFile, ruleID) {
				p, found := policyDeclaring(policies, pkg)
				if !found {
					continue
				}
				if line := findLineWith(p.Raw, needle); line > 0 {
					picked.id, picked.raw, picked.line = p.ID, p.Raw, line
					break
				}
			}
		}
		if picked.id == "" {
			for _, p := range policies {
				if !strings.Contains(p.Raw, "package "+pkgName) {
					continue
				}
				if line := findLineWith(p.Raw, needle); line > 0 {
					picked.id, picked.raw, picked.line = p.ID, p.Raw, line
					break
				}
			}
		}
		if picked.id == "" {
			for _, p := range policies {
				if line := findLineWith(p.Raw, needle); line > 0 {
					picked.id, picked.raw, picked.line = p.ID, p.Raw, line
					break
				}
			}
		}
		if picked.id == "" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("no rule emitting %s found", needle)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":   picked.id,
			"line": picked.line,
			"raw":  picked.raw,
		})
	}
}

// rulePackages gives the packages to search for a rule's code: the rule's
// own, then the helper of its regime directory (gbo.rules.dvtp.helper for
// gbo.rules.dvtp.lvg0001). None when the rule is unknown.
func rulePackages(rulesFile, ruleID string) []string {
	rules, err := readRules(rulesFile)
	if err != nil {
		return nil
	}
	for _, rule := range rules {
		pkg, ok := rule["package"].(string)
		if !ok || rule["rule_id"] != ruleID {
			continue
		}
		pkgs := []string{pkg}
		if i := strings.LastIndex(pkg, "."); i > 0 {
			pkgs = append(pkgs, pkg[:i]+".helper")
		}
		return pkgs
	}
	return nil
}

func findLineWith(raw, needle string) int {
	lines := strings.Split(raw, "\n")
	for i, l := range lines {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 0
}

// ── Main ─────────────────────────────────────────────────────────────────

// newMux builds the routing tree with the given config, trace-hub and run
// store (nil: no /runs, and no run records from spans).
// Extracted from main so integration tests can wire the handlers to an
// httptest.Server without starting the real listener or the hub's
// cleanupLoop goroutine (tests can pass a hub they created themselves).
func newMux(cfg config, hub *traceHub, adl adlStore, rs *runs.Service) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/scenarios", handleScenarios(cfg))
	mux.HandleFunc("/scenarios/", handleScenarioByID(cfg))
	mux.HandleFunc("/history", handleHistory(cfg))
	mux.HandleFunc("/citizens", passthroughFile(cfg.CitizensFile))
	mux.HandleFunc("/organizations", passthroughFile(cfg.OrganizationsFile))
	mux.HandleFunc("/decisions", handleDecisions(cfg, adl))
	mux.HandleFunc("/rules", handleRules(cfg))
	mux.HandleFunc("/policy-source", handlePolicySource(cfg))
	mux.HandleFunc("/policy-snippet", handlePolicySnippet(cfg))

	mux.HandleFunc("/fsc/txlog/", handleFscTxlog(cfg))
	mux.HandleFunc("/ldv/", handleLdvChain(cfg))
	mux.HandleFunc("/v1/traces", handleOTLPTraces(hub, rs))
	mux.HandleFunc("/events", handleChainEvents(hub, rs))
	mux.HandleFunc("/watch-next", handleWatchNext(hub))
	mux.HandleFunc("/asi/", handleAsi(cfg))
	registerRuns(mux, rs)
	return mux
}

func main() {
	cfg := loadConfig()
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}).
		WithAttrs([]slog.Attr{slog.String("service", "dev-portal-backend")})))

	hub := newTraceHub(10 * time.Minute)
	// Without ADL_DATABASE_URL the portal still starts; its audit block then
	// says the ADL is not configured.
	var adl adlStore
	if cfg.ADLDatabaseURL != "" {
		store, err := newPgADLStore(cfg.ADLDatabaseURL)
		if err != nil {
			fatal("ADL store", err)
		}
		adl = store
	}
	mux := newMux(cfg, hub, adl, newRunService(cfg))
	revocations := newRevocationService(cfg)
	registerTestPID(mux, newTestPIDService(cfg), revocations)
	registerRevocation(mux, revocations)
	registerLifecycle(mux, newLifecycleService(cfg))
	registerTestRP(mux, cfg.TestRPInternalURL)

	// BaseContext gives every request a context this process can cancel, which
	// is how the long-lived SSE streams are told to wind up at shutdown.
	baseCtx, endStreams := context.WithCancel(context.Background())
	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           otelhttp.NewHandler(withAccessLog(mux), "dev-portal-backend", otelhttp.WithFilter(filters.Not(filters.Path("/health")))),
		ReadHeaderTimeout: readHeaderTimeout,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	slog.Info("dev-portal-backend starting", "addr", srv.Addr, "var_dir", cfg.VarDir, "predefined_dir", cfg.PredefinedDir,
		"dvtp_consumer_peer_id", cfg.DvtpConsumerPeerID)
	serve(srv, endStreams)
}

// newTestPIDService is nil without TEST_PID_OFFERS_URL. With it, a persons
// file that cannot be read stops the backend, as it stops test-pid-source.
// Without CREDENTIAL_ISSUER_INTERNAL_URL an offer is the SD-JWT VC only.
func newTestPIDService(cfg config) *testpid.Service {
	if cfg.TestPIDOffersURL == "" {
		return nil
	}
	persons := loadTestPersons(cfg)
	slog.Info("test PID offers on", "issuer", cfg.TestPIDOffersURL, "persons", len(persons))
	svc := testpid.New(persons, issuerhttp.New(cfg.TestPIDOffersURL, 10*time.Second))
	// The demo API names the issuer's configurations: with it the offer
	// takes the mdoc PID too when the issuer has it.
	if cfg.CredentialIssuerInternalURL != "" {
		svc.WithConfigurations(issuerhttp.NewConfigurations(cfg.CredentialIssuerInternalURL+"/demo/settings", 10*time.Second))
	}
	return svc
}

// loadTestPersons reads the BRP mock persons of TEST_PID_PERSONS_FILE.
func loadTestPersons(cfg config) []testpid.Person {
	data, err := os.ReadFile(cfg.TestPIDPersonsFile)
	if err != nil {
		fatal("test persons", err)
	}
	persons, err := testpid.ParsePersons(data)
	if err != nil {
		fatal("test persons", err)
	}
	return persons
}

// newLifecycleService is nil without CREDENTIAL_ISSUER_INTERNAL_URL.
func newLifecycleService(cfg config) *lifecycle.Service {
	if cfg.CredentialIssuerInternalURL == "" {
		return nil
	}
	return lifecycle.New(demoapi.New(cfg.CredentialIssuerInternalURL, 10*time.Second)).
		WithRound(demoapi.New(cfg.CredentialIssuerInternalURL, roundTimeout))
}

// roundTimeout bounds "Nu controleren": the issuer gives each status list
// 10 seconds, so a round of several lists takes longer than other calls.
// It stays under the 60 seconds nginx waits for the backend by default.
const roundTimeout = 50 * time.Second

// newRevocationService is nil without CREDENTIAL_ISSUER_INTERNAL_URL. With
// it, the status list and offer addresses are required.
func newRevocationService(cfg config) *revocation.Service {
	if cfg.CredentialIssuerInternalURL == "" {
		return nil
	}
	if cfg.CredentialIssuerStatusURL == "" || cfg.EudiOffersURL == "" {
		fatal("revocation", errors.New("CREDENTIAL_ISSUER_INTERNAL_URL needs CREDENTIAL_ISSUER_STATUS_URL and EUDI_OFFERS_URL"))
	}
	client := &http.Client{Timeout: 10 * time.Second}
	slog.Info("revocation on", "issuer", cfg.CredentialIssuerInternalURL, "status", cfg.CredentialIssuerStatusURL, "offers", cfg.EudiOffersURL)
	return revocation.New(revocation.Config{
		Issuer:        issuerhttp.New(cfg.CredentialIssuerInternalURL+"/offers", 10*time.Second),
		Revoker:       issuerhttp.NewRevocations(cfg.CredentialIssuerInternalURL+"/revocations", 10*time.Second),
		Catalog:       revocation.HTTPCatalog{URL: cfg.EudiOffersURL, Client: client},
		Fetch:         revocation.HTTPStatusFetcher(client),
		StatusBaseURL: cfg.CredentialIssuerStatusURL,
		Persons:       loadTestPersons(cfg),
	})
}

// fatal logs and ends the process. main is the only place in this service
// that exits; everything else returns an error.
func fatal(msg string, err error) {
	slog.Error(msg, "err", err.Error())
	os.Exit(1)
}

// serve runs the server until the process is asked to stop, then drains it.
// Without this a SIGTERM (docker compose down, a Kubernetes rollout) killed
// in-flight requests outright. Previously a failed ListenAndServe was only
// logged, so a service that could not bind its port exited 0.
func serve(srv *http.Server, endStreams context.CancelFunc) {
	go func() {
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			fatal("listen and serve", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	stop()

	slog.Info("shutting down")
	// Let ordinary requests finish first, then release the SSE streams.
	time.AfterFunc(streamGrace, endStreams)
	drainCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(drainCtx); err != nil {
		slog.Warn("drain did not finish; closing remaining connections", "err", err.Error())
		_ = srv.Close()
	}
}
