// Package ldvclient writes Logboek Dataverwerkingen records (Logius LDV
// v1.0.0) to the logbook of the Verantwoordelijke a component belongs to.
//
// It is deliberately *not* a second OTel exporter. The spans a service already
// emits are observability exhaust — sampled, short-retention, about technical
// operations. An LDV record is an administrative record about a
// Dataverwerking: it MUST exist for every processing, MUST be confirmed by the
// logbook, and MUST NOT be sampled (REQ-32). Hence a separate client, a
// separate store, and a write path with no buffering in it anywhere.
//
// No record is lost. When a logbook URL is configured, the component is part
// of an LDV chain. With an outbox attached, Write makes each record durable
// locally before it returns and the outbox delivers it afterwards, with
// retries; without one, Write returns only on the logbook's confirmation.
// Either way an error from Write is propagated, and the caller fails its own
// request on it. A component names the verwerkingsactiviteit it performs; the
// logbook refuses a reference its own register does not resolve. With no URL
// configured the component is not in an LDV chain and New returns nil, so no
// records are produced at all — that is how the deliberately unsecured demo
// source stays out of it. There is no third mode where records are dropped
// quietly, because that is precisely the guarantee LDV adds over an
// observability pipeline.
package ldvclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
)

// Attribute keys reserved by the standard.
//
// Anything a component adds beyond them carries `dpl.gbo.`, because the
// extension guideline requires every added attribute to be namespaced
// `dpl.<extensienaam>.` — a plain `gbo.` prefix is outside the namespace the
// standard reserves, and no amount of documenting makes it conformant. The
// extension itself is local and not vastgesteld; see the logbook README.
const (
	AttrProcessingActivityID      = "dpl.core.processing_activity_id"
	AttrDataSubjectID             = "dpl.core.data_subject_id"
	AttrDataSubjectIDType         = "dpl.core.data_subject_id_type"
	AttrForeignOperationProcessor = "dpl.core.foreign_operation.processor"

	// AttrNextLogbookID points at the logbook where this processing continues,
	// at another Verantwoordelijke. It is what makes a chain view assemblable
	// iteratively: a reader follows the trace id into the next logbook rather
	// than needing one place that holds everything — which is precisely what
	// LDV's per-Verantwoordelijke model rules out.
	AttrNextLogbookID = "dpl.read.nextLogbookId"
)

// Headers carrying LDV metadata between components of the same
// Verantwoordelijke. Only trace metadata crosses a component boundary; the
// records themselves stay with their own logbook.
//
// The trace itself rides on the standard `traceparent` (§3.1) — see
// tracecontext.go. What remains here is the subject, and that is a deliberate
// local extension rather than something the standard defines: when a sidecar
// has de-pseudonymised a PI into a BSN, the bron behind it would otherwise
// have to invent its own name for a Betrokkene the sidecar already named. A
// Betrokkene that changes name halfway down the chain cannot be followed
// through the logboek.
const (
	HeaderSubjectID     = "Gbo-Ldv-Subject-Id"
	HeaderSubjectIDType = "Gbo-Ldv-Subject-Id-Type"
)

// Record statuses.
const (
	StatusOK    = "OK"
	StatusError = "ERROR"
)

// Record is the log record LDV defines (§3.2.2). Go keeps the fields in the
// shapes that are pleasant to work with — real times, an attribute map — and
// MarshalJSON puts them on the wire the way the standard specifies. Having one
// type own that translation is why this module exists: a second hand-written
// DTO elsewhere is a second place for the format to drift.
type Record struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
	Name         string
	StartTime    time.Time
	EndTime      time.Time
	Status       string
	// Resource describes the component that performed the processing. On the
	// wire it is nested under `resource.attributes`, not written directly.
	Resource   map[string]any
	Attributes map[string]any
}

// wireRecord is the on-the-wire shape: snake_case names, times as uint64
// milliseconds since the epoch (§3.2.2.5–6), and resource as an object with
// an attributes field (§3.2.2.8).
type wireRecord struct {
	TraceID      string         `json:"trace_id"`
	SpanID       string         `json:"span_id"`
	ParentSpanID string         `json:"parent_span_id,omitempty"`
	Name         string         `json:"name"`
	StartTime    uint64         `json:"start_time"`
	EndTime      uint64         `json:"end_time"`
	Status       string         `json:"status"`
	Resource     *wireResource  `json:"resource,omitempty"`
	Attributes   map[string]any `json:"attributes"`
}

type wireResource struct {
	Attributes map[string]any `json:"attributes"`
}

// EpochMillis converts a time to the representation LDV uses. Times before
// the epoch clamp to zero rather than wrapping, which a uint64 would do
// silently.
func EpochMillis(value time.Time) uint64 {
	millis := value.UTC().UnixMilli()
	if millis < 0 {
		return 0
	}
	return uint64(millis)
}

// FromEpochMillis is the inverse, in UTC.
func FromEpochMillis(millis uint64) time.Time {
	return time.UnixMilli(int64(millis)).UTC()
}

func (r Record) MarshalJSON() ([]byte, error) {
	wire := wireRecord{
		TraceID:      r.TraceID,
		SpanID:       r.SpanID,
		ParentSpanID: r.ParentSpanID,
		Name:         r.Name,
		StartTime:    EpochMillis(r.StartTime),
		EndTime:      EpochMillis(r.EndTime),
		Status:       r.Status,
		Attributes:   r.Attributes,
	}
	if len(r.Resource) > 0 {
		wire.Resource = &wireResource{Attributes: r.Resource}
	}
	if wire.Attributes == nil {
		wire.Attributes = map[string]any{}
	}
	return json.Marshal(wire)
}

func (r *Record) UnmarshalJSON(data []byte) error {
	var wire wireRecord
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return err
	}
	*r = Record{
		TraceID:      wire.TraceID,
		SpanID:       wire.SpanID,
		ParentSpanID: wire.ParentSpanID,
		Name:         wire.Name,
		StartTime:    FromEpochMillis(wire.StartTime),
		EndTime:      FromEpochMillis(wire.EndTime),
		Status:       wire.Status,
		Attributes:   wire.Attributes,
	}
	if wire.Resource != nil {
		r.Resource = wire.Resource.Attributes
	}
	return nil
}

// Config is what a component needs to join an LDV chain. LogbookURL empty
// means it does not join one.
type Config struct {
	// ServiceName lands in the record's resource, so a reader can tell which
	// component of a Verantwoordelijke performed the processing.
	ServiceName string
	// LogbookURL is the logbook of this component's Verantwoordelijke.
	LogbookURL string
	// WriteToken authenticates the write endpoint.
	WriteToken string
	// PseudonymKey derives logbook-local subject pseudonyms. Required only by
	// components that hold a BSN; see Subject.
	PseudonymKey string
	// PeerURIBase turns an FSC peer id into the URL that
	// dpl.core.foreign_operation.processor requires (§3.2.2.9). A demo
	// stand-in: FSC identifies a peer by a 20-character id, not by a URL, so
	// one has to be constructed. Empty means DefaultPeerURIBase.
	PeerURIBase string
}

// Client writes records to one logbook.
type Client struct {
	endpoint     string
	token        string
	resource     map[string]any
	pseudonymKey []byte
	peerURIBase  string
	outbox       *Outbox
	http         *http.Client
}

// New reads the configuration. It returns (nil, nil) when LogbookURL is empty:
// the component is then simply not part of an LDV chain. Every other
// misconfiguration is an error, because a half-configured logbook silently
// logging nothing is the failure mode this package exists to prevent.
//
// PseudonymKey is optional at construction, because a component that never
// holds a BSN — the consent register works with a portal-scoped reference
// throughout — has nothing to derive a pseudonym from. A component that does
// hold one gets ErrNoPseudonymKey from Subject rather than a keyless
// pseudonym, which would be deterministic, public, and enumerable over the
// whole BSN range.
func New(cfg Config) (*Client, error) {
	base := strings.TrimRight(cfg.LogbookURL, "/")
	if base == "" {
		return nil, nil
	}
	if cfg.WriteToken == "" {
		return nil, fmt.Errorf("a logbook URL is set but no write token")
	}
	peerURIBase := strings.TrimRight(cfg.PeerURIBase, "/")
	if peerURIBase == "" {
		peerURIBase = DefaultPeerURIBase
	}
	return &Client{
		endpoint:     base + "/logboek/records",
		token:        cfg.WriteToken,
		resource:     map[string]any{"service.name": cfg.ServiceName},
		pseudonymKey: []byte(cfg.PseudonymKey),
		peerURIBase:  peerURIBase,
		http:         &http.Client{Timeout: 5 * time.Second},
	}, nil
}

// Write records one Dataverwerking.
//
// With an outbox configured this makes the record durable locally and returns;
// delivery to the logbook happens afterwards, with retries. That is the
// guarantee worth having: withholding a response never un-processed anything,
// so "the record cannot be lost" is what a caller actually needs, and it takes
// the logbook off the critical path of every request.
//
// Without one it posts synchronously and returns only on confirmation. The
// error is still meant to be propagated either way — a record that cannot even
// be made durable locally is a failure the caller must not paper over.
func (c *Client) Write(ctx context.Context, record Record) error {
	record.Resource = c.resource
	if c.outbox != nil {
		return c.outbox.Append(record)
	}
	return c.post(ctx, record)
}

// Resource is what the client stamps on every record it writes. Exposed for
// callers that build a record themselves — a store that must write it inside
// its own transaction, for instance.
func (c *Client) Resource() map[string]any { return c.resource }

// UseOutbox attaches a spool. Called by the composition root after opening it,
// because where the spool lives is a deployment decision.
func (c *Client) UseOutbox(outbox *Outbox) { c.outbox = outbox }

// post delivers one record and returns only once the logbook has confirmed it.
func (c *Client) post(ctx context.Context, record Record) error {
	if record.Resource == nil {
		record.Resource = c.resource
	}
	body, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode log record: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build log request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.token)

	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("logboek unreachable: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 4<<10))
		return fmt.Errorf("logboek refused the record: status %d: %s", response.StatusCode, strings.TrimSpace(string(detail)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<10))
	return nil
}

// Attributes assembles the attribute map: the three mandatory dpl.core fields,
// the optional foreign-operation processor, and whatever local colour the
// caller adds. Empty values are dropped rather than written as empty strings —
// an absent attribute says "not applicable", an empty one says nothing at all.
func Attributes(activity, subjectID, subjectIDType, processor string, extra map[string]any) map[string]any {
	attributes := map[string]any{
		AttrProcessingActivityID: activity,
		AttrDataSubjectID:        subjectID,
		AttrDataSubjectIDType:    subjectIDType,
	}
	if processor != "" {
		attributes[AttrForeignOperationProcessor] = processor
	}
	for key, value := range extra {
		if text, isText := value.(string); isText && text == "" {
			continue
		}
		if value == nil {
			continue
		}
		attributes[key] = value
	}
	return attributes
}

// Status maps an outcome onto the record status. A Dataverwerking that failed
// is still a Dataverwerking, and the logbook records that it failed rather
// than staying silent about it.
func Status(err error) string {
	if err != nil {
		return StatusError
	}
	return StatusOK
}

// StatusFromHTTP maps an upstream response onto the record status.
func StatusFromHTTP(statusCode int) string {
	if statusCode >= 400 {
		return StatusError
	}
	return StatusOK
}

var traceIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// TraceID derives a record's trace id from the request, in the order
// TraceContextFrom sets out: a standard traceparent (§3.3.1), then the
// Fsc-Transaction-Id for a hop that arrived without one, then the ambient OTel
// trace, and finally a fresh id, so a record is never dropped for want of a
// correlation handle.
func TraceID(ctx context.Context, header http.Header) string {
	if traceContext := TraceContextFrom(ctx, header, ""); traceContext.TraceID != "" {
		return traceContext.TraceID
	}
	return randomHex(16)
}

// NormalizeTraceID turns a UUID-shaped correlator into an OTel trace id, or
// returns "" when it is not one. Exported because a component that mints the
// Fsc-Transaction-Id itself holds the value rather than reading it back from a
// header.
func NormalizeTraceID(value string) string {
	candidate := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), "-", ""))
	if traceIDPattern.MatchString(candidate) {
		return candidate
	}
	return ""
}

// IsTraceID reports whether a value is a usable W3C trace id — well-formed
// and not the all-zero id the specification declares invalid.
func IsTraceID(value string) bool {
	traceID, err := trace.TraceIDFromHex(value)
	return err == nil && traceID.IsValid()
}

// SpanID mints the identity of one Dataverwerking record. It is the record's
// own, not the OTel span's: an LDV record and a span are different objects
// with different lifetimes, and borrowing the span id would tie an
// administrative record to a sampling decision.
func SpanID() string { return randomHex(8) }

func randomHex(byteCount int) string {
	buffer := make([]byte, byteCount)
	if _, err := rand.Read(buffer); err != nil {
		// crypto/rand does not fail on any platform this runs on; if it ever
		// does, a time-derived id still keeps the record writable.
		return fmt.Sprintf("%0*x", byteCount*2, time.Now().UnixNano())
	}
	return hex.EncodeToString(buffer)
}

// Claims decodes the payload of an Fsc-Authorization bearer token without
// verifying it. The chain of trust sits on the FSC-Inway, which validated the
// token before the request reached this process; re-verifying here would need
// the peer's keys for no gain.
func Claims(authorization string) map[string]any {
	token := strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer"))
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil
	}
	return claims
}

// peerIDPattern is the 20-character alphanumeric FSC Peer ID.
var peerIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{20}$`)

// DefaultPeerURIBase is the demo namespace under which an FSC peer gets a URL.
// FSC identifies a peer by a 20-character id and a grant by a hash; neither is
// a URL, and the standard requires one, so one is constructed. Nothing is
// served at these addresses — they identify, they do not resolve.
const DefaultPeerURIBase = "https://fsc.gbo.overheid.nl/peers"

// ForeignProcessor names the application that initiated this processing when
// it was not this Verantwoordelijke — dpl.core.foreign_operation.processor,
// which the standard defines as a URL (§3.2.2.9).
//
// The FSC peer whose Outway called us is the honest answer: the connecting
// peer, see connectingPeer. When the token names none, the grant hash is
// used instead: it is the identity of the countersigned connection the caller
// acts under, which is the one thing about the caller this side can actually
// verify. Empty when the request did not come through FSC at all — a locally
// initiated processing has no foreign processor, and the attribute is then
// omitted rather than sent empty.
func (c *Client) ForeignProcessor(r *http.Request) string {
	if peer := connectingPeer(Claims(r.Header.Get("Fsc-Authorization"))); peer != "" {
		return c.peerURIBase + "/" + peer
	}
	if grantHash := strings.TrimSpace(r.Header.Get("Fsc-Grant-Hash")); grantHash != "" {
		return c.peerURIBase + "/by-grant/" + url.PathEscape(grantHash)
	}
	return ""
}

// connectingPeer is the FSC peer whose Outway made the call, read from the
// claims of an FSC access token. FSC Core puts the party the call is made
// for in `sub`, and under a delegated connection the delegatee that actually
// connects in `act.sub` (OpenFSC follows this since v2.9.1). So it is
// `act.sub` when the token has one, and `sub` otherwise, the same rule the
// OpenFSC Inway applies. `iss` is never used: it names the peer that issued
// the token, which is the receiving side itself. Empty when the chosen claim
// is not a peer ID; an `act.sub` that is not one never falls back to `sub`,
// which would name the delegator instead.
func connectingPeer(claims map[string]any) string {
	value, _ := claims["sub"].(string)
	if actor, ok := claims["act"].(map[string]any); ok {
		if actorSubject, _ := actor["sub"].(string); actorSubject != "" {
			value = actorSubject
		}
	}
	if !peerIDPattern.MatchString(value) {
		return ""
	}
	return value
}

// PeerProcessor is ForeignProcessor for a peer the caller names explicitly:
// a component reached on its own network by a service that took the FSC
// request, which passes the peer on. Empty for a value that is not an FSC
// Peer ID.
func (c *Client) PeerProcessor(peerID string) string {
	if !peerIDPattern.MatchString(peerID) {
		return ""
	}
	return c.peerURIBase + "/" + peerID
}

// LogFailure records why a request was refused. The record itself did not
// land, so this line is the only trace of the attempt.
func LogFailure(name string, err error) {
	slog.Error("LDV record not confirmed; refusing the processing",
		"record", name, "err", err.Error())
}
