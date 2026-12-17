// Package runs keeps one record per demo run: a flow a component ran, with
// its outcome. The developer portal reads them as one stream. Records come
// from two places: spans that carry the gbo.run.* attributes (origin "span"),
// and the consumer stand-ins, which post their own record (origin
// "adapter").
//
// The run record is a demo overview, not an audit trail: the Logboek
// Dataverwerkingen, the Authorization Decision Log and the FSC transaction
// logs stay the records of what happened.
package runs

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Record is one run. Seq is set by the service and is the stream cursor;
// RunID is the caller's, and a second record with the same RunID is the
// same run.
type Record struct {
	Seq              int64           `json:"seq"`
	RunID            string          `json:"run_id"`
	TraceID          string          `json:"trace_id"`
	Flow             string          `json:"flow"`
	Service          string          `json:"service"`
	Origin           string          `json:"origin"`
	Outcome          string          `json:"outcome"`
	ReasonCode       string          `json:"reason_code"`
	PolicyCode       string          `json:"policy_code"`
	DenialCode       string          `json:"denial_code"`
	FscTransactionID string          `json:"fsc_transaction_id"`
	DemoSession      string          `json:"demo_session"`
	StartedAt        time.Time       `json:"started_at"`
	FinishedAt       time.Time       `json:"finished_at"`
	Label            string          `json:"label"`
	Payload          json.RawMessage `json:"payload"`
	Response         json.RawMessage `json:"response"`
}

// Origins of a record.
const (
	OriginSpan    = "span"
	OriginAdapter = "adapter"
)

// Flows are the flows a run can be. The first six are the values of the
// gbo.run.flow span attribute; dvtp.query is the consumer's query, which
// its stand-in posts itself.
var Flows = map[string]bool{
	"dvtp.consent_issuance":   true,
	"dvtp.consent_decision":   true,
	"dvtp.consent_revocation": true,
	"eudi.issuance":           true,
	"asi.verify":              true,
	"asi.retrieve":            true,
	"dvtp.query":              true,
}

// Outcomes a run can have: deny is a refusal or no data, error a failure.
var Outcomes = map[string]bool{"allow": true, "deny": true, "error": true}

// BacklogSize is how many records a new stream starts with.
const BacklogSize = 100

var (
	// ErrInvalid is a record the service does not take: no run_id, or an
	// unknown flow or outcome.
	ErrInvalid = errors.New("invalid run record")
)

// Store keeps the records. Load returns them in the order they were
// appended; Append adds one, with its seq already set.
type Store interface {
	Load() ([]Record, error)
	Append(Record) error
}

// Service is the run store with its live subscribers.
type Service struct {
	store Store
	now   func() time.Time

	mu      sync.Mutex
	records []Record         // in seq order
	byRunID map[string]int64 // run_id → seq
	maxSeq  int64
	subs    map[*subscriber]struct{}
}

// New loads the records of store and continues their seq.
func New(store Store, now func() time.Time) (*Service, error) {
	recs, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("load runs: %w", err)
	}
	s := &Service{
		store:   store,
		now:     now,
		byRunID: make(map[string]int64, len(recs)),
		subs:    make(map[*subscriber]struct{}),
	}
	for _, r := range recs {
		if _, dup := s.byRunID[r.RunID]; dup || r.Seq <= s.maxSeq {
			// A record out of order or seen before cannot be streamed by
			// its seq; the first one stands.
			continue
		}
		s.records = append(s.records, r)
		s.byRunID[r.RunID] = r.Seq
		s.maxSeq = r.Seq
	}
	return s, nil
}

// Validate reports why r cannot be a run, or nil.
func Validate(r Record) error {
	switch {
	case r.RunID == "":
		return fmt.Errorf("%w: run_id is required", ErrInvalid)
	case !Flows[r.Flow]:
		return fmt.Errorf("%w: unknown flow %q", ErrInvalid, r.Flow)
	case !Outcomes[r.Outcome]:
		return fmt.Errorf("%w: unknown outcome %q", ErrInvalid, r.Outcome)
	}
	return nil
}

// Append stores r with the next seq and sends it to every subscriber whose
// filter it passes. A run_id the service already has is not stored again:
// the collector retries an export it got no answer to. created is false
// then, and the stored record comes back.
func (s *Service) Append(r Record) (stored Record, created bool, err error) {
	if err := Validate(r); err != nil {
		return Record{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq, ok := s.byRunID[r.RunID]; ok {
		return s.records[s.indexOf(seq)], false, nil
	}
	if r.FinishedAt.IsZero() {
		r.FinishedAt = s.now().UTC()
	}
	r.Seq = s.maxSeq + 1
	if err := s.store.Append(r); err != nil {
		return Record{}, false, fmt.Errorf("store run: %w", err)
	}
	s.records = append(s.records, r)
	s.byRunID[r.RunID] = r.Seq
	s.maxSeq = r.Seq
	for sub := range s.subs {
		if !sub.filter.passes(r) {
			continue
		}
		select {
		case sub.ch <- r:
		default:
			// A subscriber that cannot keep up is ended rather than
			// skipped: its client reconnects with the last seq it got and
			// receives what it missed.
			delete(s.subs, sub)
			close(sub.ch)
		}
	}
	return r, true, nil
}

// indexOf is the position of seq in s.records. Callers hold s.mu.
func (s *Service) indexOf(seq int64) int {
	lo, hi := 0, len(s.records)
	for lo < hi {
		mid := (lo + hi) / 2
		if s.records[mid].Seq < seq {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// Filter narrows a subscription. A session keeps that session's records
// plus the records without one: those are runs nobody could attribute, so
// everyone sees them. A trace keeps only that trace's records. The session
// is a cookie value anyone can set, so it narrows a view and grants nothing.
type Filter struct {
	Session string
	TraceID string
}

func (f Filter) passes(r Record) bool {
	if f.Session != "" && r.DemoSession != "" && r.DemoSession != f.Session {
		return false
	}
	if f.TraceID != "" && r.TraceID != f.TraceID {
		return false
	}
	return true
}

// NoCursor is the cursor of a client that has seen nothing yet.
const NoCursor int64 = -1

// Subscription is what a stream starts with, and then receives.
type Subscription struct {
	// Reset says the client's cursor is beyond any seq this service issued
	// (the store was emptied): it must drop what it has before the backlog.
	Reset bool
	// Backlog are the records the client has not seen, in seq order.
	Backlog []Record
	// C receives each new record that passes the filter. It is closed when
	// the subscriber fell behind; the client then reconnects from its last
	// seq.
	C <-chan Record
}

type subscriber struct {
	filter Filter
	ch     chan Record
}

// subscriberBuffer is how many records a subscriber may lag behind.
const subscriberBuffer = 64

// Subscribe returns the records after afterSeq that pass f, and registers
// for the ones still to come, in one step so none is lost or sent twice.
// With NoCursor, or a cursor beyond the last seq, the backlog is the last
// BacklogSize records; beyond the last seq also sets Reset. cancel ends the
// subscription.
func (s *Service) Subscribe(f Filter, afterSeq int64) (sub Subscription, cancel func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if afterSeq > s.maxSeq {
		sub.Reset = true
	}
	if afterSeq == NoCursor || sub.Reset {
		sub.Backlog = s.last(f, BacklogSize)
	} else {
		for _, r := range s.records[s.indexOf(afterSeq+1):] {
			if f.passes(r) {
				sub.Backlog = append(sub.Backlog, r)
			}
		}
	}
	reg := &subscriber{filter: f, ch: make(chan Record, subscriberBuffer)}
	s.subs[reg] = struct{}{}
	sub.C = reg.ch
	cancel = func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.subs[reg]; ok {
			delete(s.subs, reg)
			close(reg.ch)
		}
	}
	return sub, cancel
}

// last returns the last n records that pass f, in seq order. Callers hold
// s.mu.
func (s *Service) last(f Filter, n int) []Record {
	var out []Record
	for i := len(s.records) - 1; i >= 0 && len(out) < n; i-- {
		if f.passes(s.records[i]) {
			out = append(out, s.records[i])
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
