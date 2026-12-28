// LDV wiring specific to this source service: working out which
// Dataverwerkingen a GraphQL request performed, and withholding the response
// until they are logged.
//
// The generic client lives in ldv.go; this file is what the bron itself knows.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	ldv "gbo-demo/ldv-client"
	"maps"
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"
)

// queryFacts is what the resolvers observed while the query ran: who it was
// about and which belastingjaren it touched. LDV records are constructed from
// the processing, not from the request, so they are collected where the
// processing actually happens rather than guessed from the query text.
type queryFacts struct {
	mutex sync.Mutex
	bsn   string
	years map[int]bool
	// companies are the KvK numbers of the companies the query looked up.
	companies map[string]bool
	// companyAsked: the query asked about a company, known or not.
	companyAsked bool
}

type queryFactsKey struct{}

// withQueryFacts attaches a fresh collector to the request context.
func withQueryFacts(ctx context.Context) (context.Context, *queryFacts) {
	facts := &queryFacts{years: map[int]bool{}, companies: map[string]bool{}}
	return context.WithValue(ctx, queryFactsKey{}, facts), facts
}

func queryFactsFrom(ctx context.Context) *queryFacts {
	facts, _ := ctx.Value(queryFactsKey{}).(*queryFacts)
	return facts
}

// noteSubject records the Betrokkene the query resolved. Nil-safe: the
// resolvers call it unconditionally, and a server without LDV configured
// simply has no collector in the context.
func (f *queryFacts) noteSubject(bsn string) {
	if f == nil || bsn == "" {
		return
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.bsn = bsn
}

func (f *queryFacts) noteYears(years []int) {
	if f == nil {
		return
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	for _, year := range years {
		f.years[year] = true
	}
}

// noteCompany records a company the query looked up. Nil-safe, as
// noteSubject is.
func (f *queryFacts) noteCompany(kvkNummer string) {
	if f == nil {
		return
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.companies[kvkNummer] = true
}

// noteCompanyAsked records that the query asked about a company. Nil-safe, as
// noteSubject is.
func (f *queryFacts) noteCompanyAsked() {
	if f == nil {
		return
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.companyAsked = true
}

// askedAboutACompany says whether the query asked about a company.
func (f *queryFacts) askedAboutACompany() bool {
	if f == nil {
		return false
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return f.companyAsked
}

// sortedCompanies returns the companies the query looked up, in order.
func (f *queryFacts) sortedCompanies() []string {
	if f == nil {
		return nil
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return slices.Sorted(maps.Keys(f.companies))
}

// subject returns the BSN the query resolved, if any.
func (f *queryFacts) subject() string {
	if f == nil {
		return ""
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return f.bsn
}

// sortedYears returns the belastingjaren the query touched, in order, so the
// records of one request come out in a stable sequence.
func (f *queryFacts) sortedYears() []int {
	if f == nil {
		return nil
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	years := make([]int, 0, len(f.years))
	for year := range f.years {
		years = append(years, year)
	}
	sort.Ints(years)
	return years
}

// sourceLogbook is this bron's view of its Verantwoordelijke's logbook: the
// shared client, plus what only this service knows — which of its
// verwerkingsactiviteiten a given query performed, and who it was about.
//
// A nil *sourceLogbook means the bron is not part of an LDV chain, so the
// methods below are nil-safe and callers need no branch.
type sourceLogbook struct {
	*ldv.Client
	cfg ldvQueryConfig
}

// newSourceLogbook wraps a client, or returns nil when there is none.
func newSourceLogbook(client *ldv.Client, cfg ldvQueryConfig) *sourceLogbook {
	if client == nil {
		return nil
	}
	return &sourceLogbook{Client: client, cfg: cfg}
}

// ldvQueryConfig is the part of the LDV setup that is about this bron rather
// than about the logbook protocol.
type ldvQueryConfig struct {
	// YearActivityTemplate turns a belastingjaar into a register reference,
	// the full activity URI, e.g. ".../verwerkingsactiviteiten/bd-ib-%d/v1".
	// Empty means this bron does not describe its verwerkingsactiviteiten per
	// year.
	YearActivityTemplate string
	// VATActivity is the register reference for looking up the VAT
	// registration of a company, the full activity URI.
	VATActivity string
}

// activityForYear names the verwerkingsactiviteit of one processing.
//
// A query covering 2024 and 2025 is two verstrekkingen, each named from its
// own belastingjaar. A request without a year has no year-specific activity.
//
// The record is spooled in the LDV outbox, so the request does not wait for
// the logbook. A reference this bron's register does not hold is refused when
// the outbox delivers it, and that refusal stops the delivery of every later
// record (see Outbox.Deliver in ldv-client); the request itself has already
// succeeded.
func (l *sourceLogbook) activityForYear(year int) string {
	if l.cfg.YearActivityTemplate != "" && year != 0 {
		return fmt.Sprintf(l.cfg.YearActivityTemplate, year)
	}
	return ""
}

// bufferedResponse holds the GraphQL answer until the records are confirmed.
// Without it the data would already be on the wire by the time the logbook
// refused, which is precisely the outcome a fail-closed policy is meant to
// prevent.
type bufferedResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func newBufferedResponse() *bufferedResponse {
	return &bufferedResponse{header: http.Header{}, status: http.StatusOK}
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) Write(chunk []byte) (int, error) { return b.body.Write(chunk) }

func (b *bufferedResponse) WriteHeader(status int) { b.status = status }

// flushTo copies the buffered answer to the real response writer.
func (b *bufferedResponse) flushTo(w http.ResponseWriter) {
	for key, values := range b.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body.Bytes())
}

// processing is one Dataverwerking of a query: an activity about a
// Betrokkene.
type processing struct{ activity, subjectID, subjectType string }

// processings lists what the query did: per belastingjaar for the citizen,
// and one per company.
func (l *sourceLogbook) processings(r *http.Request, facts *queryFacts) ([]processing, error) {
	var out []processing
	if bsn := facts.subject(); bsn != "" {
		// The sidecar passes on whom the request is about. In a query that
		// also asks about a company that may be the company, so the citizen's
		// reference is derived here.
		passedOn := r.Header
		if facts.askedAboutACompany() {
			passedOn = nil
		}
		subjectID, subjectType, err := l.Subject(passedOn, bsn)
		if err != nil {
			return nil, err
		}
		years := facts.sortedYears()
		if len(years) == 0 {
			years = []int{0}
		}
		for _, year := range years {
			// The belastingjaar is already in the activity this record names
			// (bd-ib-2025/v1); repeating it as an attribute adds nothing.
			out = append(out, processing{l.activityForYear(year), subjectID, subjectType})
		}
	}
	for _, kvkNummer := range facts.sortedCompanies() {
		if l.cfg.VATActivity == "" {
			return nil, errors.New("no verwerkingsactiviteit is configured for VAT registrations")
		}
		// Derived like the sidecar's, from the KvK number, so both name the
		// company alike. A BSN has nine digits, so the two never collide.
		pseudonym, err := l.LocalPseudonym(kvkNummer)
		if err != nil {
			return nil, err
		}
		out = append(out, processing{l.cfg.VATActivity, pseudonym, ldv.SubjectTypePseudonym})
	}
	return out, nil
}

// logQuery writes one record per Dataverwerking the query performed: one per
// Betrokkene per verwerkingsactiviteit. A multi-year query is several
// activities and therefore several records, siblings under the sidecar's
// forward span.
//
// A query that resolved no Betrokkene — an introspection query, or a BSN or
// company the bron does not know — produces no record.
func (l *sourceLogbook) logQuery(ctx context.Context, r *http.Request, facts *queryFacts, start time.Time, status int) error {
	if l == nil {
		return nil
	}
	processings, err := l.processings(r, facts)
	if err != nil {
		ldv.LogFailure("dataverwerking.bronbevraging", err)
		return err
	}
	if len(processings) == 0 {
		return nil
	}
	processor := l.ForeignProcessor(r)
	traceID := ldv.TraceID(ctx, r.Header)
	parentSpanID := ldv.ParentSpanFor(r.Header, traceID)
	end := time.Now().UTC()

	for _, p := range processings {
		record := ldv.Record{
			TraceID:      traceID,
			SpanID:       ldv.SpanID(),
			ParentSpanID: parentSpanID,
			Name:         "dataverwerking.bronbevraging",
			Status:       ldv.StatusFromHTTP(status),
			StartTime:    start,
			EndTime:      end,
			Attributes:   ldv.Attributes(p.activity, p.subjectID, p.subjectType, processor, nil),
		}
		if err := l.Write(ctx, record); err != nil {
			ldv.LogFailure(record.Name, err)
			return err
		}
	}
	return nil
}
