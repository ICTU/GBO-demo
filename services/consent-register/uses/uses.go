// Package uses answers when a consent was used: the core of
// GET /consents/{id}/uses (#687).
//
// A use is a delivery a source registered at the data usage index under
// this consent, read back from that source's logbook (#687): the register
// looks up the registrations, reads each trace in the source's delivery
// logbook over FSC, and shows one use per record it finds there, at the
// record's start time. A registration without a record gives no use.
//
// A registration whose logbook ID has no read service here gives no use
// either: the register cannot confirm it, and says so in its own log, not
// to the citizen.
//
// Each use also says why: the verwerkingsactiviteiten it took part in,
// grouped per organisation. The delivery record names one; the service
// provider's own logbook and the logbooks its records point to hold the
// rest under the same trace (the Chain port), and every
// activity URI is described from the registers (the Activities port). When
// either falls short, the use stays and carries a notice of its own
// (activity_unavailable, chain_incomplete; D2).
//
// The package imports no transport. The index, the logbooks, the chain and
// the registers are ports; their adapters are usageindex, logbookreader,
// chain and activities.
package uses

import (
	"context"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"
)

// Registration is one pointer the index holds for a consent.
type Registration struct {
	LogbookID    string
	TraceID      string
	RegisteredAt time.Time
}

// Index is the data usage index seen from the register. An error means
// the index could not answer, not that there are no registrations.
type Index interface {
	Registrations(ctx context.Context, consentID string) ([]Registration, error)
}

// Record is one record a source's logbook holds under a trace, as far as
// the register needs it.
type Record struct {
	StartTime time.Time
	// ActivityURI is the verwerkingsactiviteit the record names
	// (dpl.core.processing_activity_id): for a delivery logbook, the
	// source's delivery under consent. Empty when the logbook sent none.
	ActivityURI string
	// Organisation is the Verantwoordelijke the logbook names itself after
	// (metadata.organizationName). Empty when it sent none.
	Organisation string
}

// Logbooks reads the delivery logbook of a source by trace-id, over
// FSC. truncated says the logbook cut the answer off: it holds more records
// under the trace than it returned. ErrNoReadService means the register has
// no read service for that logbook ID; any other error means the logbook
// could not be read.
type Logbooks interface {
	Read(ctx context.Context, logbookID, traceID string) (records []Record, truncated bool, err error)
}

// ErrNoReadService is returned for a logbook the register cannot read.
var ErrNoReadService = errors.New("no read service for this logbook")

// DefaultReadTimeout bounds all reads of one source's logbook together.
const DefaultReadTimeout = 5 * time.Second

// DefaultAnswerTimeout bounds one answer as a whole: the index lookup, the
// read-back, the chains and the descriptions share it. It stays inside the
// consent portal's ten-second upstream timeout, so the uses always reach the
// citizen; what is not done by then gets its notice.
const DefaultAnswerTimeout = 8 * time.Second

// DefaultReadsPerSource is how many reads of one source run at once.
const DefaultReadsPerSource = 8

// Use is one moment the consent was used, as the citizen sees it.
type Use struct {
	// UsedAt is the start time of the record read back from the source
	// (#687).
	UsedAt time.Time
	// ServiceProviderOIN is the party the consent was given to. A
	// registration does not name it; the consent does.
	ServiceProviderOIN string
	// ServiceProvider is its name, ready to show (#687: the frontend does
	// no derivation). The OIN when the name is not configured.
	ServiceProvider string
	// Source is the name of the source that delivered, from the logbook ID.
	Source    string
	LogbookID string
	// Activities are the verwerkingsactiviteiten the use took part in,
	// grouped per organisation: why the data was used.
	Activities []UseActivity
	// Notices say what of the activities could not be shown
	// (NoticeActivityUnavailable). The use itself is always shown (D2).
	Notices []string
}

// NoticeIndexUnavailable says the index could not be reached, so the list of
// uses is not known (decision D2): "none" and "not available" stay apart.
const NoticeIndexUnavailable = "index_unavailable"

// NoticeSourceUnavailable says one source's logbook could not be read, so
// its uses are missing from the list (D2); the uses of other sources are
// still shown.
const NoticeSourceUnavailable = "source_unavailable"

// NoticeSourceIncomplete says one source returned only part of a trace's
// records: there are more uses at that source than the list shows.
const NoticeSourceIncomplete = "source_incomplete"

// Notice is something the citizen must be told instead of, or next to, the
// uses.
type Notice struct {
	Kind string
	// Source names the source a notice is about; empty for the index.
	Source string
}

// Report is the answer for one consent.
type Report struct {
	Uses    []Use
	Notices []Notice
	// IndexErr is why the index did not answer, for the register's own log;
	// the citizen sees the notice.
	IndexErr error
	// SourcesRead names the sources whose logbooks the register read, for
	// the register's own record of that reading.
	SourcesRead []string
	// Unreadable lists the logbook IDs of registrations the register has
	// no read service for. They give no use; the register logs a warning.
	Unreadable []string
	// SourceErrs is why a source's logbook could not be read, by source.
	SourceErrs map[string]error
	// ChainErrs is why chains could not be read whole, each reason once,
	// for the register's own log. Keyed by the message, so a reason that
	// many uses share is logged once; never by trace ID.
	ChainErrs map[string]error
	// UndescribedActivities lists the activity URIs no register could
	// describe, for the register's own log.
	UndescribedActivities []string
}

// Service lists the uses of a consent.
type Service struct {
	// Index may be nil: a register without an index cannot know the uses,
	// and says so with the same notice as an index that is down.
	Index Index
	// Sources names the source behind each logbook ID. An unknown logbook
	// ID is shown as itself rather than hidden: it is still a delivery.
	Sources map[string]string
	// ServiceProviders names the party behind each OIN, for the same reason.
	ServiceProviders map[string]string
	// Logbooks reads a source's logbook back. Nil means no logbook can be
	// read, so no registration gives a use.
	Logbooks Logbooks
	// AnswerTimeout bounds one answer as a whole, every phase together;
	// DefaultAnswerTimeout when zero.
	AnswerTimeout time.Duration
	// ReadTimeout bounds all reads of one source together;
	// DefaultReadTimeout when zero.
	ReadTimeout time.Duration
	// ReadsPerSource caps the reads of one source that run at once;
	// DefaultReadsPerSource when zero.
	ReadsPerSource int
	// Chain reads the service provider's logbook and the logbooks it points
	// to, per trace. Nil means the chain is not read (none configured): a
	// use carries only its delivery activity, without a notice.
	Chain Chain
	// Activities describes the verwerkingsactiviteiten of a use. Nil means
	// none can be described: every use gets NoticeActivityUnavailable.
	Activities Activities
	// DescribeTimeout bounds all descriptions of one answer together;
	// DefaultDescribeTimeout when zero.
	DescribeTimeout time.Duration
}

// For returns the uses of the consent, newest first, within AnswerTimeout.
// The index lookup, the read-back and the chains share that deadline less
// DescribeTimeout; the descriptions get the rest. A phase cut off by its
// deadline gives the notice it gives for any other failure:
// index_unavailable, source_unavailable, chain_incomplete or
// activity_unavailable. A use already read is never dropped for it.
func (s Service) For(ctx context.Context, consentID, serviceProviderOIN string) Report {
	timeout := s.AnswerTimeout
	if timeout <= 0 {
		timeout = DefaultAnswerTimeout
	}
	answerCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The reads share the deadline less the descriptions' own window, so a
	// slow logbook cannot leave no time to describe what was read.
	ctx = answerCtx
	if reads := timeout - s.describeTimeout(); reads > 0 {
		var cancelReads context.CancelFunc
		ctx, cancelReads = context.WithTimeout(answerCtx, reads)
		defer cancelReads()
	}
	if s.Index == nil {
		return Report{Uses: []Use{}, Notices: []Notice{{Kind: NoticeIndexUnavailable}}}
	}
	registrations, err := s.Index.Registrations(ctx, consentID)
	if err != nil {
		return Report{Uses: []Use{}, Notices: []Notice{{Kind: NoticeIndexUnavailable}}, IndexErr: err}
	}
	provider := s.ServiceProviders[serviceProviderOIN]
	if provider == "" {
		provider = serviceProviderOIN
	}
	use := func(registration Registration, at time.Time) Use {
		return Use{
			UsedAt:             at,
			ServiceProviderOIN: serviceProviderOIN,
			ServiceProvider:    provider,
			Source:             s.sourceName(registration.LogbookID),
			LogbookID:          registration.LogbookID,
		}
	}

	results := s.readBack(ctx, registrations)
	report := Report{Uses: []Use{}, Notices: []Notice{}}
	failed := map[string]bool{}
	read := map[string]bool{}
	incomplete := map[string]bool{}
	// The uses wait for their chains, read once per trace below.
	type pendingUse struct {
		source, traceID string
		record          Record
	}
	var pending []pendingUse
	for i, registration := range registrations {
		result := results[i]
		source := s.sourceName(registration.LogbookID)
		switch {
		case errors.Is(result.err, ErrNoReadService):
			// No read service, no use: the register cannot confirm it.
			if !slices.Contains(report.Unreadable, registration.LogbookID) {
				report.Unreadable = append(report.Unreadable, registration.LogbookID)
			}
		case result.err != nil:
			if !failed[source] {
				failed[source] = true
				report.Notices = append(report.Notices, Notice{Kind: NoticeSourceUnavailable, Source: source})
				if report.SourceErrs == nil {
					report.SourceErrs = map[string]error{}
				}
				report.SourceErrs[source] = result.err
			}
		default:
			if !read[source] {
				read[source] = true
				report.SourcesRead = append(report.SourcesRead, source)
			}
			for _, record := range result.records {
				report.Uses = append(report.Uses, use(registration, record.StartTime))
				pending = append(pending, pendingUse{source: source, traceID: registration.TraceID, record: record})
			}
			if result.truncated && !incomplete[source] {
				incomplete[source] = true
				report.Notices = append(report.Notices, Notice{Kind: NoticeSourceIncomplete, Source: source})
			}
		}
	}
	var traceIDs []string
	for _, p := range pending {
		if !slices.Contains(traceIDs, p.traceID) {
			traceIDs = append(traceIDs, p.traceID)
		}
	}
	chains := s.readChains(ctx, serviceProviderOIN, traceIDs)
	var uris []string
	for i, p := range pending {
		report.Uses[i].Activities = activitiesOf(p.source, p.record, chains[p.traceID])
		for _, activity := range report.Uses[i].Activities {
			if !slices.Contains(uris, activity.URI) {
				uris = append(uris, activity.URI)
			}
		}
	}
	described := s.describeAll(answerCtx, uris)
	for i, p := range pending {
		chain := chains[p.traceID]
		report.Uses[i].Notices = noticesOf(report.Uses[i].Activities, described, p.record, chain, &report)
		if chain.err != nil {
			if report.ChainErrs == nil {
				report.ChainErrs = map[string]error{}
			}
			report.ChainErrs[chain.err.Error()] = chain.err
		}
	}
	sort.SliceStable(report.Uses, func(a, b int) bool { return report.Uses[a].UsedAt.After(report.Uses[b].UsedAt) })
	sort.Strings(report.SourcesRead)
	return report
}

type readResult struct {
	records   []Record
	truncated bool
	err       error
}

// readBack reads every registration's trace at its source. Sources are read
// in parallel, each within one deadline (ReadTimeout), so one slow source
// cannot hold the page. Within a source at most ReadsPerSource reads run at
// once: the read API takes one traceId per request (#686), and a consent
// with many uses would otherwise open hundreds of FSC requests at the same
// Inway at once, which it refuses (TRANSACTION_LOG_WRITE_ERROR). A read the
// deadline cuts off counts as the source being unavailable.
func (s Service) readBack(ctx context.Context, registrations []Registration) []readResult {
	results := make([]readResult, len(registrations))
	if s.Logbooks == nil {
		for i := range results {
			results[i].err = ErrNoReadService
		}
		return results
	}
	timeout := s.ReadTimeout
	if timeout <= 0 {
		timeout = DefaultReadTimeout
	}
	perSource := s.ReadsPerSource
	if perSource <= 0 {
		perSource = DefaultReadsPerSource
	}
	bySource := map[string][]int{}
	for i, registration := range registrations {
		bySource[registration.LogbookID] = append(bySource[registration.LogbookID], i)
	}
	var wait sync.WaitGroup
	for _, indexes := range bySource {
		wait.Add(1)
		go func() {
			defer wait.Done()
			sourceCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			slots := make(chan struct{}, perSource)
			var reads sync.WaitGroup
			for _, i := range indexes {
				reads.Add(1)
				go func() {
					defer reads.Done()
					select {
					case slots <- struct{}{}:
					case <-sourceCtx.Done():
						results[i] = readResult{err: sourceCtx.Err()}
						return
					}
					defer func() { <-slots }()
					records, truncated, err := s.Logbooks.Read(sourceCtx, registrations[i].LogbookID, registrations[i].TraceID)
					results[i] = readResult{records: records, truncated: truncated, err: err}
				}()
			}
			reads.Wait()
		}()
	}
	wait.Wait()
	return results
}

func (s Service) sourceName(logbookID string) string {
	if name := s.Sources[logbookID]; name != "" {
		return name
	}
	return logbookID
}
