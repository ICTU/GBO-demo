// Package chain reads, for one use of a consent, the processings beyond the
// source's delivery: why the service provider asked, and what the source did
// to answer. It follows the LDV read extension the way a reader is meant to
// put a chain together: read the logbook of the application that started
// the processing (the service provider's) by trace ID, then follow each
// record's dpl.read.nextLogbookId to the next logbook and read that one by
// the same trace ID. dev-portal-backend's /ldv/ does the same for the
// developer portal.
//
// The reading is a port, Logbooks. Its adapter, logbookreader.Chain, reads
// each logbook over FSC through the register's Outway, the way the
// register reads the delivery logbooks: the TransparantieApp model, where
// the reader follows the pointers itself, without a central register of
// processings.
//
// Of every record the port gives only the activity URI and the pointer,
// plus the organisation the logbook names itself after: an adapter must not
// pass subject identifiers or other attributes on. No error here names the
// trace.
package chain

import (
	"context"
	"errors"
	"fmt"

	"consent-register/uses"
)

// Record is what the register keeps of one logbook record.
type Record struct {
	ActivityURI string
	// NextLogbookID is dpl.read.nextLogbookId; empty when the record
	// points nowhere.
	NextLogbookID string
}

// Answer is one logbook's answer for one trace, reduced to Records.
type Answer struct {
	// Organisation is the Verantwoordelijke the logbook names itself after
	// (metadata.organizationName).
	Organisation string
	Records      []Record
	// Truncated says the logbook cut its answer off: it holds more records
	// of the trace than it sent. Records are still what it did send.
	Truncated bool
}

// Logbooks reads logbooks by trace ID. ErrUnknownLogbook means there is no
// way to read that logbook; any other error means it could not be read.
type Logbooks interface {
	// ServiceProvider reads the logbook of the service provider with this
	// OIN.
	ServiceProvider(ctx context.Context, serviceProviderOIN, traceID string) (Answer, error)
	// Read reads the logbook a dpl.read.nextLogbookId names.
	Read(ctx context.Context, logbookID, traceID string) (Answer, error)
}

// DefaultMaxLogbooks caps the logbooks one chain may visit after the
// service provider's, so a pointer loop or a long chain cannot keep a page
// waiting.
const DefaultMaxLogbooks = 8

// The reasons a chain is incomplete.
var (
	ErrUnknownLogbook          = errors.New("no way to read this logbook")
	ErrNoServiceProviderRecord = errors.New("the service provider's logbook holds no record of this trace")
	ErrNoPointer               = errors.New("no record of the service provider points to a further logbook")
	ErrNoRecord                = errors.New("a logbook the chain points to holds no record of this trace")
	ErrTooLong                 = errors.New("the chain visits more logbooks than allowed")
	ErrTruncated               = errors.New("a logbook in the chain cut its answer off")
)

// Follower implements uses.Chain over Logbooks.
type Follower struct {
	Logbooks Logbooks
	// MaxLogbooks is DefaultMaxLogbooks when zero.
	MaxLogbooks int
}

// Read implements uses.Chain: the service provider's records first
// (uses.RoleServiceProvider), then those of every logbook the pointers lead
// to (uses.RoleSource), breadth first. An error says the chain is
// incomplete; the records are what could be read. A truncated answer counts
// as incomplete, but its records are kept and its pointers followed.
func (f Follower) Read(ctx context.Context, serviceProviderOIN, traceID string) ([]uses.ChainRecord, error) {
	maxLogbooks := f.MaxLogbooks
	if maxLogbooks <= 0 {
		maxLogbooks = DefaultMaxLogbooks
	}
	first, err := f.Logbooks.ServiceProvider(ctx, serviceProviderOIN, traceID)
	if err != nil {
		return nil, fmt.Errorf("the service provider's logbook: %w", err)
	}
	var errs []error
	if first.Truncated {
		errs = append(errs, fmt.Errorf("the service provider's logbook: %w", ErrTruncated))
	}
	if len(first.Records) == 0 {
		return nil, errors.Join(append(errs, ErrNoServiceProviderRecord)...)
	}
	records := chainRecords(first, uses.RoleServiceProvider)
	queue := pointers(first)
	if len(queue) == 0 {
		return records, errors.Join(append(errs, ErrNoPointer)...)
	}

	visited := map[string]bool{}
	for len(queue) > 0 {
		logbookID := queue[0]
		queue = queue[1:]
		if visited[logbookID] {
			continue
		}
		visited[logbookID] = true
		if len(visited) > maxLogbooks {
			errs = append(errs, ErrTooLong)
			break
		}
		answer, err := f.Logbooks.Read(ctx, logbookID, traceID)
		if err != nil {
			errs = append(errs, fmt.Errorf("logbook %s: %w", logbookID, err))
			continue
		}
		if answer.Truncated {
			errs = append(errs, fmt.Errorf("logbook %s: %w", logbookID, ErrTruncated))
		}
		if len(answer.Records) == 0 {
			errs = append(errs, fmt.Errorf("%w: %s", ErrNoRecord, logbookID))
			continue
		}
		records = append(records, chainRecords(answer, uses.RoleSource)...)
		queue = append(queue, pointers(answer)...)
	}
	return records, errors.Join(errs...)
}

func chainRecords(answer Answer, role string) []uses.ChainRecord {
	out := make([]uses.ChainRecord, 0, len(answer.Records))
	for _, record := range answer.Records {
		if record.ActivityURI != "" {
			out = append(out, uses.ChainRecord{Role: role, Organisation: answer.Organisation, ActivityURI: record.ActivityURI})
		}
	}
	return out
}

// pointers gives the logbook IDs an answer points to, each once.
func pointers(answer Answer) []string {
	seen := map[string]bool{}
	var out []string
	for _, record := range answer.Records {
		if next := record.NextLogbookID; next != "" && !seen[next] {
			seen[next] = true
			out = append(out, next)
		}
	}
	return out
}
