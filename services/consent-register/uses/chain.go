package uses

import (
	"context"
	"slices"
	"sync"
)

// ChainRecord is what the register keeps of one record in a use's chain:
// the activity, the organisation and its role. Nothing that names the
// citizen.
type ChainRecord struct {
	Role         string
	Organisation string
	ActivityURI  string
}

// Chain reads the processings one trace took part in beyond the source's
// delivery: the service provider's own logbook first (RoleServiceProvider),
// then the logbooks its records point to (RoleSource), in that order. An
// error means the chain could not be read whole; the records are what could
// be read.
type Chain interface {
	Read(ctx context.Context, serviceProviderOIN, traceID string) ([]ChainRecord, error)
}

// NoticeChainIncomplete says the processings of a use could not all be
// read: a logbook in the chain could not be read, or the chain stopped
// before it reached the source. The use and what could be read are still
// shown (D2).
const NoticeChainIncomplete = "chain_incomplete"

// DefaultChainReads is how many chains are read at once for one consent.
const DefaultChainReads = 8

type chainResult struct {
	records []ChainRecord
	err     error
}

// readChains reads the chain of every trace once, a few at a time and all
// within one deadline (ReadTimeout). A nil Chain reads nothing and is not
// incomplete: the register then shows only the delivery.
func (s Service) readChains(ctx context.Context, serviceProviderOIN string, traceIDs []string) map[string]chainResult {
	results := make(map[string]chainResult, len(traceIDs))
	if s.Chain == nil {
		return results
	}
	timeout := s.ReadTimeout
	if timeout <= 0 {
		timeout = DefaultReadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var mu sync.Mutex
	var wait sync.WaitGroup
	slots := make(chan struct{}, DefaultChainReads)
	for _, traceID := range traceIDs {
		wait.Add(1)
		go func() {
			defer wait.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				mu.Lock()
				results[traceID] = chainResult{err: ctx.Err()}
				mu.Unlock()
				return
			}
			defer func() { <-slots }()
			records, err := s.Chain.Read(ctx, serviceProviderOIN, traceID)
			mu.Lock()
			results[traceID] = chainResult{records: records, err: err}
			mu.Unlock()
		}()
	}
	wait.Wait()
	return results
}

// activitiesOf gives the verwerkingsactiviteiten of one use, grouped per
// organisation: the service provider's first, then the source's main
// logbook, then the delivery the source's record names. Each URI once, with
// its URI only: describeAll describes them for all uses at once.
func activitiesOf(source string, record Record, chain chainResult) []UseActivity {
	var ordered []UseActivity
	seen := map[string]bool{}
	add := func(activity UseActivity) {
		if activity.URI == "" || seen[activity.URI] {
			return
		}
		seen[activity.URI] = true
		ordered = append(ordered, activity)
	}
	for _, link := range chain.records {
		add(UseActivity{Role: link.Role, Organisation: link.Organisation, Activity: Activity{URI: link.ActivityURI}})
	}
	organisation := record.Organisation
	if organisation == "" {
		organisation = source
	}
	add(UseActivity{Role: RoleSource, Organisation: organisation, Activity: Activity{URI: record.ActivityURI}})

	// Group per organisation, in the order each first appears.
	var organisations []string
	for _, activity := range ordered {
		if !slices.Contains(organisations, activity.Organisation) {
			organisations = append(organisations, activity.Organisation)
		}
	}
	activities := make([]UseActivity, 0, len(ordered))
	for _, name := range organisations {
		for _, activity := range ordered {
			if activity.Organisation == name {
				activities = append(activities, activity)
			}
		}
	}

	return activities
}

// noticesOf fills in the descriptions of one use's activities and gives its
// notices. Each URI not described is added to the report once.
func noticesOf(activities []UseActivity, described map[string]Activity, record Record, chain chainResult, report *Report) []string {
	notices := []string{}
	undescribed := false
	for i := range activities {
		description, ok := described[activities[i].URI]
		if !ok {
			undescribed = true
			if !slices.Contains(report.UndescribedActivities, activities[i].URI) {
				report.UndescribedActivities = append(report.UndescribedActivities, activities[i].URI)
			}
			continue
		}
		activities[i].Activity = description
	}
	if undescribed || record.ActivityURI == "" {
		notices = append(notices, NoticeActivityUnavailable)
	}
	if chain.err != nil {
		notices = append(notices, NoticeChainIncomplete)
	}
	return notices
}
