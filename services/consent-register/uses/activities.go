package uses

import (
	"context"
	"errors"
	"slices"
	"time"
)

// Activity describes one verwerkingsactiviteit as the register of its
// Verantwoordelijke serves it. URI is the full reference a record carries
// (dpl.core.processing_activity_id), and what the register resolves.
type Activity struct {
	URI               string
	ID                string
	Version           string
	Name              string
	Verantwoordelijke string
	Doel              string
	// Grondslag is the toelichting of the lawful basis, GrondslagSoort the
	// AVG article 6(1) ground (toestemming, wettelijke_verplichting, …).
	Grondslag                   string
	GrondslagSoort              string
	CategorieenBetrokkenen      []string
	CategorieenPersoonsgegevens []string
	Ontvangers                  []string
}

// Activities describes verwerkingsactiviteiten by their full URI.
// ErrUnknownActivity means no register this service reads holds the URI;
// any other error means the registers could not be asked.
type Activities interface {
	Lookup(ctx context.Context, uri string) (Activity, error)
}

// ErrUnknownActivity is returned for a URI no register describes.
var ErrUnknownActivity = errors.New("no register describes this activity")

// RoleSource is the role of the organisation behind the activity of a use:
// the source that delivered. The register reads no other organisation's
// logbook, so it is the only role it gives.
const RoleSource = "bron"

// UseActivity is one verwerkingsactiviteit a use took part in, at one
// organisation. Activity holds only its URI when no register could describe
// it; the use then carries NoticeActivityUnavailable.
type UseActivity struct {
	Role         string
	Organisation string
	Activity
}

// NoticeActivityUnavailable says at least one activity of a use could not be
// described: no register could be read, or none holds its URI. The use is
// still shown (D2).
const NoticeActivityUnavailable = "activity_unavailable"

// DefaultDescribeTimeout bounds all descriptions of one answer together. It
// keeps the answer well inside the portal's upstream timeout, after the
// logbook reads have had theirs.
const DefaultDescribeTimeout = 2 * time.Second

// DefaultDescribesAtOnce caps the descriptions asked at once.
const DefaultDescribesAtOnce = 8

func (s Service) describeTimeout() time.Duration {
	if s.DescribeTimeout > 0 {
		return s.DescribeTimeout
	}
	return DefaultDescribeTimeout
}

// describeAll describes each URI once, a few at a time and all within one
// deadline (DescribeTimeout). A URI missing from the result could not be
// described in time, or at all; its use then carries the notice. The
// answer does not wait for a lookup past the deadline.
func (s Service) describeAll(ctx context.Context, uris []string) map[string]Activity {
	described := map[string]Activity{}
	if s.Activities == nil || len(uris) == 0 {
		return described
	}
	ctx, cancel := context.WithTimeout(ctx, s.describeTimeout())
	defer cancel()
	type result struct {
		uri      string
		activity Activity
		ok       bool
	}
	// Buffered for every URI, so a lookup that ends after the deadline
	// never blocks.
	results := make(chan result, len(uris))
	slots := make(chan struct{}, DefaultDescribesAtOnce)
	for _, uri := range uris {
		go func() {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				results <- result{uri: uri}
				return
			}
			defer func() { <-slots }()
			activity, err := s.Activities.Lookup(ctx, uri)
			results <- result{uri: uri, activity: activity, ok: err == nil}
		}()
	}
	for range uris {
		select {
		case r := <-results:
			if r.ok {
				r.activity.URI = r.uri
				described[r.uri] = r.activity
			}
		case <-ctx.Done():
			return described
		}
	}
	return described
}

// activitiesOf gives the verwerkingsactiviteit of one use: the delivery the
// source's record names, with its URI only (describeAll describes them for
// all uses at once). None when the record names no activity.
func activitiesOf(source string, record Record) []UseActivity {
	if record.ActivityURI == "" {
		return []UseActivity{}
	}
	organisation := record.Organisation
	if organisation == "" {
		organisation = source
	}
	return []UseActivity{{Role: RoleSource, Organisation: organisation, Activity: Activity{URI: record.ActivityURI}}}
}

// noticesOf fills in the descriptions of one use's activities and gives its
// notices. Each URI not described is added to the report once.
func noticesOf(activities []UseActivity, described map[string]Activity, record Record, report *Report) []string {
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
	return notices
}
