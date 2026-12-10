package uses

import "slices"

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

// Activities describes verwerkingsactiviteiten by their full URI, from the
// register in memory. False means the register does not hold the URI.
type Activities interface {
	Lookup(uri string) (Activity, bool)
}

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

// describeAll describes each URI the register holds. A URI missing from the
// result is not in the register; its use then carries the notice.
func (s Service) describeAll(uris []string) map[string]Activity {
	described := map[string]Activity{}
	if s.Activities == nil {
		return described
	}
	for _, uri := range uris {
		if activity, ok := s.Activities.Lookup(uri); ok {
			activity.URI = uri
			described[uri] = activity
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
