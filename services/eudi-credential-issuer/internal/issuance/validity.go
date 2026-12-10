package issuance

import "time"

// shortLived is the validity of a credential without a revocation
// reference.
const shortLived = 24 * time.Hour

// validity returns nbf and exp of a credential with validity v, issued now
// for an offer with reference, and whether it goes without a status list
// entry.
//
// In days, with a reference, it is valid from the start of the day for
// v.Days, rounded so issuance time does not single it out. Without a
// reference nobody can revoke it: it is valid for 24 hours from the start
// of the hour (ARF VCR_01b), however many days, and keeps its status list
// entry as before. Short is those 24 hours, without a status list entry;
// minutes are v.Minutes from the start of the minute, without one.
func validity(now time.Time, v Validity, reference string) (time.Time, time.Time, bool) {
	now = now.UTC()
	switch v.Kind {
	case ValidityMinutes:
		nbf := now.Truncate(time.Minute)
		return nbf, nbf.Add(time.Duration(v.Minutes) * time.Minute), true
	case ValidityShort:
		nbf := now.Truncate(time.Hour)
		return nbf, nbf.Add(shortLived), true
	}
	if reference == "" {
		nbf := now.Truncate(time.Hour)
		return nbf, nbf.Add(shortLived), false
	}
	nbf := now.Truncate(24 * time.Hour)
	return nbf, nbf.AddDate(0, 0, v.Days), false
}
