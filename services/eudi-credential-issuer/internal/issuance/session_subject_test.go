package issuance_test

import (
	"testing"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/testpki"
)

// A session belongs to the subject that was established for it, whatever
// becomes of its configuration: the identifier may come back for another
// subject, or be away for a while and then come back.
func TestASessionKeepsItsSubjectWhenItsConfigurationChanges(t *testing.T) {
	aboutACompany := func(c *issuance.CredentialConfiguration) { c.Subject, c.Unbound = issuance.SubjectOrganisation, true }
	target := issuance.Target{Provider: "civil", Profile: "eudi"}
	for name, tc := range map[string]struct {
		change  func(*issuance.Config)
		refresh bool
		refused bool
	}{
		"unchanged":       {func(*issuance.Config) {}, true, false},
		"named a person":  {func(cfg *issuance.Config) { cfg.Configurations[1].Subject = issuance.SubjectPerson }, true, false},
		"about a company": {func(cfg *issuance.Config) { aboutACompany(&cfg.Configurations[1]) }, false, true},
		"no longer there": {func(cfg *issuance.Config) {
			cfg.Configurations[1].ID, cfg.Configurations[1].Scope = "other", "other"
		}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWalletEnv(t)
			c := offerAt(t, w, target, "")
			earlier, earlierKey := offerAt(t, w, target, ""), testpki.NewKey(t)
			held, err := tokenWith(t, w, target, oid4vci.GrantPreAuthorizedCode, earlier, nil, earlierKey)
			if err != nil || held.RefreshToken == "" {
				t.Fatalf("no refresh token to start with: %v", err)
			}
			w.svc = w.restart(t, tc.change)
			_, err = tokenWith(t, w, target, oid4vci.GrantRefreshToken, held.RefreshToken, nil, earlierKey)
			if tc.refused {
				refusedWith(t, err, oid4vci.ErrInvalidGrant)
			} else if err != nil {
				t.Error(err)
			}
			dpopKey := testpki.NewKey(t)
			tok, err := tokenWith(t, w, target, oid4vci.GrantPreAuthorizedCode, c, nil, dpopKey)
			if err != nil {
				t.Fatal(err)
			}
			if (tok.RefreshToken != "") != tc.refresh {
				t.Errorf("refresh token %q, want one: %v", tok.RefreshToken, tc.refresh)
			}
			var sets []attested
			if name != "about a company" { // which takes no key
				sets = []attested{keys(t, 1, nil)}
			}
			_, err = credentialOf(t, w, target, tok, dpopKey, identifierOf(t, tok, "death"), sets...)
			if !tc.refused {
				if err != nil {
					t.Error(err)
				}
				return
			}
			refusedWith(t, err, oid4vci.ErrUnknownCredentialID)
		})
	}
}
