package issuance_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/testpki"
)

// A wallet limits its token with authorization_details to configurations of
// the offer (OpenID4VCI 1.0 section 6.1.1).

func limitedTo(details string) func(*issuance.TokenRequest) {
	return func(r *issuance.TokenRequest) { r.AuthorizationDetails = details }
}

const (
	incomeDetail = `{"type":"openid_credential","credential_configuration_id":"income"}`
	mdocDetail   = `{"type":"openid_credential","credential_configuration_id":"` + mdocConfig + `"}`
)

// withClaims is authorization_details for the mdoc with a claims member.
func withClaims(claims string) string {
	return `[{"type":"openid_credential","credential_configuration_id":"` + mdocConfig + `","claims":` + claims + `}]`
}

// configurationsOf are the configurations a token is for, in order.
func configurationsOf(tok oid4vci.TokenResponse) string {
	out := ""
	for _, d := range tok.AuthorizationDetails {
		if len(d.CredentialIdentifiers) != 1 {
			return "not one credential identifier"
		}
		out += d.CredentialConfigurationID + " "
	}
	return out
}

func TestTokenLimitedToConfigurations(t *testing.T) {
	target := tax("eudi")
	for name, tc := range map[string]struct{ details, want string }{
		"one of two":                      {"[" + mdocDetail + "]", mdocConfig + " "},
		"the same one twice":              {"[" + mdocDetail + "," + mdocDetail + "]", mdocConfig + " "},
		"both":                            {"[" + mdocDetail + "," + incomeDetail + "]", "income " + mdocConfig + " "},
		"claims do not limit it":          {withClaims(`[{"path":["ns","bsn"]},{"path":["ns","a",null,0],"mandatory":true}]`), mdocConfig + " "},
		"no authorization_details: whole": {"", "income " + mdocConfig + " "},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMDocEnv(t, nil)
			tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, offerBoth(t, m.walletEnv, target, "ref"), nil, testpki.NewKey(t), limitedTo(tc.details))
			if err != nil {
				t.Fatal(err)
			}
			if got := configurationsOf(tok); got != tc.want {
				t.Errorf("token for %q, want %q", got, tc.want)
			}
		})
	}
}

// Only the configurations named decide about a refresh token, and a refresh
// gives them alone.
func TestLimitedTokenRefresh(t *testing.T) {
	target := tax("eudi")
	m := newMDocEnv(t, nil)
	m.settings.setRefresh("income", issuance.Refresh{})
	m.settings.setRefresh(mdocConfig, issuance.Refresh{Enabled: true, Lifetime: time.Hour})
	dpopKey := testpki.NewKey(t)
	redeem := func(details string) oid4vci.TokenResponse {
		t.Helper()
		tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, offerBoth(t, m.walletEnv, target, "ref"), nil, dpopKey, limitedTo(details))
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	if tok := redeem(""); tok.RefreshToken != "" {
		t.Error("a refresh token for an offer with a configuration without refresh")
	}
	if tok := redeem("[" + incomeDetail + "]"); tok.RefreshToken != "" {
		t.Error("a refresh token for a configuration without refresh")
	}
	tok := redeem("[" + mdocDetail + "]")
	if tok.RefreshToken == "" {
		t.Fatal("no refresh token for the configuration with refresh")
	}
	// A refresh ignores authorization_details, also for another configuration.
	for _, details := range []string{"", "[" + incomeDetail + "]"} {
		next, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantRefreshToken, tok.RefreshToken, nil, dpopKey, limitedTo(details))
		if err != nil {
			t.Fatal(err)
		}
		if got := configurationsOf(next); got != mdocConfig+" " {
			t.Fatalf("refreshed token for %q", got)
		}
		res, err := credentialWith(t, m.walletEnv, target, next, dpopKey, keys(t, 1, nil))
		if err != nil || len(res.Credentials) != 1 {
			t.Fatalf("credential after the refresh = %+v, %v", res, err)
		}
		verifyMDoc(t, m, res.Credentials[0].Credential)
	}
}

// The issuer drops the claims of the other configurations: nothing can ask
// for them any more.
func TestLimitedTokenCredentials(t *testing.T) {
	target := tax("eudi")
	m := newMDocEnv(t, nil)
	dpopKey := testpki.NewKey(t)
	c := offerBoth(t, m.walletEnv, target, "ref")
	sum := sha256.Sum256([]byte(c))
	var other string
	before, err := m.mem.UnusedCode(context.Background(), target.Provider, target.Profile, base64.RawURLEncoding.EncodeToString(sum[:]), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range before.Documents {
		if d.ConfigurationID == "income" {
			other = d.CredentialID
		}
	}
	tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, c, nil, dpopKey, limitedTo("["+mdocDetail+"]"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = credentialOf(t, m.walletEnv, target, tok, dpopKey, other, keys(t, 1, nil))
	refusedWith(t, err, oid4vci.ErrUnknownCredentialID)
	after, err := m.mem.Session(context.Background(), before.ID)
	if err != nil || len(after.Documents) != 1 || after.Documents[0].ConfigurationID != mdocConfig {
		t.Errorf("session after the token = %+v, %v", after.Documents, err)
	}
}

// Refused details leave the code as it was, so the wallet can try again.
func TestLimitedTokenRefusals(t *testing.T) {
	target := tax("eudi")
	m := newMDocEnv(t, nil)
	c := offerBoth(t, m.walletEnv, target, "ref")
	for name, details := range map[string]string{
		"a configuration that does not exist":       `[{"type":"openid_credential","credential_configuration_id":"nope"}]`,
		"a configuration of the issuer not offered": `[{"type":"openid_credential","credential_configuration_id":"death"}]`,
		"one of the offer and one not":              "[" + mdocDetail + `,{"type":"openid_credential","credential_configuration_id":"death"}]`,
		"no configuration":                          `[{"type":"openid_credential"}]`,
		"another type":                              `[{"type":"payment_initiation","credential_configuration_id":"` + mdocConfig + `"}]`,
		"no details":                                `[]`,
		"no array":                                  mdocDetail,
		"claims that are text":                      withClaims(`"bsn"`),
		"claims that are null":                      withClaims(`null`),
		"no claims in the array":                    withClaims(`[]`),
		"a claim without a path":                    withClaims(`[{"mandatory":true}]`),
		"a path that is text":                       withClaims(`[{"path":"bsn"}]`),
		"a path with an object":                     withClaims(`[{"path":["ns","a",{}]}]`),
		"a mandatory that is text":                  withClaims(`[{"path":["ns","bsn"],"mandatory":"yes"}]`),
		"a path without a namespace":                withClaims(`[{"path":["bsn"]}]`),
		"the same path twice":                       withClaims(`[{"path":["ns","bsn"]},{"path":["ns","bsn"]}]`),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, c, nil, testpki.NewKey(t), limitedTo(details))
			refusedWith(t, err, oid4vci.ErrInvalidAuthorizationDetails)
		})
	}
	if _, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, c, nil, testpki.NewKey(t), limitedTo("["+mdocDetail+"]")); err != nil {
		t.Errorf("the code after the refusals: %v", err)
	}
	_, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, c, nil, testpki.NewKey(t), limitedTo("["+mdocDetail+"]"))
	refusedWith(t, err, oid4vci.ErrInvalidGrant)
}

// When only the credential asked for has expired, the code stays good for
// the other one.
func TestLimitedTokenExpired(t *testing.T) {
	target := tax("eudi")
	m := newMDocEnv(t, nil)
	m.settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 1})
	// The offer is from 61 seconds ago.
	*m.offset = -61 * time.Second
	c := offerBoth(t, m.walletEnv, target, "ref")
	*m.offset = 0
	_, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, c, nil, testpki.NewKey(t), limitedTo("["+incomeDetail+"]"))
	refusedWith(t, err, oid4vci.ErrInvalidGrant)
	tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, c, nil, testpki.NewKey(t), limitedTo("["+mdocDetail+"]"))
	if err != nil {
		t.Fatal(err)
	}
	if got := configurationsOf(tok); got != mdocConfig+" " {
		t.Errorf("token for %q", got)
	}
}
