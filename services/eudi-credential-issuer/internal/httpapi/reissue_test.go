package httpapi_test

// Re-issuance from a new answer of the source: the issuer sends the source
// request of the first issuance again, and what the source answers decides
// about the new copies and the ones the wallet has.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/testpki"
)

// refreshed redeems a refresh token and returns the token response.
func (w *wallet) refreshed(t *testing.T, refreshToken string) oid4vci.TokenResponse {
	t.Helper()
	status, body := w.refresh(refreshToken, nil)
	if status != http.StatusOK {
		t.Fatalf("refresh = %d %v", status, body)
	}
	var tok oid4vci.TokenResponse
	remarshal(t, body, &tok)
	return tok
}

// held is a wallet that got a credential with a refresh token.
type held struct {
	*wallet
	refreshToken string
	credential   string
	// request is what the source was asked for it.
	request string
}

// issued issues a credential for an offer about the persons of subject.
func issued(t *testing.T, f *fixture, subject map[string]any) held {
	t.Helper()
	status, body := f.offer(map[string]any{
		"profile": "eudi", "credential_configuration_ids": []string{incomeConfig},
		"subject": subject, "parameters": map[string]string{"jaar": "2025"}, "reference": "case-1",
	})
	if status != http.StatusCreated {
		t.Fatalf("offer = %d %v", status, body)
	}
	grants := body["credential_offer"].(map[string]any)["grants"].(map[string]any)
	return redeemed(t, f, grants[oid4vci.GrantPreAuthorizedCode].(map[string]any)["pre-authorized_code"].(string))
}

// redeemed issues the credential of a pre-authorized code.
func redeemed(t *testing.T, f *fixture, code string) held {
	t.Helper()
	w := f.wallet("eudi")
	tok := w.token(code)
	if tok.RefreshToken == "" {
		t.Fatal("no refresh token")
	}
	cred, _ := issueFor(t, w, tok)
	return held{wallet: w, refreshToken: tok.RefreshToken, credential: cred, request: string(f.lastSourceBody())}
}

func applicant() map[string]any { return map[string]any{"bsn": "999990019"} }

// again refreshes and asks for the credential.
func (h held) again(t *testing.T) (int, map[string]any) {
	t.Helper()
	return h.issueWith(t, h.refreshed(t, h.refreshToken))
}

// credentialOf is the first credential of a credential response.
func credentialOf(t *testing.T, status int, body map[string]any) string {
	t.Helper()
	list, _ := body["credentials"].([]any)
	if status != http.StatusOK || len(list) == 0 {
		t.Fatalf("credential = %d %v, want credentials", status, body)
	}
	return list[0].(map[string]any)["credential"].(string)
}

func wantDenied(t *testing.T, status int, body map[string]any) {
	t.Helper()
	if status != http.StatusBadRequest || body["error"] != "credential_request_denied" {
		t.Fatalf("credential = %d %v, want credential_request_denied", status, body)
	}
}

func wantValid(t *testing.T, f *fixture, what, cred string) {
	t.Helper()
	if revoked(t, f, cred) {
		t.Errorf("%s is revoked", what)
	}
}

func wantRevoked(t *testing.T, f *fixture, what, cred string) {
	t.Helper()
	if !revoked(t, f, cred) {
		t.Errorf("%s is not revoked", what)
	}
}

// The source has data: new copies with what it answers now, and the earlier
// ones are revoked.
func TestReissue(t *testing.T) {
	f := newFixture(t)
	h := issued(t, f, applicant())

	changed := map[string]any{}
	for k, v := range f.sourceDocs[0] {
		changed[k] = v
	}
	changed["attributes"] = map[string]any{"year": "2025", "income": 45000, "address": map[string]any{"city": "Zwolle"}}
	f.setSource(http.StatusOK, []map[string]any{changed})
	status, body := h.again(t)
	second := credentialOf(t, status, body)
	if got := parseCredential(t, f, second)["income"]; got != json.Number("45000") && got != float64(45000) {
		t.Errorf("income = %v, want what the source has now", got)
	}
	wantRevoked(t, f, "the earlier credential", h.credential)
	wantValid(t, f, "the new credential", second)

	// The wallet lost the response: it asks again, and holds valid copies.
	status, body = h.again(t)
	third := credentialOf(t, status, body)
	wantRevoked(t, f, "the credential that got lost", second)
	wantValid(t, f, "the last credential", third)
}

// The source is asked exactly what it was asked before, marked as a
// re-issuance, however the person was known.
func TestReissueSendsTheFirstRequest(t *testing.T) {
	expect := func(t *testing.T, f *fixture, h held) {
		t.Helper()
		status, body := h.again(t)
		credentialOf(t, status, body)
		if got, want := string(f.lastSourceBody()), `{"reissue":`+h.request+`}`; got != want {
			t.Errorf("source request\n%s\nwant\n%s", got, want)
		}
		if got := f.lastSourceCall().Get("jaar"); got != "2025" {
			t.Errorf("parameter jaar = %q, want 2025", got)
		}
	}
	t.Run("a credential about another person", func(t *testing.T) {
		f := newFixture(t)
		expect(t, f, issued(t, f, map[string]any{"bsn": "999990019", "bsnOverledene": "999991772"}))
	})
	t.Run("a disclosed PID, without a new disclosure", func(t *testing.T) {
		f := newFixture(t)
		_, body := f.disclose(t, "eudi", "bsn")
		grant := f.disclosedOffer(t, "eudi", body).Grants[oid4vci.GrantPreAuthorizedCode]
		var g oid4vci.PreAuthorizedCodeGrant
		remarshal(t, grant, &g)
		expect(t, f, redeemed(t, f, g.PreAuthorizedCode))
	})
	t.Run("a login", func(t *testing.T) {
		f := newFixture(t)
		w := f.acfWallet()
		status, body := w.tokenForCode(w.code(nil), nil, nil)
		if status != http.StatusOK {
			t.Fatalf("token = %d %v", status, body)
		}
		var tok oid4vci.TokenResponse
		remarshal(t, body, &tok)
		cred, _ := issueFor(t, w.wallet, tok)
		expect(t, f, held{wallet: w.wallet, refreshToken: tok.RefreshToken, credential: cred, request: string(f.lastSourceBody())})
	})
}

// The source has no data any more: the earlier copies are revoked, there
// are no new ones, and the refresh token is of no use.
func TestReissueWithoutData(t *testing.T) {
	f := newFixture(t)
	h := issued(t, f, applicant())
	f.failSource(http.StatusNotFound, "no_data")
	tok := h.refreshed(t, h.refreshToken)
	status, body := h.issueWith(t, tok)
	wantDenied(t, status, body)
	wantRevoked(t, f, "the earlier credential", h.credential)

	// Also when the source has data again: the citizen starts over.
	f.setSource(http.StatusOK, f.sourceDocs)
	if status, body := h.refresh(h.refreshToken, nil); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("refresh = %d %v, want invalid_grant", status, body)
	}
}

// The end holds for every access token of the issuance, also one from
// before it: the source is not asked for a credential that cannot be issued.
func TestAnEndedReissueAsksNoSource(t *testing.T) {
	f := newFixture(t)
	w := f.wallet("eudi")
	first := w.token(f.preAuthCode("eudi"))
	one, two := w.refreshed(t, first.RefreshToken), w.refreshed(t, first.RefreshToken)
	f.failSource(http.StatusNotFound, "no_data")
	status, body := w.issueWith(t, one)
	wantDenied(t, status, body)

	f.setSource(http.StatusOK, f.sourceDocs)
	calls := f.sourceCallCount()
	for name, tok := range map[string]oid4vci.TokenResponse{"the same request": one, "another refresh": two, "the first token": first} {
		if status, body := w.issueWith(t, tok); status != http.StatusBadRequest || body["error"] != "credential_request_denied" {
			t.Errorf("%s = %d %v, want credential_request_denied", name, status, body)
		}
	}
	if got := f.sourceCallCount(); got != calls {
		t.Errorf("the source was asked %d times", got-calls)
	}
}

// A wallet that refreshes before it used its first access token: what the
// source answered for the offer is out of date once newer copies are out.
func TestTheFirstCredentialAfterAReissue(t *testing.T) {
	f := newFixture(t)
	w := f.wallet("eudi")
	first := w.token(f.preAuthCode("eudi"))
	request := string(f.lastSourceBody())
	status, body := w.issueWith(t, w.refreshed(t, first.RefreshToken))
	newer := credentialOf(t, status, body)

	changed := map[string]any{}
	for k, v := range f.sourceDocs[0] {
		changed[k] = v
	}
	changed["attributes"] = map[string]any{"year": "2026", "income": 45000, "address": map[string]any{"city": "Zwolle"}}
	f.setSource(http.StatusOK, []map[string]any{changed})
	status, body = w.issueWith(t, first)
	last := credentialOf(t, status, body)
	if got := parseCredential(t, f, last)["year"]; got != "2026" {
		t.Errorf("year = %v, want what the source has now", got)
	}
	if got, want := string(f.lastSourceBody()), `{"reissue":`+request+`}`; got != want {
		t.Errorf("source request %s, want %s", got, want)
	}
	wantRevoked(t, f, "the credential before it", newer)
	wantValid(t, f, "the last credential", last)
}

// The policy of the source refuses: no new copies, the earlier ones stay
// valid, and the wallet can try again.
func TestReissueRefused(t *testing.T) {
	f := newFixture(t)
	h := issued(t, f, applicant())
	f.failSource(http.StatusForbidden, "refused")
	status, body := h.again(t)
	wantDenied(t, status, body)
	wantValid(t, f, "the earlier credential", h.credential)

	f.setSource(http.StatusOK, f.sourceDocs)
	status, body = h.again(t)
	credentialOf(t, status, body)
	wantRevoked(t, f, "the earlier credential", h.credential)
}

// Without a usable answer the re-issuance is deferred and nothing is
// revoked: only an answer that says so has consequences.
func TestReissueDeferred(t *testing.T) {
	for name, answer := range map[string]struct {
		status int
		reason string
	}{
		"the adapter reports the source or its PDP as unavailable": {http.StatusBadGateway, "source_unavailable"},
		"an error of the adapter":                                  {http.StatusInternalServerError, ""},
		"a 404 that gives no reason":                               {http.StatusNotFound, ""},
		"a 403 that gives no reason":                               {http.StatusForbidden, ""},
		"an answer that cannot be read":                            {http.StatusOK, "cut off"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			h := issued(t, f, applicant())
			f.failSource(answer.status, answer.reason)
			status, body := h.again(t)
			if status != http.StatusAccepted || body["transaction_id"] == nil {
				t.Fatalf("credential = %d %v, want 202 with a transaction_id", status, body)
			}
			wantValid(t, f, "the earlier credential", h.credential)
		})
	}
}

// A deferred re-issuance ends as one that was not deferred.
func TestReissueAfterTheDeferral(t *testing.T) {
	start := func(t *testing.T) (*fixture, held, func() (int, map[string]any)) {
		t.Helper()
		f := newFixture(t)
		h := issued(t, f, applicant())
		f.failSource(http.StatusBadGateway, "source_unavailable")
		tok := h.refreshed(t, h.refreshToken)
		_, body := h.issueWith(t, tok)
		request := map[string]any{"transaction_id": body["transaction_id"]}
		if status, body := h.deferred(tok.AccessToken, nil, request); status != http.StatusAccepted || body["transaction_id"] != request["transaction_id"] {
			t.Fatalf("deferred = %d %v, want 202 with the same transaction_id", status, body)
		}
		return f, h, func() (int, map[string]any) {
			t.Helper()
			return h.deferred(tok.AccessToken, nil, request)
		}
	}
	t.Run("data", func(t *testing.T) {
		f, h, ask := start(t)
		f.setSource(http.StatusOK, f.sourceDocs)
		status, body := ask()
		wantValid(t, f, "the new credential", credentialOf(t, status, body))
		wantRevoked(t, f, "the earlier credential", h.credential)
		if got, want := string(f.lastSourceBody()), `{"reissue":`+h.request+`}`; got != want {
			t.Errorf("source request %s, want %s", got, want)
		}
	})
	t.Run("no data", func(t *testing.T) {
		f, h, ask := start(t)
		f.failSource(http.StatusNotFound, "no_data")
		status, body := ask()
		wantDenied(t, status, body)
		wantRevoked(t, f, "the earlier credential", h.credential)
	})
	t.Run("refused", func(t *testing.T) {
		f, h, ask := start(t)
		f.failSource(http.StatusForbidden, "refused")
		status, body := ask()
		wantDenied(t, status, body)
		wantValid(t, f, "the earlier credential", h.credential)
		if status, body := ask(); status != http.StatusBadRequest || body["error"] != "invalid_transaction_id" {
			t.Errorf("the transaction after the refusal = %d %v, want invalid_transaction_id", status, body)
		}
	})
	t.Run("the source is away for longer than the deferral", func(t *testing.T) {
		f := newFixtureWith(t, func(_ *fixture, cfg *issuance.Config) { cfg.DeferralTTL = time.Minute })
		h := issued(t, f, applicant())
		f.failSource(http.StatusBadGateway, "source_unavailable")
		f.clock.Advance(-59 * time.Second)
		tok := h.refreshed(t, h.refreshToken)
		_, body := h.issueWith(t, tok)
		f.clock.Advance(61 * time.Second)
		f.setSource(http.StatusOK, f.sourceDocs)
		if status, body := h.deferred(tok.AccessToken, nil, map[string]any{"transaction_id": body["transaction_id"]}); status != http.StatusBadRequest || body["error"] != "invalid_transaction_id" {
			t.Fatalf("deferred = %d %v, want invalid_transaction_id", status, body)
		}
		wantValid(t, f, "the earlier credential", h.credential)
		status, body := h.again(t)
		credentialOf(t, status, body)
	})
}

// While a transaction waits for the source, the wallet goes on with its
// refresh token. The transaction goes by what is true when it is asked for.
func TestADeferralAfterOtherRequests(t *testing.T) {
	askAgain := func(w *wallet, tok oid4vci.TokenResponse, body map[string]any) func() (int, map[string]any) {
		return func() (int, map[string]any) {
			return w.deferred(tok.AccessToken, nil, map[string]any{"transaction_id": body["transaction_id"]})
		}
	}
	wantWaiting := func(t *testing.T, status int, body map[string]any) {
		t.Helper()
		if status != http.StatusAccepted || body["transaction_id"] == nil {
			t.Fatalf("credential = %d %v, want 202 with a transaction_id", status, body)
		}
	}
	t.Run("the source has told that it has no data", func(t *testing.T) {
		f := newFixture(t)
		h := issued(t, f, applicant())
		f.failSource(http.StatusBadGateway, "source_unavailable")
		tok := h.refreshed(t, h.refreshToken)
		status, body := h.issueWith(t, tok)
		wantWaiting(t, status, body)
		ask := askAgain(h.wallet, tok, body)
		f.failSource(http.StatusNotFound, "no_data")
		other := h.refreshed(t, h.refreshToken)
		status, body = h.issueWith(t, other)
		wantDenied(t, status, body)

		f.setSource(http.StatusOK, f.sourceDocs)
		calls := f.sourceCallCount()
		status, body = ask()
		wantDenied(t, status, body)
		if got := f.sourceCallCount(); got != calls {
			t.Errorf("the source was asked %d times", got-calls)
		}
	})
	t.Run("a first issuance that waited, after the wallet got copies", func(t *testing.T) {
		f := newFixture(t)
		w, tok, status, body := deferredStart(t, f)
		wantWaiting(t, status, body)
		ask := askAgain(w.wallet, tok, body)
		f.setSource(http.StatusOK, f.sourceDocs)
		status, body = w.issueWith(t, w.refreshed(t, tok.RefreshToken))
		newer := credentialOf(t, status, body)

		// A 404 that gives no reason says nothing about those copies.
		f.failSource(http.StatusNotFound, "")
		status, body = ask()
		wantWaiting(t, status, body)
		wantValid(t, f, "the credential the wallet got meanwhile", newer)
		if got := string(f.lastSourceBody()); !strings.HasPrefix(got, `{"reissue":`) {
			t.Errorf("source request %s, want a re-issuance", got)
		}
		f.setSource(http.StatusOK, f.sourceDocs)
		status, body = ask()
		wantValid(t, f, "the last credential", credentialOf(t, status, body))
		wantRevoked(t, f, "the credential before it", newer)
	})
	t.Run("a first issuance that waited, while the wallet gets copies", func(t *testing.T) {
		f := newFixture(t)
		w, tok, status, body := deferredStart(t, f)
		wantWaiting(t, status, body)
		ask := askAgain(w.wallet, tok, body)
		var newer string
		f.duringSource = func() {
			f.setSource(http.StatusOK, f.sourceDocs)
			status, body := w.issueWith(t, w.refreshed(t, tok.RefreshToken))
			newer = credentialOf(t, status, body)
			f.failSource(http.StatusNotFound, "")
		}
		status, body = ask()
		wantWaiting(t, status, body)
		wantValid(t, f, "the credential the wallet got meanwhile", newer)
	})
	// The refresh token is made 59 seconds in the issuer's past and expires
	// after a minute (TestAnExpiredRefreshToken).
	t.Run("the refresh token has expired", func(t *testing.T) {
		f := newFixtureWith(t, func(_ *fixture, cfg *issuance.Config) { cfg.RefreshTTL = time.Minute })
		f.clock.Advance(-59 * time.Second)
		h := issued(t, f, applicant())
		f.failSource(http.StatusBadGateway, "source_unavailable")
		tok := h.refreshed(t, h.refreshToken)
		status, body := h.issueWith(t, tok)
		wantWaiting(t, status, body)
		ask := askAgain(h.wallet, tok, body)
		f.clock.Advance(61 * time.Second)
		f.setSource(http.StatusOK, f.sourceDocs)
		calls := f.sourceCallCount()
		status, body = ask()
		wantDenied(t, status, body)
		if got := f.sourceCallCount(); got != calls {
			t.Errorf("the source was asked %d times", got-calls)
		}
		wantValid(t, f, "the earlier credential", h.credential)
	})
}

// An access token from a refresh may outlive the refresh token. It gives no
// credential then: the source request ended with the refresh token.
func TestAnAccessTokenAfterTheRefreshTokenExpired(t *testing.T) {
	f := newFixtureWith(t, func(_ *fixture, cfg *issuance.Config) { cfg.RefreshTTL = time.Minute })
	f.clock.Advance(-59 * time.Second)
	h := issued(t, f, applicant())
	tok := h.refreshed(t, h.refreshToken)
	f.clock.Advance(61 * time.Second)
	calls := f.sourceCallCount()
	status, body := h.issueWith(t, tok)
	wantDenied(t, status, body)
	if got := f.sourceCallCount(); got != calls {
		t.Errorf("the source was asked %d times", got-calls)
	}
	wantValid(t, f, "the earlier credential", h.credential)
}

// A credential without a status leaves no status list entry that tells the
// wallet has it. An earlier deferred issuance is a re-issuance all the same:
// a bare 404 does not end the refresh token.
func TestADeferralAfterCopiesWithoutStatus(t *testing.T) {
	f := newFixtureWith(t, func(_ *fixture, cfg *issuance.Config) {
		cfg.Settings = shortSettings{issuance.ConfiguredSettings(*cfg)}
	})
	w, tok, _, waiting := deferredStart(t, f)
	f.setSource(http.StatusOK, f.sourceDocs)
	status, body := w.issueWith(t, w.refreshed(t, tok.RefreshToken))
	if parseCredential(t, f, credentialOf(t, status, body))["status"] != nil {
		t.Fatal("the credential has a status")
	}
	f.failSource(http.StatusNotFound, "")
	status, body = w.deferred(tok.AccessToken, nil, map[string]any{"transaction_id": waiting["transaction_id"]})
	if status != http.StatusAccepted {
		t.Fatalf("deferred = %d %v, want 202", status, body)
	}
	f.setSource(http.StatusOK, f.sourceDocs)
	status, body = w.issueWith(t, w.refreshed(t, tok.RefreshToken))
	credentialOf(t, status, body)
}

// A refresh alone asks no source and revokes nothing: the wallet may only
// need an access token. Neither does a refresh that is refused.
func TestARefreshAsksNoSource(t *testing.T) {
	f := newFixture(t)
	h := issued(t, f, applicant())
	calls := f.sourceCallCount()
	h.refreshed(t, h.refreshToken)
	if status, body := h.refresh(h.refreshToken, testpki.NewKey(t)); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("refresh with another DPoP key = %d %v, want invalid_grant", status, body)
	}
	other := f.wallet("eudi")
	other.clientID, other.dpopKey = "another-wallet", h.dpopKey
	other.wia = f.eudiWallet.WIA(t, other.clientID, other.wiaKey, time.Now().Add(time.Hour))
	if status, body := other.refresh(h.refreshToken, nil); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("refresh by another wallet = %d %v, want invalid_grant", status, body)
	}
	if got := f.sourceCallCount(); got != calls {
		t.Errorf("the source was asked %d times", got-calls)
	}
	wantValid(t, f, "the credential", h.credential)
}

// A credential is issued once per credential identifier: asking for it
// again is refused before the source hears of it.
func TestAnIssuedCredentialAsksNoSource(t *testing.T) {
	f := newFixture(t)
	h := issued(t, f, applicant())
	tok := h.refreshed(t, h.refreshToken)
	status, body := h.issueWith(t, tok)
	cred := credentialOf(t, status, body)
	calls := f.sourceCallCount()
	if status, body := h.issueWith(t, tok); status != http.StatusBadRequest || body["error"] != "invalid_credential_request" {
		t.Errorf("the same credential again = %d %v, want invalid_credential_request", status, body)
	}
	if got := f.sourceCallCount(); got != calls {
		t.Errorf("the source was asked %d times", got-calls)
	}
	wantValid(t, f, "the credential", cred)
}

// withSecondIncome adds a second credential configuration of the same type.
func withSecondIncome(_ *fixture, cfg *issuance.Config) {
	second := cfg.Configurations[0]
	second.ID, second.Scope = "income-copy", "income-copy"
	cfg.Configurations = append(cfg.Configurations, second)
}

// An offer with two types, of which the wallet has one issued again: the
// other stays valid.
func TestReissueOneOfTwoTypes(t *testing.T) {
	f := newFixtureWith(t, withSecondIncome)
	_, body := f.offer(map[string]any{"profile": "eudi", "credential_configuration_ids": []string{incomeConfig, "income-copy"}, "subject": applicant()})
	grants := body["credential_offer"].(map[string]any)["grants"].(map[string]any)
	w := f.wallet("eudi")
	tok := w.token(grants[oid4vci.GrantPreAuthorizedCode].(map[string]any)["pre-authorized_code"].(string))
	issue := func(tok oid4vci.TokenResponse, configuration string) string {
		t.Helper()
		for _, d := range tok.AuthorizationDetails {
			if d.CredentialConfigurationID == configuration {
				status, body := w.issueFor(t, tok.AccessToken, d.CredentialIdentifiers[0])
				return credentialOf(t, status, body)
			}
		}
		t.Fatalf("no %s in %v", configuration, tok.AuthorizationDetails)
		return ""
	}
	first, other := issue(tok, incomeConfig), issue(tok, "income-copy")
	issue(w.refreshed(t, tok.RefreshToken), incomeConfig)
	wantRevoked(t, f, "the earlier credential of that type", first)
	wantValid(t, f, "the credential of the other type", other)
}

// No refresh token for what cannot be asked again: a source that gives its
// answer once, or one that answered with several documents, of which a
// later answer would not tell which is which.
func TestNoRefreshToken(t *testing.T) {
	refreshToken := func(f *fixture) any {
		_, body := f.wallet("eudi").tokenRequest(f.preAuthCode("eudi"), nil)
		if body["access_token"] == nil {
			t.Fatalf("token = %v", body)
		}
		return body["refresh_token"]
	}
	t.Run("a source that answers once", func(t *testing.T) {
		f := newFixtureWith(t, func(_ *fixture, cfg *issuance.Config) { cfg.Configurations[0].SourceAnswersOnce = true })
		if rt := refreshToken(f); rt != nil {
			t.Errorf("refresh_token = %v, want none", rt)
		}
	})
	t.Run("several documents", func(t *testing.T) {
		f := newFixture(t)
		f.setSource(http.StatusOK, append(f.sourceDocs, f.sourceDocs[0]))
		if rt := refreshToken(f); rt != nil {
			t.Errorf("refresh_token = %v, want none", rt)
		}
	})
}

// shortSettings gives every type a validity of 24 hours.
type shortSettings struct{ issuance.Settings }

func (shortSettings) Validity(string) (issuance.Validity, bool) {
	return issuance.Validity{Kind: issuance.ValidityShort}, true
}

// A credential valid for 24 hours or less has no status to revoke: the
// wallet gets new copies and the earlier ones expire.
func TestReissueWithoutStatus(t *testing.T) {
	f := newFixtureWith(t, func(_ *fixture, cfg *issuance.Config) {
		cfg.Settings = shortSettings{issuance.ConfiguredSettings(*cfg)}
	})
	h := issued(t, f, applicant())
	if parseCredential(t, f, h.credential)["status"] != nil {
		t.Fatal("the credential has a status")
	}
	status, body := h.again(t)
	if parseCredential(t, f, credentialOf(t, status, body))["status"] != nil {
		t.Error("the new credential has a status")
	}
}
