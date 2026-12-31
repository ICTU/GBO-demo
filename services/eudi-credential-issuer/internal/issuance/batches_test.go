package issuance_test

import (
	"context"
	"crypto/ecdsa"
	"slices"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/oid4vci"
)

// The copies of an offer and of its refresh share a lineage, each batch with
// an id of its own; those of another offer have another. The re-issuance
// revokes the earlier copies, and the timeline says so.
func TestBatchesOfALineage(t *testing.T) {
	e, _, events := eventsEnv(t)
	target := tax("eudi")
	issue := func(tok oid4vci.TokenResponse, dpopKey *ecdsa.PrivateKey) issuance.Batch {
		t.Helper()
		if _, err := credentialAt(t, e, target, tok, dpopKey, attestedProof(t, e, target, newKeys(t, 1))); err != nil {
			t.Fatal(err)
		}
		return e.store.batches[len(e.store.batches)-1]
	}
	offer := func(reference string) (oid4vci.TokenResponse, *ecdsa.PrivateKey) {
		t.Helper()
		_, c := code(t, e, "eudi", reference, "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		return tok, dpopKey
	}

	tok, dpopKey := offer("ref-1")
	first := issue(tok, dpopKey)
	again := issue(refresh(t, e, target, tok.RefreshToken, dpopKey), dpopKey)
	other := issue(offer("ref-2"))

	if first.Lineage == "" || first.Configuration != "income" || first.Reference != "ref-1" {
		t.Errorf("first batch %+v", first)
	}
	if again.Lineage != first.Lineage || again.ID == first.ID || again.Reference != "ref-1" {
		t.Errorf("batch of the refresh %+v, first %+v; want the same lineage and another id", again, first)
	}
	if other.Lineage == first.Lineage {
		t.Errorf("another offer has the same lineage %q", other.Lineage)
	}
	if revoked, err := e.store.Revoked(context.Background(), "tax/income"); err != nil || len(revoked) != 1 {
		t.Errorf("revoked %v, %v; want the one copy of the first batch", revoked, err)
	}
	if ev := events.ofKind(issuance.EventCredentialRevoked); len(ev) != 1 || ev[0].Reason != issuance.RevokedReplaced || ev[0].Credentials != 1 || ev[0].Configuration != "income" {
		t.Errorf("credential_revoked events = %+v, want one for the replaced copy", ev)
	}
}

// After issuance the issuer keeps the sealed source request and no data:
// not the claims, and nothing that names the person in clear.
func TestWhatIsKeptForAReissuance(t *testing.T) {
	const bsn = "999990019"
	ctx := context.Background()
	store := newRecordingStore()
	cfg, provider := validConfig(t)
	svc, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	e := env{svc: svc, provider: provider}
	target := tax("eudi")
	offer, err := svc.CreateOffer(ctx, issuance.OfferRequest{Profile: "eudi", ConfigurationIDs: []string{"income"}, Subject: map[string]any{"bsn": bsn}})
	if err != nil {
		t.Fatal(err)
	}
	tok, dpopKey, err := token(t, e, "eudi", offer.CredentialOffer.Grants[oid4vci.GrantPreAuthorizedCode].(oid4vci.PreAuthorizedCodeGrant).PreAuthorizedCode)
	if err != nil {
		t.Fatal(err)
	}
	kept := func(when string) {
		t.Helper()
		credential := tok.AuthorizationDetails[0].CredentialIdentifiers[0]
		session := store.sessionWith(t, credential)
		if d := session.Documents[0]; d.Claims != nil || d.Request != "" {
			t.Errorf("%s the session keeps %+v", when, d)
		}
	}
	if _, err := credentialAt(t, e, target, tok, dpopKey, attestedProof(t, e, target, newKeys(t, 1))); err != nil {
		t.Fatal(err)
	}
	kept("after the issuance")
	tok = refresh(t, e, target, tok.RefreshToken, dpopKey)
	kept("after a refresh")
	if _, err := credentialAt(t, e, target, tok, dpopKey, attestedProof(t, e, target, newKeys(t, 1))); err != nil {
		t.Fatal(err)
	}
	kept("after the re-issuance")
	if store.everWritten(bsn) {
		t.Error("the store was handed the BSN in clear")
	}
}

// A wallet may refresh before it fetched the first credential. The session of
// the offer then still has that credential to issue, without a source request
// of its own: the request would outlive the refresh token there.
func TestWhatIsKeptOfAnOfferThatWasNotFetched(t *testing.T) {
	ctx := context.Background()
	store := newRecordingStore()
	cfg, provider := validConfig(t)
	svc, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	e, target := env{svc: svc, provider: provider}, tax("eudi")
	offer, err := svc.CreateOffer(ctx, issuance.OfferRequest{Profile: "eudi", ConfigurationIDs: []string{"income"}, Subject: map[string]any{"bsn": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	first, dpopKey, err := token(t, e, "eudi", offer.CredentialOffer.Grants[oid4vci.GrantPreAuthorizedCode].(oid4vci.PreAuthorizedCodeGrant).PreAuthorizedCode)
	if err != nil {
		t.Fatal(err)
	}
	kept := func() issuance.Document {
		return store.sessionWith(t, first.AuthorizationDetails[0].CredentialIdentifiers[0]).Documents[0]
	}
	if d := kept(); d.Request != "" || d.Claims == nil {
		t.Errorf("after the token the session keeps %+v, want the claims without the request", d)
	}
	again := refresh(t, e, target, first.RefreshToken, dpopKey)
	if _, err := credentialAt(t, e, target, again, dpopKey, attestedProof(t, e, target, newKeys(t, 1))); err != nil {
		t.Fatal(err)
	}
	if d := kept(); d.Request != "" || d.Claims != nil {
		t.Errorf("after the re-issuance the session of the offer keeps %+v", d)
	}
	// Its credential can still be issued, from a new answer of the source.
	if _, err := credentialAt(t, e, target, first, dpopKey, attestedProof(t, e, target, newKeys(t, 1))); err != nil {
		t.Error(err)
	}
}

// awaySource is a source that can be away.
type awaySource struct {
	fakeSource
	away bool
}

func (s *awaySource) Fetch(ctx context.Context, configurationID string, req issuance.SourceRequest) ([]issuance.SourceDocument, error) {
	if s.away {
		return nil, issuance.ErrSourceUnavailable
	}
	return s.fakeSource.Fetch(ctx, configurationID, req)
}

// A deferred re-issuance keeps no source request of its own: there is one,
// with the refresh token, and it goes when that does.
func TestADeferralKeepsNoRequestOfItsOwn(t *testing.T) {
	ctx := context.Background()
	store := newRecordingStore()
	cfg, provider := validConfig(t)
	src := &awaySource{}
	svc, err := issuance.New(cfg, src, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	e, target := env{svc: svc, provider: provider}, tax("eudi")
	offer, err := svc.CreateOffer(ctx, issuance.OfferRequest{Profile: "eudi", ConfigurationIDs: []string{"income"}, Subject: map[string]any{"bsn": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	tok, dpopKey, err := token(t, e, "eudi", offer.CredentialOffer.Grants[oid4vci.GrantPreAuthorizedCode].(oid4vci.PreAuthorizedCodeGrant).PreAuthorizedCode)
	if err != nil {
		t.Fatal(err)
	}
	tok = refresh(t, e, target, tok.RefreshToken, dpopKey)
	credential := tok.AuthorizationDetails[0].CredentialIdentifiers[0]
	session := store.sessionWith(t, credential)
	src.away = true
	if _, err := credentialAt(t, e, target, tok, dpopKey, attestedProof(t, e, target, newKeys(t, 1))); err != nil {
		t.Fatal(err)
	}
	renewal, err := store.Renewal(ctx, session.Lineage, "income")
	if err != nil || renewal.Request == "" {
		t.Fatalf("renewal = %+v, %v; want it with its request", renewal, err)
	}
	if !store.stillHeld(`"configuration_id":"income"`) {
		t.Error("the store holds no deferred transaction")
	}
	if store.stillHeld(renewal.Request) {
		t.Error("the deferred transaction holds the source request too")
	}
}

// A deferred issuance gives the credential of the provider it was asked for:
// after a restart in which the configuration is another provider's, it is
// refused and the source is not asked.
func TestADeferralOfAConfigurationThatMoved(t *testing.T) {
	ctx := context.Background()
	store := newRecordingStore()
	cfg, provider := validConfig(t)
	cfg.Providers[1] = testProvider(t, "civil", vct, vct+"/death")
	// tax keeps a configuration of its own.
	other := cfg.Configurations[0]
	other.ID, other.Scope = "income-2025", "income-2025"
	cfg.Configurations = append(cfg.Configurations, other)
	src := &awaySource{}
	start := func(cfg issuance.Config) *issuance.Service {
		t.Helper()
		svc, err := issuance.New(cfg, src, store, store, store, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	e, target := env{svc: start(cfg), provider: provider}, tax("eudi")
	offer, err := e.svc.CreateOffer(ctx, issuance.OfferRequest{Profile: "eudi", ConfigurationIDs: []string{"income"}, Subject: map[string]any{"bsn": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	tok, dpopKey, err := token(t, e, "eudi", offer.CredentialOffer.Grants[oid4vci.GrantPreAuthorizedCode].(oid4vci.PreAuthorizedCodeGrant).PreAuthorizedCode)
	if err != nil {
		t.Fatal(err)
	}
	tok = refresh(t, e, target, tok.RefreshToken, dpopKey)
	src.away = true
	waiting, err := credentialAt(t, e, target, tok, dpopKey, attestedProof(t, e, target, newKeys(t, 1)))
	if err != nil {
		t.Fatal(err)
	}
	src.away = false
	calls := src.calls
	cfg.Configurations = slices.Clone(cfg.Configurations)
	cfg.Configurations[0].Provider = "civil"
	flow := deferredFlow{svc: start(cfg), target: target, tok: tok, dpopKey: dpopKey, txID: waiting.TransactionID}
	_, err = flow.deferredRequest(t)
	refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
	if src.calls != calls {
		t.Error("the source was asked for the credential of another provider")
	}
}

// A sealed request is of no use with another issuance or credential
// configuration: it does not open there, and nothing is revoked for it.
func TestASealedRequestOfAnotherIssuance(t *testing.T) {
	e, _, _ := eventsEnv(t)
	target := tax("eudi")
	_, c1 := code(t, e, "eudi", "ref-1", "income")
	_, c2 := code(t, e, "eudi", "ref-2", "income")
	first, dpopKey, err := token(t, e, "eudi", c1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := credentialAt(t, e, target, first, dpopKey, attestedProof(t, e, target, newKeys(t, 1))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := token(t, e, "eudi", c2); err != nil {
		t.Fatal(err)
	}
	e.store.swapRenewals()
	again := refresh(t, e, target, first.RefreshToken, dpopKey)
	_, err = credentialAt(t, e, target, again, dpopKey, attestedProof(t, e, target, newKeys(t, 1)))
	refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
	if revoked, err := e.store.Revoked(context.Background(), "tax/income"); err != nil || len(revoked) != 0 {
		t.Errorf("revoked %v, %v; want none", revoked, err)
	}
}
