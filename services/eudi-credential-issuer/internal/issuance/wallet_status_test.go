package issuance_test

// The wallet provider's status of the Wallet Instance (client_status in
// the WIA) and of the key storage (key_storage_status in the key
// attestation), #740: cases V1 to V22. The demo override, V23 to V27, is
// tested in democontrol.

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/memstore"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

// fakeWalletStatus answers from a set of revoked entries; a list in down
// cannot be read.
type fakeWalletStatus struct {
	mu      sync.Mutex
	revoked map[statuslist.Reference]bool
	down    map[string]bool
}

func (f *fakeWalletStatus) Revoked(_ context.Context, ref statuslist.Reference, _ []x5c.Anchors) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down[ref.URI] {
		return false, errors.New("the list is unreachable")
	}
	return f.revoked[ref], nil
}

func (f *fakeWalletStatus) set(ref statuslist.Reference, revoked bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked[ref] = revoked
}

func (f *fakeWalletStatus) setDown(uri string, down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down[uri] = down
}

const (
	wiaList = "https://wallet-provider.test/status/wia"
	kaList  = "https://wallet-provider.test/status/ka"
)

var (
	wiaRef  = statuslist.Reference{URI: wiaList, Index: 7}
	kaRef   = statuslist.Reference{URI: kaList, Index: 3}
	kaRef2  = statuslist.Reference{URI: kaList, Index: 4}
	farAway = time.Now().Add(2 * 365 * 24 * time.Hour)
)

type walletEnv struct {
	env
	status *fakeWalletStatus
	events *recordedEvents
	mem    *memstore.Store
	// offset moves the service's clock.
	offset *time.Duration
	// restart is the service started again on the same stores, with its
	// configuration changed by edit.
	restart func(t *testing.T, edit func(*issuance.Config)) *issuance.Service
}

// newWalletEnv has tax issue a PID (income, valid 365 days with a
// reference) and civil a death certificate, with wallet status checks.
func newWalletEnv(t *testing.T, edit ...func(*issuance.Config)) walletEnv {
	t.Helper()
	w, err := walletEnvWith(t, &metadataSource{}, edit...)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// walletEnvWith is newWalletEnv with source as the source, or the error of
// New.
func walletEnvWith(t *testing.T, source issuance.Source, edit ...func(*issuance.Config)) (walletEnv, error) {
	t.Helper()
	cfg, provider := validConfig(t)
	pidMetadata(&cfg.Configurations[0])
	status := &fakeWalletStatus{revoked: map[statuslist.Reference]bool{}, down: map[string]bool{}}
	events := &recordedEvents{}
	mem := memstore.New()
	store := &countingStore{Store: mem}
	cfg.Events, cfg.WalletStatus, cfg.WalletChecks = events, status, store
	offset := new(time.Duration)
	for _, f := range edit {
		f(&cfg)
	}
	src := &fakeSource{}
	svc, err := issuance.New(cfg, source, store, store, store, func() time.Time { return time.Now().Add(*offset) })
	if err != nil {
		return walletEnv{}, err
	}
	w := walletEnv{env: env{svc: svc, store: store, source: src, provider: provider}, status: status, events: events, mem: mem, offset: offset}
	w.restart = func(t *testing.T, edit func(*issuance.Config)) *issuance.Service {
		t.Helper()
		changed := cfg
		changed.Configurations = slices.Clone(cfg.Configurations)
		edit(&changed)
		restarted, err := issuance.New(changed, source, store, store, store, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		return restarted
	}
	return w, nil
}

// offerAt makes an offer of the target's configuration.
func offerAt(t *testing.T, w walletEnv, target issuance.Target, reference string) string {
	t.Helper()
	id := "income"
	if target.Provider == "civil" {
		id = "death"
	}
	offer, err := w.svc.CreateOffer(context.Background(), issuance.OfferRequest{
		Profile: target.Profile, ConfigurationIDs: []string{id}, Subject: map[string]any{"bsn": "1"}, Reference: reference,
	})
	if err != nil {
		t.Fatal(err)
	}
	return offer.CredentialOffer.Grants[oid4vci.GrantPreAuthorizedCode].(oid4vci.PreAuthorizedCodeGrant).PreAuthorizedCode
}

// tokenWith redeems c with a WIA whose client_status is wia (none when
// nil), and returns the token. edit changes the request.
func tokenWith(t *testing.T, w walletEnv, target issuance.Target, grant, c string, wia *statuslist.Maintained, dpopKey *ecdsa.PrivateKey, edit ...func(*issuance.TokenRequest)) (oid4vci.TokenResponse, error) {
	t.Helper()
	ctx := context.Background()
	wiaKey := testpki.NewKey(t)
	challenge, err := w.svc.Challenge(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	var extra map[string]any
	if wia != nil {
		extra = map[string]any{"client_status": testwallet.StatusClaim(wia.Reference.URI, wia.Reference.Index, wia.Until)}
	}
	id := w.svc.Identifier(target)
	req := issuance.TokenRequest{
		Target: target, GrantType: grant,
		ClientAttestation:    w.provider.WIAClaims(t, client, wiaKey, time.Now().Add(time.Hour), extra),
		ClientAttestationPoP: testwallet.PoP(t, wiaKey, client, id, challenge),
		DPoP:                 []string{testwallet.DPoP(t, dpopKey, "POST", id+"/token", "")},
	}
	if grant == oid4vci.GrantRefreshToken {
		req.RefreshToken = c
	} else {
		req.PreAuthorizedCode = c
	}
	for _, f := range edit {
		f(&req)
	}
	return w.svc.Token(ctx, req)
}

// attested is a set of holder keys under one key attestation with
// key_storage_status ka (none when nil).
type attested struct {
	keys []*ecdsa.PrivateKey
	ka   *statuslist.Maintained
}

// credentialWith asks for the token's credential with one jwt proof per
// key attestation in sets, or, for one set, an attestation proof.
func credentialWith(t *testing.T, w walletEnv, target issuance.Target, tok oid4vci.TokenResponse, dpopKey *ecdsa.PrivateKey, sets ...attested) (oid4vci.CredentialResponse, error) {
	t.Helper()
	return credentialOf(t, w, target, tok, dpopKey, tok.AuthorizationDetails[0].CredentialIdentifiers[0], sets...)
}

// credentialOf is credentialWith for the credential identifier id.
func credentialOf(t *testing.T, w walletEnv, target issuance.Target, tok oid4vci.TokenResponse, dpopKey *ecdsa.PrivateKey, id string, sets ...attested) (oid4vci.CredentialResponse, error) {
	t.Helper()
	ctx := context.Background()
	nonce, err := w.svc.Nonce(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	kaFor := func(s attested) string {
		claims := map[string]any{"exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce,
			"key_storage": []string{"iso_18045_high"}, "user_authentication": []string{"iso_18045_high"}}
		if s.ka != nil {
			claims["key_storage_status"] = testwallet.StatusClaim(s.ka.Reference.URI, s.ka.Reference.Index, s.ka.Until)
		}
		return w.provider.KeyAttestationClaims(t, s.keys, claims)
	}
	issuer := w.svc.Identifier(target)
	proofs := &oid4vci.Proofs{}
	if len(sets) == 1 {
		proofs.Attestation = []string{kaFor(sets[0])}
	} else {
		for _, s := range sets {
			proofs.JWT = append(proofs.JWT, testwallet.JWTProof(t, s.keys[0], issuer, nonce, kaFor(s)))
		}
	}
	res, err := w.svc.Credential(ctx, issuance.CredentialCall{
		Target: target, Authorization: "DPoP " + tok.AccessToken,
		DPoP:    []string{testwallet.DPoP(t, dpopKey, "POST", issuer+"/credential", tok.AccessToken)},
		Request: oid4vci.CredentialRequest{CredentialIdentifier: id, Proofs: proofs},
	})
	return res.Response, err
}

func maintained(ref statuslist.Reference, until time.Time) *statuslist.Maintained {
	return &statuslist.Maintained{Reference: ref, Until: until.Truncate(time.Second)}
}

// issuePID runs the PID flow with wia and the key sets, and fails the test
// on a refusal.
func issuePID(t *testing.T, w walletEnv, reference string, wia *statuslist.Maintained, sets ...attested) oid4vci.CredentialResponse {
	t.Helper()
	dpopKey := testpki.NewKey(t)
	tok, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("eudi"), reference), wia, dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := credentialWith(t, w, tax("eudi"), tok, dpopKey, sets...)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func one(t *testing.T, ka *statuslist.Maintained) attested {
	return attested{keys: []*ecdsa.PrivateKey{testpki.NewKey(t)}, ka: ka}
}

// due returns every copy the round would check now.
func due(t *testing.T, w walletEnv) []issuance.WalletCheck {
	t.Helper()
	now := time.Now().Add(*w.offset)
	checks, err := w.mem.DueWalletChecks(context.Background(), now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	return checks
}

func lastOf(t *testing.T, events *recordedEvents, kind string) issuance.Event {
	t.Helper()
	list := events.ofKind(kind)
	if len(list) == 0 {
		t.Fatalf("no %s event in %+v", kind, events.all())
	}
	return list[len(list)-1]
}

func TestWalletStatusAtIssuanceOfAPID(t *testing.T) {
	t.Run("V1 WIA and key storage valid: issued, and the copy is kept with both entries", func(t *testing.T) {
		w := newWalletEnv(t)
		resp := issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
		if len(resp.Credentials) != 1 {
			t.Fatalf("%d credentials", len(resp.Credentials))
		}
		checks := due(t, w)
		if len(checks) != 1 || checks[0].WIA == nil || checks[0].WIA.Reference != wiaRef || checks[0].KA == nil || checks[0].KA.Reference != kaRef {
			t.Fatalf("checks %+v", checks)
		}
		tokenEv, credEv := lastOf(t, w.events, issuance.EventTokenIssued), lastOf(t, w.events, issuance.EventCredentialIssued)
		if tokenEv.WIAStatus != issuance.WalletStatusValid || tokenEv.WIAStatusRef == nil || tokenEv.WIAStatusRef.Index != wiaRef.Index {
			t.Errorf("token event %+v", tokenEv)
		}
		if credEv.KAStatus != issuance.WalletStatusValid || len(credEv.KAStatusRefs) != 1 || credEv.KAStatusRefs[0].Index != kaRef.Index {
			t.Errorf("credential event %+v", credEv)
		}
	})
	t.Run("V2 a revoked Wallet Instance: the token request is refused, in the session's timeline", func(t *testing.T) {
		w := newWalletEnv(t)
		w.status.set(wiaRef, true)
		_, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("eudi"), "ref"), maintained(wiaRef, farAway), testpki.NewKey(t))
		refusedWith(t, err, oid4vci.ErrInvalidClientAttestation)
		started, refused := lastOf(t, w.events, issuance.EventSessionStarted), lastOf(t, w.events, issuance.EventTokenRefused)
		if refused.Session != started.Session || refused.Error != oid4vci.ErrInvalidClientAttestation || refused.WIAStatusRef == nil {
			t.Fatalf("refusal %+v, session %s", refused, started.Session)
		}
	})
	t.Run("V3 a revoked key storage: the credential request is refused with invalid_proof", func(t *testing.T) {
		w := newWalletEnv(t)
		w.status.set(kaRef, true)
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = credentialWith(t, w, tax("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway)))
		refusedWith(t, err, oid4vci.ErrInvalidProof)
		if ev := lastOf(t, w.events, issuance.EventCredentialRefused); ev.Error != oid4vci.ErrInvalidProof {
			t.Fatalf("refusal %+v", ev)
		}
	})
	t.Run("V4 the WIA's list cannot be read: 503, and the code is not used up", func(t *testing.T) {
		w := newWalletEnv(t)
		w.status.setDown(wiaList, true)
		c := offerAt(t, w, tax("eudi"), "ref")
		_, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, c, maintained(wiaRef, farAway), testpki.NewKey(t))
		refusedWith(t, err, issuance.ErrTemporarilyUnavailable)
		w.status.setDown(wiaList, false)
		if _, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, c, maintained(wiaRef, farAway), testpki.NewKey(t)); err != nil {
			t.Fatalf("retry: %v", err)
		}
	})
	t.Run("V5 the key attestation's list cannot be read: 503, and the wallet can try again", func(t *testing.T) {
		w := newWalletEnv(t)
		w.status.setDown(kaList, true)
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = credentialWith(t, w, tax("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway)))
		refusedWith(t, err, issuance.ErrTemporarilyUnavailable)
		w.status.setDown(kaList, false)
		if _, err := credentialWith(t, w, tax("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway))); err != nil {
			t.Fatalf("retry: %v", err)
		}
	})
}

func TestWalletStatusAtIssuanceOfAPIDNotes(t *testing.T) {
	t.Run("V6 a WIA without client_status: issued, the timeline says it could not be checked", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", nil, one(t, maintained(kaRef, farAway)))
		if ev := lastOf(t, w.events, issuance.EventTokenIssued); ev.WIAStatus != issuance.WalletStatusMissing || ev.WIAStatusRef != nil {
			t.Fatalf("token event %+v", ev)
		}
	})
	t.Run("V7 a key attestation without key_storage_status: issued, the timeline says it could not be checked", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, nil))
		if ev := lastOf(t, w.events, issuance.EventCredentialIssued); ev.KAStatus != issuance.WalletStatusMissing {
			t.Fatalf("credential event %+v", ev)
		}
	})
	t.Run("V8 the PID ends before the WIA's or the key storage's entry stops being kept, whichever is first", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			wia, ka  time.Time
			by       string
			endsWith time.Time
		}{
			{"WIA first", time.Now().Add(10 * 24 * time.Hour), farAway, "wia", time.Now().Add(10 * 24 * time.Hour)},
			{"key storage first", time.Now().Add(10 * 24 * time.Hour), time.Now().Add(5 * 24 * time.Hour), "ka", time.Now().Add(5 * 24 * time.Hour)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := newWalletEnv(t)
				wia, ka := maintained(wiaRef, tc.wia), maintained(kaRef, tc.ka)
				issuePID(t, w, "ref", wia, one(t, ka))
				ev := lastOf(t, w.events, issuance.EventCredentialIssued)
				want := tc.endsWith.Truncate(time.Second).Add(-time.Second)
				if ev.ExpiresCappedBy != tc.by || ev.ExpiresAt == nil || !ev.ExpiresAt.Equal(want) {
					t.Fatalf("capped by %q, expires %v, want %q and %v", ev.ExpiresCappedBy, ev.ExpiresAt, tc.by, want)
				}
				if checks := due(t, w); len(checks) != 1 || !checks[0].Expires.Equal(want) {
					t.Fatalf("checks %+v", checks)
				}
			})
		}
	})
	t.Run("V9 entries kept longer than the validity: the PID keeps its validity", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
		ev := lastOf(t, w.events, issuance.EventCredentialIssued)
		if ev.ExpiresCappedBy != "" || ev.ExpiresAt == nil || ev.ExpiresAt.After(farAway) || ev.ExpiresAt.Before(time.Now().Add(300*24*time.Hour)) {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("V10 a refresh with a revoked Wallet Instance is refused, in the session's timeline", func(t *testing.T) {
		w := newWalletEnv(t)
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		if tok.RefreshToken == "" {
			t.Fatal("no refresh token")
		}
		w.status.set(wiaRef, true)
		_, err = tokenWith(t, w, tax("eudi"), oid4vci.GrantRefreshToken, tok.RefreshToken, maintained(wiaRef, farAway), dpopKey)
		refusedWith(t, err, oid4vci.ErrInvalidClientAttestation)
		if ev := lastOf(t, w.events, issuance.EventTokenRefused); ev.GrantType != oid4vci.GrantRefreshToken || ev.Session != lastOf(t, w.events, issuance.EventTokenIssued).Session {
			t.Fatalf("refusal %+v", ev)
		}
	})
}

func TestWalletStatusAtIssuanceOfOtherTypes(t *testing.T) {
	t.Run("V11 a revoked key storage: refused with invalid_proof", func(t *testing.T) {
		w := newWalletEnv(t)
		w.status.set(kaRef, true)
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, civil("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, civil("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = credentialWith(t, w, civil("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway)))
		refusedWith(t, err, oid4vci.ErrInvalidProof)
	})
	t.Run("V12 a revoked Wallet Instance is not checked: issued, and nothing kept to check again", func(t *testing.T) {
		w := newWalletEnv(t)
		w.status.set(wiaRef, true)
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, civil("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, civil("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
		if err != nil {
			t.Fatalf("token: %v", err)
		}
		if _, err := credentialWith(t, w, civil("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway))); err != nil {
			t.Fatal(err)
		}
		if ev := lastOf(t, w.events, issuance.EventTokenIssued); ev.WIAStatus != "" {
			t.Errorf("token event %+v", ev)
		}
		if checks := due(t, w); len(checks) != 0 {
			t.Errorf("checks %+v", checks)
		}
	})
	t.Run("V13 the key attestation's list cannot be read: 503", func(t *testing.T) {
		w := newWalletEnv(t)
		w.status.setDown(kaList, true)
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, civil("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, civil("eudi"), "ref"), nil, dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = credentialWith(t, w, civil("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway)))
		refusedWith(t, err, issuance.ErrTemporarilyUnavailable)
	})
	t.Run("V14 the nl profile checks the key storage too", func(t *testing.T) {
		for _, revoked := range []bool{true, false} {
			w := newWalletEnv(t)
			w.status.set(kaRef, revoked)
			dpopKey := testpki.NewKey(t)
			tok, err := tokenWith(t, w, tax("nl"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("nl"), "ref"), nil, dpopKey)
			if err != nil {
				t.Fatal(err)
			}
			_, err = credentialWith(t, w, tax("nl"), tok, dpopKey, one(t, maintained(kaRef, farAway)))
			if revoked {
				refusedWith(t, err, oid4vci.ErrInvalidProof)
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if ev := lastOf(t, w.events, issuance.EventCredentialIssued); ev.KAStatus != issuance.WalletStatusValid {
				t.Fatalf("credential event %+v", ev)
			}
		}
	})
}

func TestWalletStatusRound(t *testing.T) {
	ctx := context.Background()
	revokedIndices := func(t *testing.T, w walletEnv) []int {
		t.Helper()
		idx, err := w.mem.Revoked(ctx, "tax/income")
		if err != nil {
			t.Fatal(err)
		}
		return idx
	}
	t.Run("V15 a Wallet Instance revoked later: every copy issued under it is revoked", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", maintained(wiaRef, farAway), attested{keys: newKeys(t, 2), ka: maintained(kaRef, farAway)})
		w.status.set(wiaRef, true)
		round, err := w.svc.CheckWallets(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		if round.Checked != 2 || round.Revoked != 2 || len(revokedIndices(t, w)) != 2 {
			t.Fatalf("round %+v, revoked %v", round, revokedIndices(t, w))
		}
		ev := lastOf(t, w.events, issuance.EventCredentialRevoked)
		if ev.Reason != issuance.RevokedWalletInstance || ev.Credentials != 2 || ev.Session != lastOf(t, w.events, issuance.EventCredentialIssued).Session {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("V16 a key storage revoked later: only the copies of its keys are revoked", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)), one(t, maintained(kaRef2, farAway)))
		w.status.set(kaRef, true)
		round, err := w.svc.CheckWallets(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		left := due(t, w)
		if round.Revoked != 1 || len(revokedIndices(t, w)) != 1 || len(left) != 1 || left[0].KA.Reference != kaRef2 {
			t.Fatalf("round %+v, left %+v", round, left)
		}
		if ev := lastOf(t, w.events, issuance.EventCredentialRevoked); ev.Reason != issuance.RevokedKeyStorage || ev.Credentials != 1 {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("V17 a list that cannot be read: nothing revoked, noted, and checked again in the next round", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
		w.status.set(wiaRef, true)
		w.status.setDown(wiaList, true)
		*w.offset = issuance.DefaultWalletStatusInterval + time.Minute
		round, err := w.svc.CheckWallets(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		if round.Failed != 1 || round.Revoked != 0 || len(revokedIndices(t, w)) != 0 {
			t.Fatalf("round %+v", round)
		}
		if ev := lastOf(t, w.events, issuance.EventWalletStatusUnavailable); ev.Error != issuance.ErrTemporarilyUnavailable || ev.Credentials != 1 {
			t.Fatalf("event %+v", ev)
		}
		// Not marked as checked: the next round on schedule, a minute
		// later, takes it again.
		w.status.setDown(wiaList, false)
		*w.offset += time.Minute
		round, err = w.svc.CheckWallets(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		if round.Revoked != 1 {
			t.Fatalf("next round %+v", round)
		}
	})
	t.Run("V18 a PID valid 24 hours or less is not checked again", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
		if checks := due(t, w); len(checks) != 0 {
			t.Fatalf("checks %+v", checks)
		}
	})
}

func TestWalletStatusRoundScope(t *testing.T) {
	ctx := context.Background()
	revokedIndices := func(t *testing.T, w walletEnv) []int {
		t.Helper()
		idx, err := w.mem.Revoked(ctx, "tax/income")
		if err != nil {
			t.Fatal(err)
		}
		return idx
	}
	t.Run("V19 another type is never checked again", func(t *testing.T) {
		w := newWalletEnv(t)
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, civil("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, civil("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := credentialWith(t, w, civil("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway))); err != nil {
			t.Fatal(err)
		}
		if checks := due(t, w); len(checks) != 0 {
			t.Fatalf("checks %+v", checks)
		}
	})
	t.Run("V20 expired or already revoked copies are no longer checked", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
		*w.offset = 400 * 24 * time.Hour
		if checks := due(t, w); len(checks) != 0 {
			t.Fatalf("expired: %+v", checks)
		}
		*w.offset = 0
		if _, err := w.mem.RevokeReference(ctx, "ref"); err != nil {
			t.Fatal(err)
		}
		if checks := due(t, w); len(checks) != 0 {
			t.Fatalf("revoked: %+v", checks)
		}
	})
	t.Run("V21 copies whose attestations had no status entries are not checked again", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", nil, one(t, nil))
		if checks := due(t, w); len(checks) != 0 {
			t.Fatalf("checks %+v", checks)
		}
	})
	t.Run("V22 a round now checks every copy; a round on schedule only those not checked within the interval", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
		if round, err := w.svc.CheckWallets(ctx, false); err != nil || round.Checked != 0 {
			t.Fatalf("on schedule, just issued: %+v %v", round, err)
		}
		if round, err := w.svc.CheckWallets(ctx, true); err != nil || round.Checked != 1 || round.Revoked != 0 {
			t.Fatalf("now: %+v %v", round, err)
		}
		*w.offset = issuance.DefaultWalletStatusInterval + time.Minute
		if round, err := w.svc.CheckWallets(ctx, false); err != nil || round.Checked != 1 {
			t.Fatalf("after the interval: %+v %v", round, err)
		}
	})
	t.Run("V25 a revoked copy stays revoked when the entry is valid again", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
		w.status.set(wiaRef, true)
		if _, err := w.svc.CheckWallets(ctx, true); err != nil {
			t.Fatal(err)
		}
		w.status.set(wiaRef, false)
		round, err := w.svc.CheckWallets(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		if round.Checked != 0 || len(revokedIndices(t, w)) != 1 {
			t.Fatalf("round %+v, revoked %v", round, revokedIndices(t, w))
		}
	})
}

// flakyChecks fails to keep wallet checks a number of times.
type flakyChecks struct {
	issuance.WalletChecks
	failures int
}

func (f *flakyChecks) AddWalletChecks(ctx context.Context, checks []issuance.WalletCheck) error {
	if f.failures > 0 {
		f.failures--
		return errors.New("the database is away")
	}
	return f.WalletChecks.AddWalletChecks(ctx, checks)
}

// Findings of the review of #845, each reproduced first.
func TestWalletStatusReviewFindings(t *testing.T) {
	ctx := context.Background()
	t.Run("a key in two key attestations with a different status is refused, in either order", func(t *testing.T) {
		key := testpki.NewKey(t)
		short, long := attested{keys: []*ecdsa.PrivateKey{key}, ka: maintained(kaRef, time.Now().Add(48*time.Hour))},
			attested{keys: []*ecdsa.PrivateKey{key}, ka: maintained(kaRef2, farAway)}
		for name, sets := range map[string][]attested{"short first": {short, long}, "long first": {long, short}} {
			t.Run(name, func(t *testing.T) {
				w := newWalletEnv(t)
				dpopKey := testpki.NewKey(t)
				tok, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
				if err != nil {
					t.Fatal(err)
				}
				_, err = credentialWith(t, w, tax("eudi"), tok, dpopKey, sets...)
				refusedWith(t, err, oid4vci.ErrInvalidProof)
			})
		}
		w := newWalletEnv(t)
		resp := issuePID(t, w, "ref", maintained(wiaRef, farAway), long, attested{keys: []*ecdsa.PrivateKey{key}, ka: maintained(kaRef2, farAway)})
		if len(resp.Credentials) != 1 {
			t.Fatalf("the same status twice: %d credentials, want 1", len(resp.Credentials))
		}
	})
	t.Run("the timeline says revoked, not valid, for a refused key storage; nothing when the list cannot be read", func(t *testing.T) {
		w := newWalletEnv(t)
		w.status.set(kaRef, true)
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := credentialWith(t, w, tax("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway))); err == nil {
			t.Fatal("issued")
		}
		ev := lastOf(t, w.events, issuance.EventCredentialRefused)
		if ev.KAStatus != issuance.WalletStatusRevoked || len(ev.KAStatusRefs) != 1 || ev.KAStatusRefs[0].Index != kaRef.Index {
			t.Fatalf("revoked: %+v", ev)
		}
		w.status.set(kaRef, false)
		w.status.setDown(kaList, true)
		if _, err := credentialWith(t, w, tax("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway))); err == nil {
			t.Fatal("issued")
		}
		if ev := lastOf(t, w.events, issuance.EventCredentialRefused); ev.KAStatus != "" || len(ev.KAStatusRefs) != 1 {
			t.Fatalf("unreadable: %+v", ev)
		}
		if ev := lastOf(t, w.events, issuance.EventTokenIssued); ev.WIAStatus != issuance.WalletStatusValid {
			t.Fatalf("token: %+v", ev)
		}
	})
	t.Run("a revoked Wallet Instance revokes every copy issued under it, also those not due", func(t *testing.T) {
		w := newWalletEnv(t)
		issuePID(t, w, "first", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
		issuePID(t, w, "second", maintained(wiaRef, farAway), one(t, maintained(kaRef2, farAway)))
		// The first batch was last checked a day ago, the second just now.
		for _, c := range due(t, w) {
			if c.KA.Reference == kaRef {
				if err := w.mem.MarkWalletChecked(ctx, c.List, c.Index, time.Now().Add(-25*time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
		}
		w.status.set(wiaRef, true)
		round, err := w.svc.CheckWallets(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		if round.Checked != 1 || round.Revoked != 2 {
			t.Fatalf("round %+v: want the due copy checked and both revoked", round)
		}
		if left := due(t, w); len(left) != 0 {
			t.Fatalf("left %+v", left)
		}
	})
}

// Findings of the review of #845 about issuing, each reproduced first.
func TestWalletStatusReviewFindingsAtIssue(t *testing.T) {
	ctx := context.Background()
	t.Run("checks that cannot be kept leave the issue open, so the wallet can ask again", func(t *testing.T) {
		var flaky *flakyChecks
		w := newWalletEnv(t, func(cfg *issuance.Config) {
			flaky = &flakyChecks{WalletChecks: cfg.WalletChecks, failures: 1}
			cfg.WalletChecks = flaky
		})
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, tax("eudi"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("eudi"), "ref"), maintained(wiaRef, farAway), dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := credentialWith(t, w, tax("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway))); err == nil {
			t.Fatal("issued while the checks could not be kept")
		}
		if _, err := credentialWith(t, w, tax("eudi"), tok, dpopKey, one(t, maintained(kaRef, farAway))); err != nil {
			t.Fatalf("again: %v", err)
		}
		if checks := due(t, w); len(checks) != 1 {
			t.Fatalf("checks %+v", checks)
		}
	})
	t.Run("the NL Wallet's preview has the expiry the PID gets", func(t *testing.T) {
		w := newWalletEnv(t)
		wia := maintained(wiaRef, time.Now().Add(48*time.Hour))
		dpopKey := testpki.NewKey(t)
		tok, err := tokenWith(t, w, tax("nl"), oid4vci.GrantPreAuthorizedCode, offerAt(t, w, tax("nl"), "ref"), wia, dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		preview, err := w.svc.CredentialPreview(ctx, tax("nl"), "Bearer "+tok.AccessToken)
		if err != nil || len(preview.CredentialPreviews) != 1 {
			t.Fatalf("preview %+v %v", preview, err)
		}
		if _, err := credentialAt(t, w.env, tax("nl"), tok, dpopKey, attestedKey(t, w.env)); err != nil {
			t.Fatal(err)
		}
		issued := lastOf(t, w.events, issuance.EventCredentialIssued)
		want := wia.Until.Add(-time.Second)
		if exp := preview.CredentialPreviews[0].Payload["exp"]; exp != want.Unix() || issued.ExpiresAt == nil || !issued.ExpiresAt.Equal(want) {
			t.Fatalf("preview exp %v, issued %v, want %v", exp, issued.ExpiresAt, want)
		}
	})
}

// A deferred PID: the statuses read at the credential request cap it and
// are kept to check it again once the source answers.
func TestWalletStatusDeferredPID(t *testing.T) {
	status := &fakeWalletStatus{revoked: map[statuslist.Reference]bool{}, down: map[string]bool{}}
	store := newRecordingStore()
	events := &recordedEvents{}
	wia := maintained(wiaRef, time.Now().Add(48*time.Hour))
	f := startDeferred(t, store, events, deferredOptions{
		edit: func(cfg *issuance.Config) {
			// A reference, so the PID is valid in days.
			cfg.Providers[0].ReferencePerLogin = true
			pidMetadata(&cfg.Configurations[0])
			cfg.WalletStatus, cfg.WalletChecks = status, store
		},
		wia: wia, ka: maintained(kaRef, farAway),
	})
	f.src.mu.Lock()
	f.src.available = true
	f.src.mu.Unlock()
	if _, err := f.deferredRequest(t); err != nil {
		t.Fatal(err)
	}
	ev := lastOf(t, events, issuance.EventCredentialIssued)
	want := wia.Until.Add(-time.Second)
	if ev.ExpiresCappedBy != "wia" || ev.ExpiresAt == nil || !ev.ExpiresAt.Equal(want) {
		t.Fatalf("issued %+v, want capped to %v", ev, want)
	}
	checks, err := store.DueWalletChecks(context.Background(), time.Now().Add(time.Hour), time.Now())
	if err != nil || len(checks) != 1 || checks[0].WIA == nil || checks[0].WIA.Reference != wiaRef || checks[0].KA == nil || checks[0].KA.Reference != kaRef {
		t.Fatalf("checks %+v %v", checks, err)
	}
}

// deferredPID starts a deferred PID whose WIA and key attestation have a
// status; the source is available, so the next request completes it.
func deferredPID(t *testing.T, checks func(issuance.WalletChecks) issuance.WalletChecks, wrap ...func(issuance.WalletStatus) issuance.WalletStatus) (deferredFlow, *fakeWalletStatus, *recordedEvents) {
	t.Helper()
	status := &fakeWalletStatus{revoked: map[statuslist.Reference]bool{}, down: map[string]bool{}}
	store := newRecordingStore()
	events := &recordedEvents{}
	f := startDeferred(t, store, events, deferredOptions{
		edit: func(cfg *issuance.Config) {
			cfg.Providers[0].ReferencePerLogin = true
			pidMetadata(&cfg.Configurations[0])
			cfg.WalletStatus, cfg.WalletChecks = status, checks(store)
			for _, w := range wrap {
				cfg.WalletStatus = w(cfg.WalletStatus)
			}
		},
		wia: maintained(wiaRef, farAway), ka: maintained(kaRef, farAway),
	})
	f.src.mu.Lock()
	f.src.available = true
	f.src.mu.Unlock()
	return f, status, events
}

func keepChecks(c issuance.WalletChecks) issuance.WalletChecks { return c }

// A deferred issuance whose refresh token has expired ends, also when the
// wallet provider's status list cannot be read: there is nothing to wait for.
func TestWalletStatusDeferredAfterTheRefreshTokenExpired(t *testing.T) {
	status := &fakeWalletStatus{revoked: map[statuslist.Reference]bool{}, down: map[string]bool{}}
	store, clock := newRecordingStore(), &testClock{}
	f := startDeferred(t, store, &recordedEvents{}, deferredOptions{
		edit: func(cfg *issuance.Config) {
			cfg.Providers[0].ReferencePerLogin = true
			pidMetadata(&cfg.Configurations[0])
			cfg.WalletStatus, cfg.WalletChecks = status, store
			cfg.RefreshTTL, cfg.TimerClock = time.Minute, clock
		},
		wia: maintained(wiaRef, farAway), ka: maintained(kaRef, farAway),
	})
	status.setDown(kaList, true)
	if res, err := f.deferredRequest(t); err != nil || !res.Deferred {
		t.Fatalf("before it expired: %+v, %v; want one more wait", res, err)
	}
	clock.set(2 * time.Minute)
	_, err := f.deferredRequest(t)
	refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
	_, err = f.deferredRequest(t)
	refusedWith(t, err, oid4vci.ErrInvalidTransactionID)
}

// Review of #845, second round: the deferred PID is checked again when it
// is issued, and keeps its transaction on a store error.
func TestWalletStatusDeferredPIDCheckedAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		revoke statuslist.Reference
		check  func(issuance.Event) bool
	}{
		"D1 key storage revoked while waiting": {kaRef, func(e issuance.Event) bool {
			return e.KAStatus == issuance.WalletStatusRevoked && len(e.KAStatusRefs) == 1
		}},
		"D2 Wallet Instance revoked while waiting": {wiaRef, func(e issuance.Event) bool {
			return e.WIAStatus == issuance.WalletStatusRevoked && e.WIAStatusRef != nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f, status, events := deferredPID(t, keepChecks)
			status.set(tc.revoke, true)
			_, err := f.deferredRequest(t)
			refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
			if ev := lastOf(t, events, issuance.EventCredentialRefused); !tc.check(ev) {
				t.Fatalf("refused %+v", ev)
			}
			if len(events.ofKind(issuance.EventCredentialIssued)) != 0 {
				t.Fatal("issued")
			}
			// The transaction has ended.
			status.set(tc.revoke, false)
			_, err = f.deferredRequest(t)
			refusedWith(t, err, oid4vci.ErrInvalidTransactionID)
		})
	}
	t.Run("D3 a list that cannot be read is one more wait", func(t *testing.T) {
		f, status, events := deferredPID(t, keepChecks)
		status.setDown(kaList, true)
		res, err := f.deferredRequest(t)
		if err != nil || !res.Deferred || res.Response.TransactionID != f.txID {
			t.Fatalf("deferred = %+v, %v; want 202 with the same transaction", res, err)
		}
		if ev := lastOf(t, events, issuance.EventCredentialDeferred); ev.Error != issuance.ErrTemporarilyUnavailable {
			t.Fatalf("deferred event %+v", ev)
		}
		status.setDown(kaList, false)
		if res, err := f.deferredRequest(t); err != nil || len(res.Response.Credentials) != 1 {
			t.Fatalf("once readable: %+v, %v", res, err)
		}
	})
	t.Run("D4 a store error keeps the transaction", func(t *testing.T) {
		f, _, _ := deferredPID(t, func(c issuance.WalletChecks) issuance.WalletChecks {
			return &flakyChecks{WalletChecks: c, failures: 1}
		})
		if _, err := f.deferredRequest(t); err == nil {
			t.Fatal("issued while the checks could not be kept")
		}
		if res, err := f.deferredRequest(t); err != nil || len(res.Response.Credentials) != 1 {
			t.Fatalf("again: %+v, %v; want the credential", res, err)
		}
	})
}

// staleChecks gives a round the copies another round read before it
// revoked them: two rounds at once.
type staleChecks struct {
	issuance.WalletChecks
	stale []issuance.WalletCheck
}

func (s *staleChecks) DueWalletChecks(ctx context.Context, before, now time.Time) ([]issuance.WalletCheck, error) {
	if s.stale != nil {
		return s.stale, nil
	}
	return s.WalletChecks.DueWalletChecks(ctx, before, now)
}

func (s *staleChecks) WalletChecksWith(ctx context.Context, ref statuslist.Reference, now time.Time) ([]issuance.WalletCheck, error) {
	if s.stale != nil {
		return s.stale, nil
	}
	return s.WalletChecks.WalletChecksWith(ctx, ref, now)
}

// Review of #845, second round: of two rounds at once, only the one that
// revoked a copy reports it.
func TestWalletStatusRoundsAtOnce(t *testing.T) {
	ctx := context.Background()
	var stale *staleChecks
	w := newWalletEnv(t, func(cfg *issuance.Config) {
		stale = &staleChecks{WalletChecks: cfg.WalletChecks}
		cfg.WalletChecks = stale
	})
	issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
	read := due(t, w)
	w.status.set(wiaRef, true)
	if round, err := w.svc.CheckWallets(ctx, true); err != nil || round.Revoked != 1 {
		t.Fatalf("first round %+v, %v", round, err)
	}
	stale.stale = read
	round, err := w.svc.CheckWallets(ctx, true)
	if err != nil || round.Revoked != 0 {
		t.Fatalf("second round %+v, %v; want nothing revoked", round, err)
	}
	if n := len(w.events.ofKind(issuance.EventCredentialRevoked)); n != 1 {
		t.Fatalf("%d revoked events, want 1", n)
	}
}

// hangUp is a wallet that drops the connection while the issuer reads a
// status list: the request's context ends.
type hangUp struct {
	issuance.WalletStatus
	cancel context.CancelFunc
}

func (h *hangUp) Revoked(ctx context.Context, ref statuslist.Reference, anchors []x5c.Anchors) (bool, error) {
	if h.cancel != nil {
		h.cancel()
		h.cancel = nil
		return false, ctx.Err()
	}
	return h.WalletStatus.Revoked(ctx, ref, anchors)
}

// Review of #845, third round.
func TestWalletStatusDeferredPIDHangUp(t *testing.T) {
	h := &hangUp{}
	f, _, _ := deferredPID(t, keepChecks, func(w issuance.WalletStatus) issuance.WalletStatus {
		h.WalletStatus = w
		return h
	})
	// The wallet hangs up at the deferred request, not before.
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	if res, err := f.deferredRequestIn(t, ctx); err == nil && len(res.Response.Credentials) > 0 {
		t.Fatal("issued to a wallet that hung up")
	}
	if res, err := f.deferredRequest(t); err != nil || len(res.Response.Credentials) != 1 {
		t.Fatalf("D5 after the wallet hung up: %+v, %v; want the credential", res, err)
	}
}

// goneChecks has a round find copies that another round removed after it
// read them: marking them checked finds nothing.
type goneChecks struct {
	issuance.WalletChecks
	gone []issuance.WalletCheck
}

func (g *goneChecks) DueWalletChecks(ctx context.Context, before, now time.Time) ([]issuance.WalletCheck, error) {
	due, err := g.WalletChecks.DueWalletChecks(ctx, before, now)
	return append(due, g.gone...), err
}

func TestWalletStatusRoundsOverlap(t *testing.T) {
	ctx := context.Background()
	var gone *goneChecks
	w := newWalletEnv(t, func(cfg *issuance.Config) {
		gone = &goneChecks{WalletChecks: cfg.WalletChecks}
		cfg.WalletChecks = gone
	})
	issuePID(t, w, "valid", maintained(statuslist.Reference{URI: wiaList, Index: 8}, farAway), one(t, maintained(kaRef2, farAway)))
	// The valid copy's check is removed by another round after this one
	// read it.
	gone.gone = due(t, w)
	if err := w.mem.RemoveWalletCheck(ctx, gone.gone[0].List, gone.gone[0].Index); err != nil {
		t.Fatal(err)
	}
	issuePID(t, w, "revoked", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
	w.status.set(wiaRef, true)
	round, err := w.svc.CheckWallets(ctx, true)
	if err != nil || round.Revoked != 1 {
		t.Fatalf("round %+v, %v; want one revoked and no error", round, err)
	}
	if n := len(w.events.ofKind(issuance.EventCredentialRevoked)); n != 1 {
		t.Fatalf("%d revoked events, want 1", n)
	}
}

// stuckChecks cannot clean up a copy's check.
type stuckChecks struct{ issuance.WalletChecks }

func (stuckChecks) RemoveWalletCheck(context.Context, string, int) error {
	return errors.New("the database is away")
}

// Review of #845, fourth round: a copy revoked has its event, also when
// cleaning up its check fails.
func TestWalletStatusRoundCleanUpFails(t *testing.T) {
	w := newWalletEnv(t, func(cfg *issuance.Config) { cfg.WalletChecks = stuckChecks{cfg.WalletChecks} })
	issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
	w.status.set(wiaRef, true)
	if _, err := w.svc.CheckWallets(context.Background(), true); err == nil {
		t.Fatal("the round hid the failed clean-up")
	}
	if n := len(w.events.ofKind(issuance.EventCredentialRevoked)); n != 1 {
		t.Fatalf("%d revoked events, want 1", n)
	}
}

// anchorsSeen records the anchor names each status list is read with.
type anchorsSeen struct {
	issuance.WalletStatus
	mu   sync.Mutex
	seen map[string][][]string
}

func (a *anchorsSeen) Revoked(ctx context.Context, ref statuslist.Reference, anchors []x5c.Anchors) (bool, error) {
	names := make([]string, len(anchors))
	for i, an := range anchors {
		names[i] = an.Name
	}
	a.mu.Lock()
	a.seen[ref.URI] = append(a.seen[ref.URI], names)
	a.mu.Unlock()
	return a.WalletStatus.Revoked(ctx, ref, anchors)
}

// A wallet provider may have its status lists signed under another CA
// than its attestations: the profile's wallet status roots are trusted
// for the lists too.
func TestWalletStatusExtraRoots(t *testing.T) {
	seen := &anchorsSeen{seen: map[string][][]string{}}
	var own, ka []string
	w := newWalletEnv(t, func(cfg *issuance.Config) {
		seen.WalletStatus = cfg.WalletStatus
		cfg.WalletStatus = seen
		for i := range cfg.Profiles {
			p := &cfg.Profiles[i]
			if p.Name != "eudi" {
				continue
			}
			p.WalletStatusProviders = []x5c.Anchors{x5c.NewAnchors("status", testpki.NewRoot(t, "status lists").Cert)}
			for _, a := range p.WalletProviders {
				own = append(own, a.Name)
			}
			for _, a := range p.KeyAttestationProviders {
				ka = append(ka, a.Name)
			}
		}
	})
	issuePID(t, w, "ref", maintained(wiaRef, farAway), one(t, maintained(kaRef, farAway)))
	if _, err := w.svc.CheckWallets(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	for uri, want := range map[string][]string{wiaList: append(own, "status"), kaList: append(ka, "status")} {
		reads := seen.seen[uri]
		if len(reads) < 2 {
			t.Fatalf("%s: read %d times, want at issuance and in the round", uri, len(reads))
		}
		for _, got := range reads {
			if !slices.Equal(got, want) {
				t.Errorf("%s: read with %v, want %v", uri, got, want)
			}
		}
	}
}

// The deferred PID reads the WIA's list again with the extra roots.
func TestWalletStatusExtraRootsDeferred(t *testing.T) {
	seen := &anchorsSeen{WalletStatus: &fakeWalletStatus{revoked: map[statuslist.Reference]bool{}, down: map[string]bool{}}, seen: map[string][][]string{}}
	f := startDeferred(t, newRecordingStore(), &recordedEvents{}, deferredOptions{
		edit: func(cfg *issuance.Config) {
			cfg.Providers[0].ReferencePerLogin = true
			pidMetadata(&cfg.Configurations[0])
			cfg.WalletStatus = seen
			for i := range cfg.Profiles {
				cfg.Profiles[i].WalletStatusProviders = []x5c.Anchors{x5c.NewAnchors("status", testpki.NewRoot(t, "status lists").Cert)}
			}
		},
		wia: maintained(wiaRef, farAway), ka: maintained(kaRef, farAway),
	})
	// Only the reads of the deferred request count.
	seen.mu.Lock()
	seen.seen = map[string][][]string{}
	seen.mu.Unlock()
	f.src.mu.Lock()
	f.src.available = true
	f.src.mu.Unlock()
	if _, err := f.deferredRequest(t); err != nil {
		t.Fatal(err)
	}
	reads := seen.seen[wiaList]
	if len(reads) == 0 {
		t.Fatal("the WIA's list was not read again")
	}
	for _, got := range reads {
		if len(got) == 0 || got[len(got)-1] != "status" {
			t.Errorf("read with %v, want the extra roots last", got)
		}
	}
}
