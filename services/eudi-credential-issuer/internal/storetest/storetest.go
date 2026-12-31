// Package storetest holds the behaviour every store of the issuer must
// have, so the in-memory and PostgreSQL stores are tested alike.
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/statuslist"
)

// Store is what an issuer store implements.
type Store interface {
	issuance.Sessions
	issuance.OneTime
	issuance.StatusLists
	issuance.WalletChecks
	// Session returns a session by id, or ErrNotFound: what the store keeps
	// of it.
	Session(ctx context.Context, id string) (issuance.Session, error)
}

// Run runs the contract against a fresh store from newStore per subtest.
func Run(t *testing.T, newStore func(t *testing.T) Store) {
	for _, c := range []struct {
		name string
		test func(t *testing.T, s Store)
	}{
		{"a code is redeemed once and only before it expires", redeemOnce},
		{"concurrent redemptions: exactly one wins", redeemConcurrently},
		{"an unused code is found until it is redeemed or expires", unusedCode},
		{"tokens resolve to their session until they expire", tokens},
		{"a credential is reserved and issued once", reserveIssue},
		{"concurrent reservations: exactly one wins", reserveConcurrently},
		{"a taken-over reservation is lost to its first owner", takeOver},
		{"single-use values", singleUse},
		{"status entries", statusEntries},
		{"revocation by reference", revokeByReference},
		{"revocation and concurrent allocation", revokeWhileAllocating},
		{"a new batch replaces the earlier ones of its lineage and configuration", replaceBatches},
		{"what a lineage handed out is revoked per configuration", revokeHandedOut},
		{"what the source has no data for at a first issuance revokes no copies", noDataAtAFirstIssuance},
		{"copies without a status are handed out too", copiesWithoutStatus},
		{"a lost reservation replaces nothing", lostReservationReplacesNothing},
		{"concurrent batches: the last one stays valid", replaceConcurrently},
		{"a session keeps its lineage", sessionLineage},
		{"a disclosure session is taken once and only before it expires", takeDisclosureOnce},
		{"concurrent takes of a disclosure session: exactly one wins", takeDisclosureConcurrently},
		{"a pending authorization is taken once and only before it expires", takePendingOnce},
		{"an authorization code keeps its binding", codeBinding},
		{"a transaction code: right, wrong, used up, unexpected", txCode},
		{"a session is read back", readSession},
		{"an issued document loses its data", issuedDocument},
		{"a re-issuance makes the claims of the first issuance out of date", supersededDocuments},
		{"renewals are kept per lineage and configuration until they expire or end", renewals},
		{"a renewal takes the source request over from the sessions of its lineage", renewalTakesTheRequest},
		{"a re-issuance does not complete once its renewal has ended", endedRenewal},
		{"a session is limited to credential configurations", limitSession},
		{"a pending authorization is read without taking it", readPending},
		{"the real expiry is kept next to the test clock's", realExpiry},
		{"a token keeps the WIA's status entry", tokenWIAStatus},
		{"wallet checks: due, checked, revoked, expired", walletChecks},
	} {
		t.Run(c.name, func(t *testing.T) { c.test(t, newStore(t)) })
	}
}

var ctx = context.Background()

// now is fixed per test binary; stores must keep timestamps to the
// millisecond.
var now = time.Now().UTC().Truncate(time.Millisecond)

func redeemOnce(t *testing.T, s Store) {
	sess := issuance.Session{ID: "s1", Provider: "tax", Profile: "nl", CodeHash: "c1", ExpiresAt: now.Add(time.Minute), Reference: "case-1",
		Documents: []issuance.Document{{CredentialID: "d1", ConfigurationID: "income",
			Claims: map[string]any{"year": "2025", "big": json.Number("9007199254740993")}, NotBefore: now, Expires: now.Add(time.Hour)}}}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	// A code of another profile is refused and stays usable.
	if _, err := s.RedeemCode(ctx, "tax", "eudi", "c1", "", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("redemption on another profile: %v", err)
	}
	if _, err := s.RedeemCode(ctx, "civil", "nl", "c1", "", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("redemption at another provider: %v", err)
	}
	got, err := s.RedeemCode(ctx, "tax", "nl", "c1", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "s1" || got.Provider != "tax" || got.Profile != "nl" || got.Reference != "case-1" || len(got.Documents) != 1 ||
		got.Documents[0].Claims["year"] != "2025" || fmt.Sprint(got.Documents[0].Claims["big"]) != "9007199254740993" ||
		!got.Documents[0].Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("session not restored: %+v", got)
	}
	if _, err := s.RedeemCode(ctx, "tax", "nl", "c1", "", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("second redemption: %v", err)
	}
	if err := s.CreateSession(ctx, issuance.Session{ID: "s2", Provider: "tax", Profile: "nl", CodeHash: "c2", ExpiresAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemCode(ctx, "tax", "nl", "c2", "", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("expired code: %v", err)
	}
}

func redeemConcurrently(t *testing.T, s Store) {
	if err := s.CreateSession(ctx, issuance.Session{ID: "s1", Provider: "tax", Profile: "nl", CodeHash: "c1", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.RedeemCode(ctx, "tax", "nl", "c1", "", now); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d redemptions succeeded", wins)
	}
}

func unusedCode(t *testing.T, s Store) {
	// By the test clock the session ends before it does in real time.
	if err := s.CreateSession(ctx, issuance.Session{ID: "s1", Provider: "tax", Profile: "eudi", CodeHash: "c1",
		ExpiresAt: now.Add(time.Minute), RealExpiresAt: now.Add(time.Hour),
		Documents: []issuance.Document{{CredentialID: "d1", ConfigurationID: "income"}}}); err != nil {
		t.Fatal(err)
	}
	check := func(name, provider, profile, code string, at time.Time, want bool) {
		t.Helper()
		sess, err := s.UnusedCode(ctx, provider, profile, code, at)
		switch {
		case !want && !errors.Is(err, issuance.ErrNotFound):
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		case want && (err != nil || !sess.RealExpiresAt.Equal(now.Add(time.Hour)) ||
			len(sess.Documents) != 1 || sess.Documents[0].ConfigurationID != "income"):
			t.Errorf("%s: %+v, %v, want the session", name, sess, err)
		}
	}
	check("unused", "tax", "eudi", "c1", now, true)
	check("unknown code", "tax", "eudi", "other", now, false)
	check("other provider", "civil", "eudi", "c1", now, false)
	check("other profile", "tax", "nl", "c1", now, false)
	check("expired", "tax", "eudi", "c1", now.Add(time.Minute), false)
	if _, err := s.RedeemCode(ctx, "tax", "eudi", "c1", "", now); err != nil {
		t.Fatalf("looking a code up must not use it up: %v", err)
	}
	check("used", "tax", "eudi", "c1", now, false)
}

func tokens(t *testing.T, s Store) {
	if err := s.CreateSession(ctx, issuance.Session{ID: "s1", Provider: "tax", Profile: "eudi", CodeHash: "c1", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveToken(ctx, issuance.AccessToken{Hash: "t1", SessionID: "s1", JKT: "k", ClientID: "w", WalletProvider: "nl", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	tok, sess, err := s.Token(ctx, "t1")
	if err != nil || tok.JKT != "k" || tok.ClientID != "w" || tok.WalletProvider != "nl" || sess.Provider != "tax" || sess.Profile != "eudi" {
		t.Fatalf("%+v %+v %v", tok, sess, err)
	}
	if !tok.ExpiresAt.Equal(now.Add(time.Minute)) || sess.ID != "s1" {
		t.Fatalf("token expires %v, session %q", tok.ExpiresAt, sess.ID)
	}
	// E6: the store also returns a token that has expired, by the test
	// clock and in real time, with its expiries and session: the issuer
	// checks the expiry and puts the refusal in that session.
	expired := issuance.AccessToken{Hash: "t-expired", SessionID: "s1", JKT: "k", ExpiresAt: now.Add(-2 * time.Minute), RealExpiresAt: now.Add(-time.Minute)}
	if err := s.SaveToken(ctx, expired); err != nil {
		t.Fatal(err)
	}
	tok, sess, err = s.Token(ctx, "t-expired")
	if err != nil || !tok.ExpiresAt.Equal(expired.ExpiresAt) || !tok.RealExpiresAt.Equal(expired.RealExpiresAt) || sess.ID != "s1" {
		t.Fatalf("expired token: %v / %v, session %q, %v", tok.ExpiresAt, tok.RealExpiresAt, sess.ID, err)
	}
	if _, _, err := s.Token(ctx, "unknown"); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("unknown token: %v", err)
	}
}

func reserveIssue(t *testing.T, s Store) {
	if err := s.CreateSession(ctx, issuance.Session{ID: "s1", Provider: "tax", Profile: "nl", CodeHash: "c1", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	reserve := func(owner string, at time.Time) bool {
		t.Helper()
		ok, err := s.ReserveIssue(ctx, "s1", "d1", owner, at, at.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	complete := func(owner string) bool {
		t.Helper()
		ok, _, err := s.CompleteIssue(ctx, "s1", "d1", issuance.Batch{ID: owner}, false)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !reserve("a", now) {
		t.Fatal("the first reservation succeeds")
	}
	if reserve("b", now) {
		t.Fatal("a live reservation blocks another")
	}
	if err := s.ReleaseIssue(ctx, "s1", "d1", "a"); err != nil {
		t.Fatal(err)
	}
	if !reserve("b", now) {
		t.Fatal("a released reservation can be made again")
	}
	if !complete("b") {
		t.Fatal("the owner completes its reservation")
	}
	if reserve("c", now.Add(time.Hour)) || complete("b") {
		t.Fatal("an issued credential is reserved and completed once")
	}
	// Releasing an issued credential leaves it issued.
	if err := s.ReleaseIssue(ctx, "s1", "d1", "b"); err != nil {
		t.Fatal(err)
	}
	if reserve("c", now.Add(time.Hour)) {
		t.Fatal("release must not undo issuance")
	}
}

// takeOver: request A takes longer than its reservation, B takes it over.
// A may then neither complete nor release B's reservation.
func takeOver(t *testing.T, s Store) {
	if err := s.CreateSession(ctx, issuance.Session{ID: "s1", Provider: "tax", Profile: "nl", CodeHash: "c1", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ReserveIssue(ctx, "s1", "d1", "a", now, now.Add(time.Minute)); !ok {
		t.Fatal("A reserves")
	}
	later := now.Add(2 * time.Minute)
	if ok, _ := s.ReserveIssue(ctx, "s1", "d1", "b", later, later.Add(time.Minute)); !ok {
		t.Fatal("B takes over the expired reservation")
	}
	// A fails afterwards: its release must leave B's reservation alone.
	if err := s.ReleaseIssue(ctx, "s1", "d1", "a"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ReserveIssue(ctx, "s1", "d1", "c", later, later.Add(time.Minute)); ok {
		t.Fatal("A released B's reservation")
	}
	// A completes afterwards: refused, it no longer holds the reservation.
	if ok, _, err := s.CompleteIssue(ctx, "s1", "d1", issuance.Batch{ID: "a"}, false); err != nil || ok {
		t.Fatalf("A completed B's reservation: %v %v", ok, err)
	}
	if ok, _, err := s.CompleteIssue(ctx, "s1", "d1", issuance.Batch{ID: "b"}, false); err != nil || !ok {
		t.Fatalf("B completes: %v %v", ok, err)
	}
	// And after B completed, A still cannot.
	if ok, _, _ := s.CompleteIssue(ctx, "s1", "d1", issuance.Batch{ID: "a"}, false); ok {
		t.Fatal("A completed an issued credential")
	}
}

func reserveConcurrently(t *testing.T, s Store) {
	if err := s.CreateSession(ctx, issuance.Session{ID: "s1", Provider: "tax", Profile: "nl", CodeHash: "c1", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.ReserveIssue(ctx, "s1", "d1", fmt.Sprint(i), now, now.Add(time.Minute)); err == nil && ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d reservations succeeded", wins)
	}
}

func singleUse(t *testing.T, s Store) {
	if err := s.Put(ctx, "nonce", "n1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Take(ctx, "nonce", "n1", now); err != nil || !ok {
		t.Fatalf("take: %v %v", ok, err)
	}
	if ok, _ := s.Take(ctx, "nonce", "n1", now); ok {
		t.Fatal("a value is taken once")
	}
	_ = s.Put(ctx, "nonce", "n2", now)
	if ok, _ := s.Take(ctx, "nonce", "n2", now); ok {
		t.Fatal("an expired value is not taken")
	}
	if ok, _ := s.Take(ctx, "challenge", "n1", now); ok {
		t.Fatal("kinds are separate")
	}
	if ok, err := s.FirstUse(ctx, "jti", "j1", now.Add(time.Minute), now); err != nil || !ok {
		t.Fatalf("first use: %v %v", ok, err)
	}
	if ok, _ := s.FirstUse(ctx, "jti", "j1", now.Add(time.Minute), now); ok {
		t.Fatal("a replay is detected")
	}
	if ok, _ := s.FirstUse(ctx, "jti", "j1", now.Add(2*time.Minute), now.Add(time.Minute)); !ok {
		t.Fatal("after expiry an identifier may be used again")
	}
}

func statusEntries(t *testing.T, s Store) {
	seen := map[int]bool{}
	for range 16 {
		idx, err := s.Allocate(ctx, "income", 16, issuance.Batch{})
		if err != nil {
			t.Fatal(err)
		}
		if idx < 0 || idx >= 16 || seen[idx] {
			t.Fatalf("index %d out of range or handed out twice", idx)
		}
		seen[idx] = true
	}
	if _, err := s.Allocate(ctx, "income", 16, issuance.Batch{}); err == nil {
		t.Fatal("a full list must refuse allocation")
	}
	if changed, err := s.Revoke(ctx, "income", 3); err != nil || !changed {
		t.Fatalf("revoking: %v, %v; want a change", changed, err)
	}
	// Revoked twice, as by two rounds at once: only the first changes it.
	if changed, err := s.Revoke(ctx, "income", 3); err != nil || changed {
		t.Fatalf("revoking again: %v, %v; want no change", changed, err)
	}
	if _, err := s.Revoke(ctx, "other", 3); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("revoking an unallocated entry: %v", err)
	}
	revoked, err := s.Revoked(ctx, "income")
	if err != nil || len(revoked) != 1 || revoked[0] != 3 {
		t.Fatalf("revoked %v %v", revoked, err)
	}
}

func revokeByReference(t *testing.T, s Store) {
	a1, _ := s.Allocate(ctx, "income", 1024, issuance.Batch{Reference: "case-1"})
	a2, _ := s.Allocate(ctx, "tax", 1024, issuance.Batch{Reference: "case-1"})
	_, _ = s.Allocate(ctx, "income", 1024, issuance.Batch{Reference: "case-2"})
	_, _ = s.Allocate(ctx, "income", 1024, issuance.Batch{})
	n, err := s.RevokeReference(ctx, "case-1")
	if err != nil || n != 2 {
		t.Fatalf("revoked %d, %v; want 2", n, err)
	}
	income, _ := s.Revoked(ctx, "income")
	tax, _ := s.Revoked(ctx, "tax")
	if len(income) != 1 || income[0] != a1 || len(tax) != 1 || tax[0] != a2 {
		t.Fatalf("income %v tax %v", income, tax)
	}
	if n, _ := s.RevokeReference(ctx, ""); n != 0 {
		t.Fatal("the empty reference revokes nothing")
	}
	if revoked, err := s.ReferenceRevoked(ctx, "case-1"); err != nil || !revoked {
		t.Fatalf("case-1 is revoked: %v %v", revoked, err)
	}
	if revoked, _ := s.ReferenceRevoked(ctx, "case-3"); revoked {
		t.Fatal("case-3 is not revoked")
	}
	// An entry allocated after the revocation is born revoked.
	late, _ := s.Allocate(ctx, "income", 1024, issuance.Batch{Reference: "case-1"})
	if income, _ := s.Revoked(ctx, "income"); !slices.Contains(income, late) {
		t.Fatal("an entry allocated for a revoked reference must be revoked")
	}
	// A reference revoked before anything was issued is still recorded.
	if n, err := s.RevokeReference(ctx, "case-4"); err != nil || n != 0 {
		t.Fatalf("revoke unused reference: %d %v", n, err)
	}
	if revoked, _ := s.ReferenceRevoked(ctx, "case-4"); !revoked {
		t.Fatal("an unused reference is recorded as revoked")
	}
}

// revokeWhileAllocating revokes a reference while entries for it are being
// allocated: afterwards no entry for the reference may be valid.
func revokeWhileAllocating(t *testing.T, s Store) {
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Allocate(ctx, "income", 4096, issuance.Batch{Reference: "case-r"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := s.RevokeReference(ctx, "case-r"); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
	// Allocate once more for the reference: born revoked.
	if _, err := s.Allocate(ctx, "income", 4096, issuance.Batch{Reference: "case-r"}); err != nil {
		t.Fatal(err)
	}
	revoked, err := s.Revoked(ctx, "income")
	if err != nil {
		t.Fatal(err)
	}
	if len(revoked) != 17 {
		t.Fatalf("%d of 17 entries for the revoked reference are revoked", len(revoked))
	}
}

// issueBatch reserves, allocates two copies and completes batch b in a
// session of its own, and returns the indices.
func issueBatch(t *testing.T, s Store, session string, b issuance.Batch, replace bool) []int {
	t.Helper()
	idx := reserveBatch(t, s, session, b)
	if ok, _, err := s.CompleteIssue(ctx, session, credentialOf(session, b), b, replace); err != nil || !ok {
		t.Fatalf("complete %s: %v %v", b.ID, ok, err)
	}
	return idx
}

// credentialOf is the credential a test batch is issued for: one per
// configuration of a session.
func credentialOf(session string, b issuance.Batch) string { return session + "/" + b.Configuration }

// reserveBatch is issueBatch up to the completion.
func reserveBatch(t *testing.T, s Store, session string, b issuance.Batch) []int {
	t.Helper()
	if _, err := s.Session(ctx, session); errors.Is(err, issuance.ErrNotFound) {
		if err := s.CreateSession(ctx, issuance.Session{ID: session, Provider: "tax", Profile: "eudi", CodeHash: "c-" + session, ExpiresAt: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := s.ReserveIssue(ctx, session, credentialOf(session, b), b.ID, now, now.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("reserve %s: %v %v", b.ID, ok, err)
	}
	var idx []int
	for range 2 {
		i, err := s.Allocate(ctx, "l", 4096, b)
		if err != nil {
			t.Fatal(err)
		}
		idx = append(idx, i)
	}
	return idx
}

// expectRevoked fails unless exactly the entries of the batches are revoked.
func expectRevoked(t *testing.T, s Store, batches ...[]int) {
	t.Helper()
	want := slices.Concat(batches...)
	slices.Sort(want)
	got, err := s.Revoked(ctx, "l")
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("revoked %v (%v), want %v", got, err, want)
	}
}

func replaceBatches(t *testing.T, s Store) {
	batch := func(id, lineage, configuration string) issuance.Batch {
		return issuance.Batch{ID: id, Lineage: lineage, Configuration: configuration, Reference: "ref-" + lineage}
	}
	first := issueBatch(t, s, "s1", batch("d1", "s1", "income"), true)
	issueBatch(t, s, "s1", batch("d2", "s1", "diploma"), true)
	issueBatch(t, s, "x1", batch("d3", "x1", "income"), true)
	expectRevoked(t, s)
	// A batch that replaces nothing leaves the earlier one valid.
	second := issueBatch(t, s, "s2", batch("d4", "s1", "income"), false)
	expectRevoked(t, s)
	// A batch that is still being issued is nobody's to replace.
	reserveBatch(t, s, "s4", batch("d6", "s1", "income"))
	third := issueBatch(t, s, "s3", batch("d5", "s1", "income"), true)
	expectRevoked(t, s, first, second)
	if ok, n, err := s.CompleteIssue(ctx, "s4", "s4/income", batch("d6", "s1", "income"), true); err != nil || !ok || n != len(third) {
		t.Fatalf("complete d6: %v, replaced %d, %v; want %d", ok, n, err, len(third))
	}
	expectRevoked(t, s, first, second, third)
	// Batches without a lineage are from before it was kept: never replaced.
	issueBatch(t, s, "o1", batch("d7", "", "income"), true)
	issueBatch(t, s, "o2", batch("d8", "", "income"), true)
	expectRevoked(t, s, first, second, third)
}

func revokeHandedOut(t *testing.T, s Store) {
	income := issuance.Batch{ID: "d1", Lineage: "s1", Configuration: "income", Reference: "case-1"}
	diploma := issuance.Batch{ID: "d2", Lineage: "s1", Configuration: "diploma", Reference: "case-1"}
	first := issueBatch(t, s, "s1", income, true)
	other := issueBatch(t, s, "s1", diploma, true)
	if n, err := s.RevokeHandedOut(ctx, income, true); err != nil || n != 2 {
		t.Fatalf("revoked %d, %v; want 2", n, err)
	}
	expectRevoked(t, s, first)
	if n, err := s.RevokeHandedOut(ctx, income, true); err != nil || n != 0 {
		t.Fatalf("revoked again: %d, %v; want 0", n, err)
	}
	if n, err := s.RevokeHandedOut(ctx, issuance.Batch{Configuration: "income"}, true); err != nil || n != 0 {
		t.Fatalf("no lineage: %d, %v; want 0", n, err)
	}
	// The offer reference still revokes every configuration.
	if n, err := s.RevokeReference(ctx, "case-1"); err != nil || n != 2 {
		t.Fatalf("by reference: %d, %v; want 2", n, err)
	}
	expectRevoked(t, s, first, other)
}

// noDataAtAFirstIssuance: while the source was asked for a first issuance,
// the wallet got copies by another request. They stay, and so does their
// renewal.
func noDataAtAFirstIssuance(t *testing.T, s Store) {
	income := issuance.Batch{ID: "d1", Lineage: "s1", Configuration: "income"}
	if err := s.SaveRenewal(ctx, issuance.Renewal{Lineage: "s1", Configuration: "income", Request: "sealed", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	handedOut := func(want bool) {
		t.Helper()
		if r, err := s.Renewal(ctx, "s1", "income"); err != nil || r.HandedOut != want {
			t.Errorf("renewal = %+v, %v; want handed out %v", r, err, want)
		}
	}
	reserveBatch(t, s, "s1", issuance.Batch{ID: "open", Lineage: "s1", Configuration: "income"})
	issueBatch(t, s, "x1", issuance.Batch{ID: "x", Lineage: "x1", Configuration: "income"}, true)
	issueBatch(t, s, "s3", issuance.Batch{ID: "y", Lineage: "s1", Configuration: "diploma"}, true)
	// A deferral completes the credential too, without copies.
	completeWithoutEntries(t, s, "s4", issuance.Batch{ID: "deferred", Lineage: "s1", Configuration: "income"}, false)
	handedOut(false)
	copies := issueBatch(t, s, "s2", income, true)
	handedOut(true)

	if _, err := s.RevokeHandedOut(ctx, income, false); !errors.Is(err, issuance.ErrHandedOut) {
		t.Errorf("no data at a first issuance: %v, want ErrHandedOut", err)
	}
	expectRevoked(t, s)
	if r, err := s.Renewal(ctx, "s1", "income"); err != nil || r.Ended || r.Request != "sealed" {
		t.Errorf("renewal = %+v, %v; want it unchanged", r, err)
	}
	if n, err := s.RevokeHandedOut(ctx, income, true); err != nil || n != len(copies) {
		t.Errorf("no data at a re-issuance: %d, %v; want %d", n, err, len(copies))
	}
}

// completeWithoutEntries completes a credential of a new session for which no
// status list entry was allocated.
func completeWithoutEntries(t *testing.T, s Store, session string, b issuance.Batch, replace bool) {
	t.Helper()
	if err := s.CreateSession(ctx, issuance.Session{ID: session, Lineage: b.Lineage, Provider: "tax", Profile: "eudi", CodeHash: "c-" + session, ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ReserveIssue(ctx, session, credentialOf(session, b), b.ID, now, now.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("reserve %s: %v %v", b.ID, ok, err)
	}
	if ok, _, err := s.CompleteIssue(ctx, session, credentialOf(session, b), b, replace); err != nil || !ok {
		t.Fatalf("complete %s: %v %v", b.ID, ok, err)
	}
}

// copiesWithoutStatus: a short-lived credential has no status list entries.
// Its copies are handed out all the same.
func copiesWithoutStatus(t *testing.T, s Store) {
	if err := s.SaveRenewal(ctx, issuance.Renewal{Lineage: "s1", Configuration: "income", Request: "sealed", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	batch := issuance.Batch{ID: "a", Lineage: "s1", Configuration: "income"}
	completeWithoutEntries(t, s, "s2", batch, true)
	if _, err := s.RevokeHandedOut(ctx, batch, false); !errors.Is(err, issuance.ErrHandedOut) {
		t.Errorf("no data at a first issuance: %v, want ErrHandedOut", err)
	}
	if r, err := s.Renewal(ctx, "s1", "income"); err != nil || !r.HandedOut || r.Ended || r.Request != "sealed" {
		t.Errorf("renewal = %+v, %v; want it handed out and not ended", r, err)
	}
}

// lostReservationReplacesNothing: attempt a takes longer than its
// reservation and b takes it over. Only b's copies are handed out: a revokes
// nothing, and its entries, which no wallet got, are nobody's to replace.
func lostReservationReplacesNothing(t *testing.T, s Store) {
	first := issueBatch(t, s, "s1", issuance.Batch{ID: "first", Lineage: "s1", Configuration: "income"}, true)
	a := issuance.Batch{ID: "a", Lineage: "s1", Configuration: "income"}
	reserveBatch(t, s, "s2", a)
	b := a
	b.ID = "b"
	later := now.Add(2 * time.Minute)
	if ok, err := s.ReserveIssue(ctx, "s2", "s2/income", b.ID, later, later.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("b takes over: %v %v", ok, err)
	}
	if ok, _, err := s.CompleteIssue(ctx, "s2", "s2/income", a, true); err != nil || ok {
		t.Fatalf("a completes without the reservation: %v %v", ok, err)
	}
	expectRevoked(t, s)
	handedOut, err := s.Allocate(ctx, "l", 4096, b)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := s.CompleteIssue(ctx, "s2", "s2/income", b, true); err != nil || !ok {
		t.Fatalf("b completes: %v %v", ok, err)
	}
	expectRevoked(t, s, first)
	issueBatch(t, s, "s3", issuance.Batch{ID: "next", Lineage: "s1", Configuration: "income"}, true)
	expectRevoked(t, s, first, []int{handedOut})
}

// replaceConcurrently: of batches completed at once, all but one are
// revoked, so the wallet is never left with revoked copies only. Without an
// offer reference, which would serialise them by itself.
func replaceConcurrently(t *testing.T, s Store) {
	const n = 8
	var batches []issuance.Batch
	var entries [][]int
	for i := range n {
		b := issuance.Batch{ID: fmt.Sprintf("b%d", i), Lineage: "s", Configuration: "income"}
		entries = append(entries, reserveBatch(t, s, fmt.Sprintf("s%d", i), b))
		batches = append(batches, b)
	}
	var wg sync.WaitGroup
	for i, b := range batches {
		wg.Go(func() {
			session := fmt.Sprintf("s%d", i)
			if ok, _, err := s.CompleteIssue(ctx, session, credentialOf(session, b), b, true); err != nil || !ok {
				t.Errorf("complete %s: %v %v", b.ID, ok, err)
			}
		})
	}
	wg.Wait()
	revoked, err := s.Revoked(ctx, "l")
	if err != nil {
		t.Fatal(err)
	}
	valid := 0
	for i, e := range entries {
		switch a, b := slices.Contains(revoked, e[0]), slices.Contains(revoked, e[1]); {
		case a != b:
			t.Errorf("batch %d is revoked in part", i)
		case !a:
			valid++
		}
	}
	if valid != 1 {
		t.Fatalf("%d batches are valid, want 1", valid)
	}
}

func sessionLineage(t *testing.T, s Store) {
	if err := s.CreateSession(ctx, issuance.Session{ID: "s2", Provider: "tax", Profile: "eudi", CodeHash: "c1", Lineage: "s1", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveToken(ctx, issuance.AccessToken{Hash: "t1", SessionID: "s2", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	byID, err1 := s.Session(ctx, "s2")
	_, byToken, err2 := s.Token(ctx, "t1")
	byCode, err3 := s.RedeemCode(ctx, "tax", "eudi", "c1", "", now)
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if byID.Lineage != "s1" || byToken.Lineage != "s1" || byCode.Lineage != "s1" {
		t.Fatalf("lineage by id %q, by token %q, by code %q; want s1", byID.Lineage, byToken.Lineage, byCode.Lineage)
	}
}

func takeDisclosureOnce(t *testing.T, s Store) {
	d := issuance.DisclosureSession{ID: "d1", Provider: "tax", Profile: "nl", Offer: "income-2025", Nonce: "n", State: "st",
		ResponseKeyID: "k", ResponseKey: []byte{1, 2, 3}, ExpiresAt: now.Add(time.Minute)}
	if err := s.CreateDisclosure(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDisclosure(ctx, d); err == nil {
		t.Fatal("a duplicate session id must be refused")
	}
	got, err := s.TakeDisclosure(ctx, "d1", now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.ExpiresAt.Equal(d.ExpiresAt) || string(got.ResponseKey) != string(d.ResponseKey) {
		t.Fatalf("got %+v, want %+v", got, d)
	}
	got.ExpiresAt = d.ExpiresAt
	if fmt.Sprint(got) != fmt.Sprint(d) {
		t.Fatalf("got %+v, want %+v", got, d)
	}
	if _, err := s.TakeDisclosure(ctx, "d1", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("a used session: %v", err)
	}
	if _, err := s.TakeDisclosure(ctx, "unknown", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("an unknown session: %v", err)
	}
	expired := d
	expired.ID = "d2"
	if err := s.CreateDisclosure(ctx, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TakeDisclosure(ctx, "d2", d.ExpiresAt); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("an expired session: %v", err)
	}
	if _, err := s.TakeDisclosure(ctx, "d2", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("an expired session is gone after its take: %v", err)
	}
}

func takeDisclosureConcurrently(t *testing.T, s Store) {
	if err := s.CreateDisclosure(ctx, issuance.DisclosureSession{ID: "d1", Provider: "tax", Profile: "nl", Offer: "o",
		Nonce: "n", State: "st", ResponseKeyID: "k", ResponseKey: []byte{1}, ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.TakeDisclosure(ctx, "d1", now); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d takes won, want 1", wins)
	}
}

func takePendingOnce(t *testing.T, s Store) {
	for _, p := range []issuance.PendingAuthorization{
		{Kind: "par", ID: "p1", Payload: []byte(`{"a":1}`), ExpiresAt: now.Add(time.Minute)},
		{Kind: "login", ID: "p1", Payload: []byte(`{"b":2}`), ExpiresAt: now.Add(time.Minute)},
		{Kind: "par", ID: "p2", Payload: []byte(`{}`), ExpiresAt: now.Add(-time.Second)},
	} {
		if err := s.PutPending(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutPending(ctx, issuance.PendingAuthorization{Kind: "par", ID: "p1", Payload: []byte(`{}`), ExpiresAt: now.Add(time.Minute)}); err == nil {
		t.Fatal("a second pending authorization with the same kind and id was stored")
	}
	got, err := s.TakePending(ctx, "par", "p1", now)
	if err != nil || string(got.Payload) != `{"a":1}` || !got.ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("take = %+v, %v", got, err)
	}
	if _, err := s.TakePending(ctx, "par", "p1", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("second take: %v, want ErrNotFound", err)
	}
	if got, err := s.TakePending(ctx, "login", "p1", now); err != nil || string(got.Payload) != `{"b":2}` {
		t.Fatalf("take of the other kind = %+v, %v", got, err)
	}
	if _, err := s.TakePending(ctx, "par", "p2", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("take of an expired one: %v, want ErrNotFound", err)
	}
}

func codeBinding(t *testing.T, s Store) {
	binding := &issuance.CodeBinding{ClientID: "w", RedirectURI: "eu.europa.ec.euidi://authorization", CodeChallenge: "ch", DPoPJKT: "jkt"}
	for _, sess := range []issuance.Session{
		{ID: "acf", Provider: "tax", Profile: "eudi", CodeHash: "c-acf", ExpiresAt: now.Add(time.Minute), Binding: binding},
		{ID: "pre", Provider: "tax", Profile: "eudi", CodeHash: "c-pre", ExpiresAt: now.Add(time.Minute)},
	} {
		if err := s.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.RedeemCode(ctx, "tax", "eudi", "c-acf", "", now)
	if err != nil || got.Binding == nil || *got.Binding != *binding {
		t.Fatalf("binding = %+v, %v; want %+v", got.Binding, err, binding)
	}
	if got, err := s.RedeemCode(ctx, "tax", "eudi", "c-pre", "", now); err != nil || got.Binding != nil {
		t.Fatalf("pre-authorized session binding = %+v, %v; want none", got.Binding, err)
	}
}

func txCode(t *testing.T, s Store) {
	for _, sess := range []issuance.Session{
		{ID: "tx", Provider: "tax", Profile: "eudi", CodeHash: "c-tx", ExpiresAt: now.Add(time.Minute), TxCodeHash: "right"},
		{ID: "tx2", Provider: "tax", Profile: "eudi", CodeHash: "c-tx2", ExpiresAt: now.Add(time.Minute), TxCodeHash: "right"},
		{ID: "plain", Provider: "tax", Profile: "eudi", CodeHash: "c-plain", ExpiresAt: now.Add(time.Minute)},
	} {
		if err := s.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}
	// A missing code is a malformed request, not a failed attempt.
	for i := 0; i < issuance.MaxTxCodeAttempts; i++ {
		if _, err := s.RedeemCode(ctx, "tax", "eudi", "c-tx", "", now); !errors.Is(err, issuance.ErrTxCodeMissing) {
			t.Fatalf("redeem without a code: %v, want ErrTxCodeMissing", err)
		}
	}
	for i := 0; i < issuance.MaxTxCodeAttempts-1; i++ {
		if _, err := s.RedeemCode(ctx, "tax", "eudi", "c-tx", "wrong", now); !errors.Is(err, issuance.ErrTxCodeMismatch) {
			t.Fatalf("redeem with a wrong code: %v, want ErrTxCodeMismatch", err)
		}
	}
	if got, err := s.RedeemCode(ctx, "tax", "eudi", "c-tx", "right", now); err != nil || got.ID != "tx" || got.TxCodeHash != "right" {
		t.Fatalf("redeem with the right code after missing codes and two failures: %+v, %v", got, err)
	}
	for i := 0; i < issuance.MaxTxCodeAttempts; i++ {
		if _, err := s.RedeemCode(ctx, "tax", "eudi", "c-tx2", "wrong", now); !errors.Is(err, issuance.ErrTxCodeMismatch) {
			t.Fatalf("failure %d: %v", i+1, err)
		}
	}
	if _, err := s.RedeemCode(ctx, "tax", "eudi", "c-tx2", "right", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("redeem after the last failure: %v, want ErrNotFound", err)
	}
	if _, err := s.RedeemCode(ctx, "tax", "eudi", "c-plain", "any", now); !errors.Is(err, issuance.ErrTxCodeUnexpected) {
		t.Fatalf("a code for an offer without one: %v, want ErrTxCodeUnexpected", err)
	}
	if _, err := s.RedeemCode(ctx, "tax", "eudi", "c-plain", "", now); err != nil {
		t.Fatalf("the offer without a code stays usable: %v", err)
	}
}

func readSession(t *testing.T, s Store) {
	sess := issuance.Session{ID: "ext", Provider: "tax", Profile: "eudi", CodeHash: "c-ext", ExpiresAt: now.Add(time.Minute), Reference: "r",
		Documents: []issuance.Document{{CredentialID: "d1", ConfigurationID: "income", Claims: map[string]any{"year": "2025"}, NotBefore: now, Expires: now.Add(time.Hour)}}}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	got, err := s.Session(ctx, "ext")
	if err != nil || !got.ExpiresAt.Equal(now.Add(time.Minute)) || got.Reference != "r" || len(got.Documents) != 1 || got.Documents[0].Claims["year"] != "2025" {
		t.Fatalf("session = %+v, %v", got, err)
	}
	if _, err := s.Session(ctx, "nope"); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("unknown session: %v", err)
	}
}

// issuedDocument: once a credential is issued, the session keeps neither its
// claims nor its source request; of its other credentials it does.
func issuedDocument(t *testing.T, s Store) {
	doc := func(id string) issuance.Document {
		return issuance.Document{CredentialID: id, ConfigurationID: "income", Request: "sealed", NotBefore: now, Expires: now.Add(time.Hour),
			Claims: map[string]any{"year": "2025", "big": json.Number("9007199254740993")}}
	}
	if err := s.CreateSession(ctx, issuance.Session{ID: "s", Provider: "tax", Profile: "eudi", CodeHash: "c", ExpiresAt: now.Add(time.Minute),
		Documents: []issuance.Document{doc("d1"), doc("d2")}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ReserveIssue(ctx, "s", "d1", "o", now, now.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("reserve: %v %v", ok, err)
	}
	if ok, _, err := s.CompleteIssue(ctx, "s", "d1", issuance.Batch{ID: "other"}, false); err != nil || ok {
		t.Fatalf("complete by another owner: %v %v", ok, err)
	}
	if got, err := s.Session(ctx, "s"); err != nil || got.Documents[0].Claims == nil {
		t.Fatalf("after a completion that failed: %+v, %v", got.Documents, err)
	}
	if ok, _, err := s.CompleteIssue(ctx, "s", "d1", issuance.Batch{ID: "o"}, false); err != nil || !ok {
		t.Fatalf("complete: %v %v", ok, err)
	}
	got, err := s.Session(ctx, "s")
	if err != nil || len(got.Documents) != 2 {
		t.Fatalf("session = %+v, %v", got, err)
	}
	if d := got.Documents[0]; d.CredentialID != "d1" || d.ConfigurationID != "income" || d.Claims != nil || d.Request != "" {
		t.Errorf("the issued document = %+v; want it without data", d)
	}
	if d := got.Documents[1]; d.Request != "sealed" || fmt.Sprint(d.Claims["big"]) != "9007199254740993" {
		t.Errorf("the other document = %+v; want it unchanged", d)
	}
}

func renewals(t *testing.T, s Store) {
	ahead := now.Add(2 * time.Hour)
	for _, r := range []issuance.Renewal{
		{Lineage: "s1", Configuration: "income", Request: "a", ExpiresAt: ahead, RealExpiresAt: now.Add(time.Hour)},
		{Lineage: "s1", Configuration: "diploma", Request: "b", ExpiresAt: ahead},
		{Lineage: "s1", Configuration: "short", Request: "c", ExpiresAt: now.Add(time.Minute)},
		{Lineage: "x1", Configuration: "income", Request: "d", ExpiresAt: ahead},
	} {
		if err := s.SaveRenewal(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(lineage string, at time.Time, want ...string) []issuance.Renewal {
		t.Helper()
		got, err := s.Renewals(ctx, lineage, at)
		var requests []string
		for _, r := range got {
			requests = append(requests, r.Request)
		}
		if err != nil || !slices.Equal(requests, want) {
			t.Fatalf("renewals of %s = %+v, %v; want %v", lineage, got, err, want)
		}
		return got
	}
	got := expect("s1", now, "b", "a", "c")
	if r := got[1]; r.Lineage != "s1" || r.Configuration != "income" || !r.ExpiresAt.Equal(ahead) || !r.RealExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("renewal = %+v", r)
	}
	expect("s1", now.Add(time.Minute), "b", "a")
	expect("nope", now)
	// One is read also when it has expired.
	if r, err := s.Renewal(ctx, "s1", "short"); err != nil || r.Request != "c" || r.Ended || !r.ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Errorf("renewal = %+v, %v", r, err)
	}
	if _, err := s.RevokeHandedOut(ctx, issuance.Batch{Lineage: "s1", Configuration: "income"}, true); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Renewal(ctx, "s1", "income"); err != nil || r.Request != "" || !r.Ended {
		t.Errorf("the ended renewal = %+v, %v; want it without its request", r, err)
	}
	if _, err := s.Renewal(ctx, "x1", "diploma"); !errors.Is(err, issuance.ErrNotFound) {
		t.Errorf("a renewal that is not there: %v, want ErrNotFound", err)
	}
	expect("s1", now, "b", "c")
	expect("x1", now, "d")
}

// endedRenewal: two re-issuances at once, of which one learns that the
// source has no data any more. The other had its data before that, and may
// not complete after it.
func endedRenewal(t *testing.T, s Store) {
	batch := func(id, configuration string) issuance.Batch {
		return issuance.Batch{ID: id, Lineage: "s1", Configuration: configuration}
	}
	lineageSessions(t, s)
	if err := s.SaveRenewal(ctx, issuance.Renewal{Lineage: "s1", Configuration: "income", Request: "a", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	first := issueBatch(t, s, "s1", batch("first", "income"), true)
	reserveBatch(t, s, "s2", batch("late", "income"))
	if n, err := s.RevokeHandedOut(ctx, batch("", "income"), true); err != nil || n != len(first) {
		t.Fatalf("revoked %d, %v; want %d", n, err, len(first))
	}
	if ok, _, err := s.CompleteIssue(ctx, "s2", "s2/income", batch("late", "income"), true); err != nil || ok {
		t.Fatalf("a re-issuance after the end: %v %v; want it not completed", ok, err)
	}
	for _, id := range []string{"s1", "r1"} {
		if d := documentOf(t, s, id, "income"); d.Claims != nil || d.Request != "" {
			t.Errorf("session %s keeps %+v of what can no longer be issued", id, d)
		}
		if d := documentOf(t, s, id, "diploma"); d.Claims == nil || d.Request == "" {
			t.Errorf("session %s lost the other configuration: %+v", id, d)
		}
	}
	if d := documentOf(t, s, "x1", "income"); d.Claims == nil || d.Request == "" {
		t.Errorf("another offer lost its data: %+v", d)
	}
	// Another configuration of the lineage goes on.
	issueBatch(t, s, "s2", batch("other", "diploma"), true)
	expectRevoked(t, s, first)
}

// lineageSessions makes the session s1, r1 that its refresh started, and x1
// of another offer, each with two credentials to issue.
func lineageSessions(t *testing.T, s Store) {
	t.Helper()
	for id, lineage := range map[string]string{"s1": "", "r1": "s1", "x1": ""} {
		doc := func(configuration string) issuance.Document {
			return issuance.Document{CredentialID: id + "/open/" + configuration, ConfigurationID: configuration, Request: "sealed",
				Claims: map[string]any{"year": "2025"}, NotBefore: now, Expires: now.Add(time.Hour)}
		}
		if err := s.CreateSession(ctx, issuance.Session{ID: id, Lineage: lineage, Provider: "tax", Profile: "eudi", CodeHash: "c-" + id,
			ExpiresAt: now.Add(time.Minute), Documents: []issuance.Document{doc("income"), doc("diploma")}}); err != nil {
			t.Fatal(err)
		}
	}
}

// documentOf is the document of a configuration that a session holds.
func documentOf(t *testing.T, s Store, session, configuration string) issuance.Document {
	t.Helper()
	got, err := s.Session(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(got.Documents, func(d issuance.Document) bool { return d.ConfigurationID == configuration })
	if i < 0 {
		t.Fatalf("session %s has no %s", session, configuration)
	}
	return got.Documents[i]
}

// renewalTakesTheRequest: the source request is kept once, with the refresh
// token. The claims of the offer stay for the first issuance.
func renewalTakesTheRequest(t *testing.T, s Store) {
	lineageSessions(t, s)
	if err := s.SaveRenewal(ctx, issuance.Renewal{Lineage: "s1", Configuration: "income", Request: "sealed", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"s1", "r1"} {
		if d := documentOf(t, s, id, "income"); d.Request != "" || d.Claims == nil {
			t.Errorf("session %s: %+v; want the request gone and the claims kept", id, d)
		}
		if d := documentOf(t, s, id, "diploma"); d.Request == "" {
			t.Errorf("session %s: the other configuration lost its request", id)
		}
	}
	if d := documentOf(t, s, "x1", "income"); d.Request == "" {
		t.Error("another offer lost its request")
	}
}

// supersededDocuments: a re-issuance makes the claims that the sessions of
// its lineage still hold for the configuration out of date.
func supersededDocuments(t *testing.T, s Store) {
	lineageSessions(t, s)
	// A request that read the claims of the offer is under way.
	slow := issuance.Batch{ID: "slow", Lineage: "s1", Configuration: "income", FromOffer: true}
	if ok, err := s.ReserveIssue(ctx, "s1", "s1/open/income", slow.ID, now, now.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("reserve: %v %v", ok, err)
	}
	issueBatch(t, s, "s2", issuance.Batch{ID: "new", Lineage: "s1", Configuration: "income"}, true)
	for _, id := range []string{"s1", "r1"} {
		if d := documentOf(t, s, id, "income"); d.Claims != nil || d.Request != "sealed" || !d.Reissue {
			t.Errorf("session %s: %+v; want the claims gone and the request kept for a re-issuance", id, d)
		}
		if d := documentOf(t, s, id, "diploma"); d.Claims == nil || d.Reissue {
			t.Errorf("session %s: the other configuration changed: %+v", id, d)
		}
	}
	if d := documentOf(t, s, "x1", "income"); d.Claims == nil || d.Reissue {
		t.Errorf("another offer changed: %+v", d)
	}
	if ok, _, err := s.CompleteIssue(ctx, "s1", "s1/open/income", slow, true); err != nil || ok {
		t.Errorf("the request with the claims of the offer completes: %v %v", ok, err)
	}
	expectRevoked(t, s)
	if err := s.ReleaseIssue(ctx, "s1", "s1/open/income", slow.ID); err != nil {
		t.Fatal(err)
	}
	again := issuance.Batch{ID: "again", Lineage: "s1", Configuration: "income"}
	if ok, err := s.ReserveIssue(ctx, "s1", "s1/open/income", again.ID, now, now.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("reserve again: %v %v", ok, err)
	}
	if ok, _, err := s.CompleteIssue(ctx, "s1", "s1/open/income", again, true); err != nil || !ok {
		t.Errorf("a request that asked the source does not complete: %v %v", ok, err)
	}
}

func limitSession(t *testing.T, s Store) {
	claims := map[string]any{"year": "2025"}
	if err := s.CreateSession(ctx, issuance.Session{ID: "lim", Provider: "tax", Profile: "eudi", CodeHash: "c-lim", ExpiresAt: now.Add(time.Minute),
		Documents: []issuance.Document{
			{CredentialID: "d1", ConfigurationID: "income", Claims: claims}, {CredentialID: "d2", ConfigurationID: "pid", Claims: claims},
			{CredentialID: "d3", ConfigurationID: "pid", Claims: claims}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.LimitSession(ctx, "lim", []string{"pid"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Session(ctx, "lim")
	if err != nil || len(got.Documents) != 2 || got.Documents[0].CredentialID != "d2" || got.Documents[1].CredentialID != "d3" ||
		got.Documents[0].Claims["year"] != "2025" {
		t.Fatalf("limited session = %+v, %v", got, err)
	}
	if err := s.LimitSession(ctx, "nope", []string{"pid"}); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("unknown session: %v", err)
	}
}

func readPending(t *testing.T, s Store) {
	p := issuance.PendingAuthorization{Kind: "refresh", ID: "r1", Payload: []byte(`{"a":1}`), ExpiresAt: now.Add(time.Minute)}
	if err := s.PutPending(ctx, p); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if got, err := s.Pending(ctx, "refresh", "r1", now); err != nil || string(got.Payload) != `{"a":1}` || !got.ExpiresAt.Equal(p.ExpiresAt) {
			t.Fatalf("read %d: %+v, %v", i+1, got, err)
		}
	}
	if _, err := s.Pending(ctx, "par", "r1", now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("another kind: %v, want ErrNotFound", err)
	}
	if _, err := s.Pending(ctx, "refresh", "r1", now.Add(time.Minute)); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("expired: %v, want ErrNotFound", err)
	}
	if got, err := s.TakePending(ctx, "refresh", "r1", now); err != nil || string(got.Payload) != `{"a":1}` {
		t.Fatalf("take after reading: %+v, %v", got, err)
	}
}

// K6: sessions, access tokens and refresh tokens keep their expiry in real
// time next to the one by the demo's test clock, so a restart, which loses
// the clock, cannot make them live longer. A zero real expiry is the
// expiry itself.
func realExpiry(t *testing.T, s Store) {
	ahead := now.Add(2 * time.Hour)
	if err := s.CreateSession(ctx, issuance.Session{ID: "real", Provider: "tax", Profile: "eudi", CodeHash: "c-real",
		ExpiresAt: ahead.Add(time.Minute), RealExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveToken(ctx, issuance.AccessToken{Hash: "t-real", SessionID: "real", ExpiresAt: ahead.Add(10 * time.Minute), RealExpiresAt: now.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	tok, sess, err := s.Token(ctx, "t-real")
	if err != nil || !tok.RealExpiresAt.Equal(now.Add(10*time.Minute)) || !sess.RealExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("token %v, session %v, %v", tok.RealExpiresAt, sess.RealExpiresAt, err)
	}
	for _, p := range []issuance.PendingAuthorization{
		{Kind: issuance.PendingRefresh, ID: "r-real", Payload: []byte(`{}`), ExpiresAt: ahead.Add(time.Hour), RealExpiresAt: now.Add(time.Hour)},
		{Kind: "par", ID: "p-real", Payload: []byte(`{}`), ExpiresAt: now.Add(time.Minute)},
	} {
		if err := s.PutPending(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Pending(ctx, issuance.PendingRefresh, "r-real", now); err != nil || !got.RealExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("refresh token %v, %v", got.RealExpiresAt, err)
	}
	if got, err := s.TakePending(ctx, issuance.PendingRefresh, "r-real", now); err != nil || !got.RealExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("taken refresh token %v, %v", got.RealExpiresAt, err)
	}
	if got, err := s.Pending(ctx, "par", "p-real", now); err != nil || !got.RealExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("a zero real expiry is the expiry itself: %v, %v", got.RealExpiresAt, err)
	}
}

func tokenWIAStatus(t *testing.T, s Store) {
	if err := s.CreateSession(ctx, issuance.Session{ID: "s1", Provider: "tax", Profile: "eudi", CodeHash: "c1", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	wia := &statuslist.Maintained{Reference: statuslist.Reference{URI: "https://wp.test/wia", Index: 9}, Until: now.Add(48 * time.Hour)}
	for hash, st := range map[string]*statuslist.Maintained{"with": wia, "without": nil} {
		if err := s.SaveToken(ctx, issuance.AccessToken{Hash: hash, SessionID: "s1", ExpiresAt: now.Add(time.Minute), WIAStatus: st}); err != nil {
			t.Fatal(err)
		}
	}
	tok, _, err := s.Token(ctx, "with")
	if err != nil || tok.WIAStatus == nil || tok.WIAStatus.Reference != wia.Reference || !tok.WIAStatus.Until.Equal(wia.Until) {
		t.Fatalf("with: %+v %v", tok.WIAStatus, err)
	}
	if tok, _, err := s.Token(ctx, "without"); err != nil || tok.WIAStatus != nil {
		t.Fatalf("without: %+v %v", tok.WIAStatus, err)
	}
}

// walletChecks: the PID copies to check again come back while they have
// not expired, not been revoked, and not been checked since the cut-off;
// both status entries are kept, or none of one.
func walletChecks(t *testing.T, s Store) {
	wia := &statuslist.Maintained{Reference: statuslist.Reference{URI: "https://wp.test/wia", Index: 1}, Until: now.Add(48 * time.Hour)}
	ka := &statuslist.Maintained{Reference: statuslist.Reference{URI: "https://wp.test/ka", Index: 2}, Until: now.Add(72 * time.Hour)}
	var idx [3]int
	for i := range idx {
		n, err := s.Allocate(ctx, "tax/income", 16, issuance.Batch{})
		if err != nil {
			t.Fatal(err)
		}
		idx[i] = n
	}
	check := func(i int, w, k *statuslist.Maintained, expires time.Time) issuance.WalletCheck {
		return issuance.WalletCheck{List: "tax/income", Index: idx[i], Provider: "tax", Profile: "eudi", Session: "s1", Configuration: "income",
			Expires: expires, WIA: w, KA: k, CheckedAt: now}
	}
	if err := s.AddWalletChecks(ctx, []issuance.WalletCheck{
		check(0, wia, ka, now.Add(24*time.Hour)), check(1, nil, ka, now.Add(24*time.Hour)), check(2, wia, nil, now.Add(time.Hour)),
	}); err != nil {
		t.Fatal(err)
	}
	due := func(checkedBefore, at time.Time) []issuance.WalletCheck {
		t.Helper()
		got, err := s.DueWalletChecks(ctx, checkedBefore, at)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := due(now.Add(-time.Second), now); len(got) != 0 {
		t.Fatalf("checked at now, cut-off before: %+v", got)
	}
	got := due(now, now)
	if len(got) != 3 {
		t.Fatalf("all due: %+v", got)
	}
	byIdx := map[int]issuance.WalletCheck{}
	for _, c := range got {
		byIdx[c.Index] = c
	}
	c0, c1 := byIdx[idx[0]], byIdx[idx[1]]
	if c0.WIA == nil || c0.WIA.Reference != wia.Reference || !c0.WIA.Until.Equal(wia.Until) || c0.KA == nil || c0.KA.Reference != ka.Reference ||
		c0.Session != "s1" || c0.Configuration != "income" || c0.Provider != "tax" || c0.Profile != "eudi" || !c0.Expires.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("copy 0: %+v", c0)
	}
	if c1.WIA != nil || c1.KA == nil {
		t.Fatalf("copy 1: %+v", c1)
	}
	// Checked later: not due before that.
	if err := s.MarkWalletChecked(ctx, "tax/income", idx[0], now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := due(now, now); len(got) != 2 {
		t.Fatalf("after marking copy 0: %+v", got)
	}
	if err := s.MarkWalletChecked(ctx, "tax/income", 99, now); !errors.Is(err, issuance.ErrNotFound) {
		t.Fatalf("marking an unknown copy: %v", err)
	}
	// Revoked: no longer due.
	if _, err := s.Revoke(ctx, "tax/income", idx[1]); err != nil {
		t.Fatal(err)
	}
	if got := due(now.Add(time.Hour), now); len(got) != 2 {
		t.Fatalf("after revoking copy 1: %+v", got)
	}
	// Expired: no longer due.
	if got := due(now.Add(2*time.Hour), now.Add(time.Hour)); len(got) != 1 || got[0].Index != idx[0] {
		t.Fatalf("after copy 2 expired: %+v", got)
	}
	walletChecksWith(t, s, idx, wia, ka)
	// Removed: gone; removing twice is fine.
	for range 2 {
		if err := s.RemoveWalletCheck(ctx, "tax/income", idx[0]); err != nil {
			t.Fatal(err)
		}
	}
	if got := due(now.Add(2*time.Hour), now.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("after removing copy 0: %+v", got)
	}
}

// walletChecksWith: the live copies with a WIA or key storage entry, after
// walletChecks revoked copy 1 and copy 2 expired at now plus an hour.
func walletChecksWith(t *testing.T, s Store, idx [3]int, wia, ka *statuslist.Maintained) {
	// By entry: the live copies with that WIA or key storage entry.
	with := func(ref statuslist.Reference, at time.Time) []int {
		t.Helper()
		got, err := s.WalletChecksWith(ctx, ref, at)
		if err != nil {
			t.Fatal(err)
		}
		var out []int
		for _, c := range got {
			out = append(out, c.Index)
		}
		slices.Sort(out)
		return out
	}
	both := []int{idx[0], idx[2]}
	slices.Sort(both)
	if got := with(wia.Reference, now); !slices.Equal(got, both) {
		t.Fatalf("with the WIA entry: %v, want %v (copy 1 is revoked)", got, both)
	}
	if got := with(ka.Reference, now); !slices.Equal(got, []int{idx[0]}) {
		t.Fatalf("with the key storage entry: %v, want copy 0", got)
	}
	if got := with(wia.Reference, now.Add(time.Hour)); !slices.Equal(got, []int{idx[0]}) {
		t.Fatalf("with the WIA entry once copy 2 expired: %v", got)
	}
	if got := with(statuslist.Reference{URI: wia.Reference.URI, Index: 99}, now); len(got) != 0 {
		t.Fatalf("another entry: %v", got)
	}
}
