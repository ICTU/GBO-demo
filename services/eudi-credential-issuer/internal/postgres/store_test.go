package postgres_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/postgres"
	"gbo-demo/eudi-credential-issuer/internal/storetest"
)

// openTestStore opens a store in a schema of its own, dropped afterwards, or
// skips the test without ISSUER_TEST_DATABASE_URL.
func openTestStore(t *testing.T) (*postgres.Store, *pgxpool.Pool, string) {
	t.Helper()
	databaseURL := os.Getenv("ISSUER_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("ISSUER_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("issuer_test_%d", time.Now().UnixNano())
	s, err := postgres.Open(ctx, databaseURL, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
		admin.Close()
	})
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return s, admin, schema
}

// The purge deletes what has expired and keeps the rest: no codes, tokens,
// pending authorizations, disclosure sessions or claims stay longer than
// they are needed (OpenID4VCI 1.0 section 15.3). A session outlives its
// expiry by the token lifetime while a token still points at it.
func TestPurge(t *testing.T) {
	s, admin, schema := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	past, future := now.Add(-time.Minute), now.Add(time.Hour)
	tokenTTL := 10 * time.Minute
	for _, sess := range []issuance.Session{
		{ID: "gone", Provider: "tax", Profile: "eudi", CodeHash: "c1", ExpiresAt: now.Add(-tokenTTL - time.Minute)},
		{ID: "recent", Provider: "tax", Profile: "eudi", CodeHash: "c2", ExpiresAt: past},
		{ID: "live", Provider: "tax", Profile: "eudi", CodeHash: "c3", ExpiresAt: future},
	} {
		if err := s.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}
	for _, tok := range []issuance.AccessToken{
		{Hash: "t-old", SessionID: "live", ExpiresAt: past},
		{Hash: "t-new", SessionID: "live", ExpiresAt: future},
	} {
		if err := s.SaveToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []issuance.PendingAuthorization{
		{Kind: "par", ID: "p-old", Payload: []byte(`{}`), ExpiresAt: past},
		{Kind: "par", ID: "p-new", Payload: []byte(`{}`), ExpiresAt: future},
	} {
		if err := s.PutPending(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	for configuration, expiry := range map[string]time.Time{"n-gone": past.Add(-issuance.ExpiredRenewalKept), "n-old": past, "n-new": future} {
		if err := s.SaveRenewal(ctx, issuance.Renewal{Lineage: "l", Configuration: configuration, Request: "sealed", ExpiresAt: future, RealExpiresAt: expiry}); err != nil {
			t.Fatal(err)
		}
	}
	for id, expiry := range map[string]time.Time{"o-old": past, "o-new": future} {
		if _, err := s.FirstUse(ctx, "nonce", id, expiry, now.Add(-2*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Purge(ctx, now, tokenTTL); err != nil {
		t.Fatal(err)
	}
	count := func(table, where string) int {
		var n int
		q := `SELECT count(*) FROM ` + pgx.Identifier{schema, table}.Sanitize() + ` WHERE ` + where
		if err := admin.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, c := range []struct {
		table, where string
		want         int
	}{
		{"sessions", "id = 'gone'", 0},
		{"sessions", "id IN ('recent', 'live')", 2},
		{"access_tokens", "hash = 't-old'", 0},
		{"access_tokens", "hash = 't-new'", 1},
		{"pending_authorizations", "id = 'p-old'", 0},
		{"pending_authorizations", "id = 'p-new'", 1},
		// The sealed source request goes when the refresh token expires, its
		// row later.
		{"renewals", "configuration = 'n-gone'", 0},
		{"renewals", "configuration = 'n-old' AND request = ''", 1},
		{"renewals", "configuration = 'n-new' AND request = 'sealed'", 1},
		{"seen_identifiers", "id = 'o-old'", 0},
		{"seen_identifiers", "id = 'o-new'", 1},
	} {
		if got := count(c.table, c.where); got != c.want {
			t.Errorf("%s where %s: %d rows, want %d", c.table, c.where, got, c.want)
		}
	}
}

// T4: with the test clock ahead, what the issuer stamps in the time of its
// PU1-PU4: the purge goes by the real time only. A record the test clock
// expired early stays until its real expiry; a refresh token stays a day
// past its real expiry.
func TestPurgeByRealTime(t *testing.T) {
	s, admin, schema := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	tokenTTL := 10 * time.Minute
	kept := issuance.ExpiredRefreshKept
	clockEarly, inAnHour := now.Add(-time.Hour), now.Add(time.Hour)
	for _, sess := range []issuance.Session{
		{ID: "live", CodeHash: "c1", ExpiresAt: inAnHour},
		// PU1: expired by a clock ahead, not in real time.
		{ID: "clock-early", CodeHash: "c2", ExpiresAt: clockEarly.Add(-tokenTTL), RealExpiresAt: inAnHour},
		// PU3
		{ID: "real-gone", CodeHash: "c3", ExpiresAt: inAnHour, RealExpiresAt: now.Add(-tokenTTL - time.Second)},
		{ID: "real-recent", CodeHash: "c4", ExpiresAt: inAnHour, RealExpiresAt: now.Add(-tokenTTL + time.Minute)},
	} {
		sess.Provider, sess.Profile = "tax", "eudi"
		if err := s.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}
	for _, tok := range []issuance.AccessToken{
		{Hash: "t-clock-early", ExpiresAt: clockEarly, RealExpiresAt: inAnHour},          // PU1
		{Hash: "t-real-gone", ExpiresAt: inAnHour, RealExpiresAt: now.Add(-time.Second)}, // PU2
	} {
		tok.SessionID = "live"
		if err := s.SaveToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []issuance.PendingAuthorization{
		{Kind: "par", ID: "par-real", ExpiresAt: inAnHour},
		// PU4
		{Kind: issuance.PendingRefresh, ID: "refresh-clock-old", ExpiresAt: now.Add(-kept - time.Minute), RealExpiresAt: inAnHour},
		{Kind: issuance.PendingRefresh, ID: "refresh-real-old", ExpiresAt: inAnHour, RealExpiresAt: now.Add(-kept - time.Minute)},
		{Kind: issuance.PendingRefresh, ID: "refresh-real-recent", ExpiresAt: inAnHour, RealExpiresAt: now.Add(-kept + time.Minute)},
	} {
		p.Payload = []byte(`{}`)
		if err := s.PutPending(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.FirstUse(ctx, "nonce", "o-real", inAnHour, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Purge(ctx, now, tokenTTL); err != nil {
		t.Fatal(err)
	}
	expectRows(t, admin, schema, []rows{
		{"sessions", "id = 'live'", 1},
		{"sessions", "id = 'clock-early'", 1},
		{"sessions", "id = 'real-gone'", 0},
		{"sessions", "id = 'real-recent'", 1},
		{"access_tokens", "hash = 't-clock-early'", 1},
		{"access_tokens", "hash = 't-real-gone'", 0},
		{"pending_authorizations", "id = 'par-real'", 1},
		{"pending_authorizations", "id = 'refresh-clock-old'", 1},
		{"pending_authorizations", "id = 'refresh-real-old'", 0},
		{"pending_authorizations", "id = 'refresh-real-recent'", 1},
		{"seen_identifiers", "id = 'o-real'", 1},
	})
}

// The purge forgets which copies belong together once nothing needs it, and
// only then: copies of an open session or with a refresh token can still be
// replaced, valid copies can still be revoked by reference, and a revoked copy
// stays revoked.
func TestPurgeForgetsWhichCopiesBelongTogether(t *testing.T) {
	s, admin, schema := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	tokenTTL := 10 * time.Minute
	inAnHour, gone := now.Add(time.Hour), now.Add(-tokenTTL-time.Minute)
	for _, sess := range []issuance.Session{
		{ID: "open", CodeHash: "c1", ExpiresAt: inAnHour},
		{ID: "gone", CodeHash: "c2", ExpiresAt: gone},
		// The session of the offer has gone, one of its refreshes has not.
		{ID: "refreshed", CodeHash: "c3", ExpiresAt: gone},
		{ID: "refresh", CodeHash: "c4", ExpiresAt: inAnHour, Lineage: "refreshed"},
		// No session is left, only a refresh token or not even that.
		{ID: "renewable", CodeHash: "c5", ExpiresAt: gone},
		{ID: "lapsed", CodeHash: "c6", ExpiresAt: gone},
	} {
		sess.Provider, sess.Profile = "tax", "eudi"
		if err := s.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}
	// issue hands out two copies in a session, as the batch id.
	issue := func(session, lineage, id string, replace bool) issuance.Batch {
		t.Helper()
		b := issuance.Batch{ID: id, Reference: "ref-" + lineage, Lineage: lineage, Configuration: "income"}
		if ok, err := s.ReserveIssue(ctx, session, id, id, now, inAnHour); err != nil || !ok {
			t.Fatalf("reserve %s: %v %v", id, ok, err)
		}
		for range 2 {
			if _, err := s.Allocate(ctx, "l", 4096, b); err != nil {
				t.Fatal(err)
			}
		}
		if ok, _, err := s.CompleteIssue(ctx, session, id, b, replace); err != nil || !ok {
			t.Fatalf("complete %s: %v %v", id, ok, err)
		}
		return b
	}
	issue("open", "open", "replaced", false)
	open := issue("open", "open", "current", true)
	issue("gone", "gone", "final", false)
	// Every copy so far is a PID with a check of its wallet.
	if _, err := admin.Exec(ctx, `INSERT INTO `+pgx.Identifier{schema, "wallet_checks"}.Sanitize()+`
		(list, idx, provider, profile, session_id, configuration, expires_at, checked_at)
		SELECT list, idx, 'tax', 'eudi', lineage, configuration, $1, $2 FROM `+pgx.Identifier{schema, "status_entries"}.Sanitize(), inAnHour, now); err != nil {
		t.Fatal(err)
	}
	issue("refresh", "refreshed", "renewed", false)
	renewable := issue("renewable", "renewable", "waiting", false)
	issue("lapsed", "lapsed", "last", false)
	for lineage, expiry := range map[string]time.Time{"renewable": inAnHour, "lapsed": now.Add(-issuance.ExpiredRenewalKept - time.Minute)} {
		if err := s.SaveRenewal(ctx, issuance.Renewal{Lineage: lineage, Configuration: "income", Request: "sealed", ExpiresAt: expiry, RealExpiresAt: expiry}); err != nil {
			t.Fatal(err)
		}
	}
	purge := func() {
		t.Helper()
		if err := s.Purge(ctx, now, tokenTTL); err != nil {
			t.Fatal(err)
		}
	}
	purge()
	const forgotten = "lineage = '' AND configuration = '' AND batch = ''"
	expectRows(t, admin, schema, []rows{
		{"status_entries", forgotten + " AND reference = '' AND revoked", 2},
		{"wallet_checks", "TRUE", 4},
		{"wallet_checks", "idx IN (SELECT idx FROM " + pgx.Identifier{schema, "status_entries"}.Sanitize() + " WHERE revoked)", 0},
		{"status_entries", "batch = 'replaced'", 0},
		{"status_entries", "batch = 'current' AND lineage = 'open' AND NOT revoked", 2},
		{"status_entries", forgotten + " AND reference = 'ref-gone' AND NOT revoked", 2},
		{"status_entries", "batch = 'renewed' AND lineage = 'refreshed' AND NOT revoked", 2},
		{"status_entries", "batch = 'waiting' AND lineage = 'renewable' AND NOT revoked", 2},
		{"status_entries", forgotten + " AND reference = 'ref-lapsed' AND NOT revoked", 2},
	})

	for name, b := range map[string]issuance.Batch{"open session": open, "refresh token": renewable} {
		if n, err := s.RevokeHandedOut(ctx, b, true); err != nil || n != 2 {
			t.Errorf("replacing the copies of the %s: %d, %v; want 2", name, n, err)
		}
	}
	if n, err := s.RevokeReference(ctx, "ref-gone"); err != nil || n != 2 {
		t.Errorf("revoking by reference after the session: %d, %v; want 2", n, err)
	}
	purge()
	expectRows(t, admin, schema, []rows{
		{"status_entries", forgotten + " AND reference = '' AND revoked", 8},
		{"wallet_checks", "TRUE", 0},
		{"status_entries", "TRUE", 12},
	})
}

// A purge does not wait for an entry that a revocation has locked: it takes
// the others, and that one the next time.
func TestPurgePassesLockedEntries(t *testing.T) {
	s, admin, schema := openTestStore(t)
	ctx := context.Background()
	b := issuance.Batch{ID: "b", Lineage: "no-session", Configuration: "income"}
	idx := make([]int, 2)
	for i := range idx {
		var err error
		if idx[i], err = s.Allocate(ctx, "l", 4096, b); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE `+pgx.Identifier{schema, "status_entries"}.Sanitize()+` SET revoked = true WHERE idx = $1`, idx[0]); err != nil {
		t.Fatal(err)
	}
	for _, left := range []int{1, 0} {
		purgeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.Purge(purgeCtx, time.Now(), time.Minute)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		expectRows(t, admin, schema, []rows{{"status_entries", "lineage <> ''", left}})
		if left == 1 {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// PU5: a token the clock expired early is valid again after a reset until
// its real expiry, also when the purge ran while the clock was ahead.
func TestResetAfterPurge(t *testing.T) {
	s, _, _ := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	inTenMinutes := now.Add(10 * time.Minute)
	if err := s.CreateSession(ctx, issuance.Session{ID: "s", Provider: "tax", Profile: "eudi", CodeHash: "c", ExpiresAt: inTenMinutes}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveToken(ctx, issuance.AccessToken{Hash: "t", SessionID: "s", ExpiresAt: inTenMinutes}); err != nil {
		t.Fatal(err)
	}
	if err := s.Purge(ctx, now, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if tok, _, err := s.Token(ctx, "t"); err != nil || !tok.RealExpiresAt.Equal(inTenMinutes) {
		t.Fatalf("after the reset: %v, %v; want the token with its real expiry", tok.RealExpiresAt, err)
	}
}

// R1: rows an issuer from before the test clock writes, after a rollback,
// are accepted, read with their expiry as both expiries, and purged by it.
func TestRowsOfThePreviousIssuer(t *testing.T) {
	s, admin, schema := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	tokenTTL := 10 * time.Minute
	inAnHour, gone := now.Add(time.Hour), now.Add(-issuance.ExpiredRefreshKept-time.Minute)
	table := func(name string) string { return pgx.Identifier{schema, name}.Sanitize() }
	// The inserts of the previous issuer, which knows no clock_expires_at.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO ` + table("sessions") + ` (id, provider, profile, code_hash, expires_at, reference, documents, code_binding, tx_code_hash, pending_source)
			VALUES ($1, 'tax', 'eudi', $2, $3, '', '[]', NULL, '', NULL)`, []any{"old", "c1", inAnHour}},
		{`INSERT INTO ` + table("sessions") + ` (id, provider, profile, code_hash, expires_at, reference, documents, code_binding, tx_code_hash, pending_source)
			VALUES ($1, 'tax', 'eudi', $2, $3, '', '[]', NULL, '', NULL)`, []any{"old-gone", "c2", now.Add(-tokenTTL - time.Second)}},
		{`INSERT INTO ` + table("status_entries") + ` (list, idx, reference, revoked) VALUES ('income', 1, $1, false)`, []any{"case-old"}},
		{`INSERT INTO ` + table("access_tokens") + ` (hash, session_id, jkt, client_id, wallet_provider, expires_at) VALUES ($1, 'old', '', '', '', $2)`, []any{"t-old", inAnHour}},
		{`INSERT INTO ` + table("access_tokens") + ` (hash, session_id, jkt, client_id, wallet_provider, expires_at) VALUES ($1, 'old', '', '', '', $2)`, []any{"t-old-gone", now.Add(-time.Second)}},
		{`INSERT INTO ` + table("pending_authorizations") + ` (kind, id, payload, expires_at) VALUES ($1, $2, '\x7b7d', $3)`, []any{issuance.PendingRefresh, "r-old", inAnHour}},
		{`INSERT INTO ` + table("pending_authorizations") + ` (kind, id, payload, expires_at) VALUES ($1, $2, '\x7b7d', $3)`, []any{issuance.PendingRefresh, "r-old-gone", gone}},
	} {
		if _, err := admin.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("insert of the previous issuer: %v", err)
		}
	}
	tok, sess, err := s.Token(ctx, "t-old")
	if err != nil {
		t.Fatal(err)
	}
	if !tok.RealExpiresAt.Equal(inAnHour) || !sess.RealExpiresAt.Equal(inAnHour) {
		t.Errorf("real expiry: token %v, session %v, want %v", tok.RealExpiresAt, sess.RealExpiresAt, inAnHour)
	}
	if n, err := s.RevokeReference(ctx, "case-old"); err != nil || n != 1 {
		t.Errorf("revoking its entry by reference: %d, %v; want 1", n, err)
	}
	p, err := s.Pending(ctx, issuance.PendingRefresh, "r-old", now)
	if err != nil {
		t.Fatal(err)
	}
	if !p.RealExpiresAt.Equal(inAnHour) {
		t.Errorf("refresh real expiry %v, want %v", p.RealExpiresAt, inAnHour)
	}
	if err := s.Purge(ctx, now, tokenTTL); err != nil {
		t.Fatal(err)
	}
	expectRows(t, admin, schema, []rows{
		{"sessions", "id = 'old'", 1},
		{"sessions", "id = 'old-gone'", 0},
		{"access_tokens", "hash = 't-old'", 1},
		{"access_tokens", "hash = 't-old-gone'", 0},
		{"pending_authorizations", "id = 'r-old'", 1},
		{"pending_authorizations", "id = 'r-old-gone'", 0},
	})
}

// R2: what the issuer stamps under a test clock ahead keeps its real expiry
// in expires_at, the column an issuer from before the test clock reads, so
// after a rollback nothing lives longer than it was issued for.
func TestRealExpiryForThePreviousIssuer(t *testing.T) {
	s, admin, schema := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	realExpiry, clockExpiry := now.Add(10*time.Minute), now.Add(2*time.Hour+10*time.Minute)
	if err := s.CreateSession(ctx, issuance.Session{ID: "s", Provider: "tax", Profile: "eudi", CodeHash: "c",
		ExpiresAt: clockExpiry, RealExpiresAt: realExpiry}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveToken(ctx, issuance.AccessToken{Hash: "t", SessionID: "s", ExpiresAt: clockExpiry, RealExpiresAt: realExpiry}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutPending(ctx, issuance.PendingAuthorization{Kind: issuance.PendingRefresh, ID: "r", Payload: []byte(`{}`),
		ExpiresAt: clockExpiry, RealExpiresAt: realExpiry}); err != nil {
		t.Fatal(err)
	}
	// The previous issuer's reads.
	for _, q := range []string{
		`SELECT expires_at FROM ` + pgx.Identifier{schema, "sessions"}.Sanitize() + ` WHERE id = 's'`,
		`SELECT expires_at FROM ` + pgx.Identifier{schema, "access_tokens"}.Sanitize() + ` WHERE hash = 't'`,
		`SELECT expires_at FROM ` + pgx.Identifier{schema, "pending_authorizations"}.Sanitize() + ` WHERE id = 'r'`,
	} {
		var got time.Time
		if err := admin.QueryRow(ctx, q).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !got.Equal(realExpiry) {
			t.Errorf("%s: %v, want the real expiry %v", q, got, realExpiry)
		}
	}
	// The issuer itself still goes by the clock's expiry, which the store
	// returns with the token.
	if tok, _, err := s.Token(ctx, "t"); err != nil || !tok.ExpiresAt.Equal(clockExpiry) {
		t.Errorf("clock expiry %v, %v; want %v", tok.ExpiresAt, err, clockExpiry)
	}
}

type rows struct {
	table, where string
	want         int
}

func expectRows(t *testing.T, admin *pgxpool.Pool, schema string, want []rows) {
	t.Helper()
	for _, c := range want {
		var n int
		q := `SELECT count(*) FROM ` + pgx.Identifier{schema, c.table}.Sanitize() + ` WHERE ` + c.where
		if err := admin.QueryRow(context.Background(), q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != c.want {
			t.Errorf("%s where %s: %d rows, want %d", c.table, c.where, n, c.want)
		}
	}
}

// TestContract runs against a real database when
// ISSUER_TEST_DATABASE_URL is set; each subtest gets its own schema.
func TestContract(t *testing.T) {
	databaseURL := os.Getenv("ISSUER_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("ISSUER_TEST_DATABASE_URL is not set")
	}
	admin, err := pgxpool.New(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	storetest.Run(t, func(t *testing.T) storetest.Store {
		schema := fmt.Sprintf("issuer_test_%d", time.Now().UnixNano())
		ctx := context.Background()
		s, err := postgres.Open(ctx, databaseURL, schema)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			s.Close()
			_, _ = admin.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
		})
		if err := s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		// A second run is a no-op.
		if err := s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		return s
	})
}
