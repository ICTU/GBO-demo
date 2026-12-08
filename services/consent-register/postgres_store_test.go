package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"consent-register/refresh"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

type legacyNullSubjectRow struct {
	now time.Time
}

func (r legacyNullSubjectRow) Scan(dest ...any) error {
	*dest[0].(*string) = "legacy-consent"
	*dest[1].(*string) = "ACTIVE"
	*dest[2].(*pgtype.Text) = pgtype.Text{Valid: false}
	*dest[3].(*string) = "99999999900000001400"
	*dest[4].(*[]byte) = []byte(`["inkomen:read"]`)
	*dest[5].(*[]byte) = []byte(`[]`)
	*dest[6].(*string) = "hypotheek"
	*dest[7].(*time.Time) = r.now
	*dest[8].(*time.Time) = r.now.Add(time.Hour)
	return nil
}

func TestScanConsentHandlesLegacyNullSubjectRef(t *testing.T) {
	consent, err := scanConsent(legacyNullSubjectRow{now: time.Now().UTC()})
	if err != nil {
		t.Fatalf("scan legacy consent: %v", err)
	}
	if consent.SubjectRef != "" {
		t.Fatalf("subject_ref = %q, want empty legacy value", consent.SubjectRef)
	}
	if consent.ConsentID != "legacy-consent" || consent.Status != "ACTIVE" {
		t.Fatalf("unexpected legacy consent: %+v", consent)
	}
}

func TestPostgreSQLStorePersistsConsent(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx := context.Background()
	store, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create PostgreSQL store: %v", err)
	}

	consentID := "test-" + uuid.NewString()
	t.Cleanup(func() {
		cleanupStore, cleanupErr := NewPostgreSQLStore(ctx, databaseURL)
		if cleanupErr != nil {
			t.Errorf("create cleanup store: %v", cleanupErr)

			return
		}
		defer cleanupStore.Close()

		if _, cleanupErr = cleanupStore.pool.Exec(ctx, "DELETE FROM consents WHERE consent_id = $1", consentID); cleanupErr != nil {
			t.Errorf("delete test consent: %v", cleanupErr)
		}
	})

	now := time.Now().UTC().Truncate(time.Microsecond)
	consent := &Consent{
		ConsentID:        consentID,
		Status:           "ACTIVE",
		SubjectRef:       "EP-portal-persistent",
		DienstverlenrOIN: "99999999900000001400",
		Scopes:           []string{"inkomen:read"},
		ScopeEntries: []ScopeEntry{{
			Bronhouder:      "MinBZK",
			ScopeID:         "inkomen:read",
			ConsentedFields: []string{"belastingjaar", "verzamelinkomen"},
		}},
		UseCase:    "hypotheek",
		CreatedAt:  now,
		ValidUntil: now.Add(24 * time.Hour),
	}

	if err := store.Create(ctx, consent, nil); err != nil {
		t.Fatalf("create consent: %v", err)
	}
	store.Close()

	reopened, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("reopen PostgreSQL store: %v", err)
	}
	defer reopened.Close()

	fetched, ok, err := reopened.Get(ctx, consentID)
	if err != nil {
		t.Fatalf("get consent: %v", err)
	}
	if !ok {
		t.Fatal("persisted consent not found after reopening store")
	}
	if fetched.SubjectRef != consent.SubjectRef || fetched.Status != "ACTIVE" {
		t.Fatalf("unexpected persisted consent: %+v", fetched)
	}

	filtered, err := reopened.List(ctx, ConsentFilter{
		SubjectRef: consent.SubjectRef,
		Scope:      "inkomen:read",
		Status:     "ACTIVE",
	})
	if err != nil {
		t.Fatalf("list consent: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ConsentID != consentID {
		t.Fatalf("unexpected filtered consents: %+v", filtered)
	}

	revoked, ok, err := reopened.Revoke(ctx, consentID, time.Now(), noRecord)
	if err != nil {
		t.Fatalf("revoke consent: %v", err)
	}
	if !ok || revoked.Status != "REVOKED" {
		t.Fatalf("unexpected revoked consent: %+v", revoked)
	}
}

func TestPostgreSQLStoreMigratesLegacyNullSubjectRef(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx := context.Background()
	seedStore, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create seed store: %v", err)
	}
	consentID := "legacy-null-" + uuid.NewString()
	t.Cleanup(func() {
		cleanupStore, cleanupErr := NewPostgreSQLStore(ctx, databaseURL)
		if cleanupErr != nil {
			t.Errorf("create cleanup store: %v", cleanupErr)
			return
		}
		defer cleanupStore.Close()
		if _, cleanupErr = cleanupStore.pool.Exec(ctx, "DELETE FROM consents WHERE consent_id = $1", consentID); cleanupErr != nil {
			t.Errorf("delete legacy test consent: %v", cleanupErr)
		}
	})
	if _, err = seedStore.pool.Exec(ctx, "ALTER TABLE consents ALTER COLUMN subject_ref DROP NOT NULL"); err != nil {
		seedStore.Close()
		t.Fatalf("make subject_ref nullable: %v", err)
	}
	_, err = seedStore.pool.Exec(ctx, `
		INSERT INTO consents (
			consent_id, status, subject_ref, dienstverlener_oin, scopes,
			scope_entries, use_case, created_at, valid_until
		) VALUES ($1, 'ACTIVE', NULL, $2, '["inkomen:read"]', '[]', 'hypotheek', NOW(), NOW() + INTERVAL '1 hour')
	`, consentID, "99999999900000001400")
	seedStore.Close()
	if err != nil {
		t.Fatalf("insert legacy consent: %v", err)
	}

	migrated, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	defer migrated.Close()

	fetched, ok, err := migrated.Get(ctx, consentID)
	if err != nil {
		t.Fatalf("get migrated consent: %v", err)
	}
	if !ok || fetched.SubjectRef != "" {
		t.Fatalf("unexpected migrated consent: %+v", fetched)
	}

	var nullable string
	var hasDefault bool
	err = migrated.pool.QueryRow(ctx, `
		SELECT is_nullable, column_default IS NOT NULL
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'consents'
		  AND column_name = 'subject_ref'
	`).Scan(&nullable, &hasDefault)
	if err != nil {
		t.Fatalf("inspect subject_ref schema: %v", err)
	}
	if nullable != "NO" || !hasDefault {
		t.Fatalf("subject_ref schema nullable=%q has_default=%v", nullable, hasDefault)
	}
}

// noRecord stands in where a test is about the consent rather than the LDV
// record that would normally travel with it in the same transaction.
func noRecord(*Consent) ([]byte, error) { return nil, nil }

// The polymorphic values of a citizen's first activation survive a reopened
// store, and a second pair for the same reference does not replace them.
func TestPostgreSQLStoreKeepsThePolymorphicValues(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx := context.Background()
	store, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create PostgreSQL store: %v", err)
	}
	subjectRef := "SR1-test-" + uuid.NewString()
	t.Cleanup(func() {
		if _, err := store.pool.Exec(ctx, `DELETE FROM subject_polymorphic WHERE subject_ref = $1`, subjectRef); err != nil {
			t.Errorf("cleanup: %v", err)
		}
		store.Close()
	})

	if _, ok, err := store.PolymorphicFor(ctx, subjectRef); err != nil || ok {
		t.Fatalf("before keeping: ok %v, err %v", ok, err)
	}
	if err := store.KeepPolymorphic(ctx, subjectRef, Polymorphic{PI: "signed-PI", PP: "signed-PP"}); err != nil {
		t.Fatalf("keep: %v", err)
	}
	if err := store.KeepPolymorphic(ctx, subjectRef, Polymorphic{PI: "other-PI", PP: "other-PP"}); err != nil {
		t.Fatalf("keep again: %v", err)
	}

	reopened, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	got, ok, err := reopened.PolymorphicFor(ctx, subjectRef)
	if err != nil || !ok || got != (Polymorphic{PI: "signed-PI", PP: "signed-PP"}) {
		t.Errorf("after reopening: %+v, ok %v, err %v; want the first pair", got, ok, err)
	}
}

// Only an active consent is revoked (#600): an expired or revoked one keeps
// its status, its record is not written, and an unknown one is not found.
func TestPostgreSQLStoreRevokesOnlyAnActiveConsent(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx := context.Background()
	store, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create PostgreSQL store: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC().Truncate(time.Microsecond)
	tests := []struct {
		name       string
		status     string
		validUntil time.Time
		wantErr    error
	}{
		{"active", "ACTIVE", now.Add(time.Hour), nil},
		{"expired", "ACTIVE", now.Add(-time.Hour), errNotRevocable},
		{"revoked", "REVOKED", now.Add(time.Hour), errNotRevocable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			consentID := "test-" + uuid.NewString()
			marker := `{"test_revocation": "` + consentID + `"}`
			t.Cleanup(func() {
				_, _ = store.pool.Exec(ctx, "DELETE FROM consents WHERE consent_id = $1", consentID)
				_, _ = store.pool.Exec(ctx, "DELETE FROM ldv_outbox WHERE record = $1::jsonb", marker)
			})
			if err := store.Create(ctx, &Consent{
				ConsentID: consentID, Status: tc.status, SubjectRef: "EP-portal-revoke",
				DienstverlenrOIN: "99999999900000001400", Scopes: []string{"inkomen:read"},
				UseCase: "hypotheek", CreatedAt: now, ValidUntil: tc.validUntil,
			}, nil); err != nil {
				t.Fatalf("create consent: %v", err)
			}

			_, found, err := store.Revoke(ctx, consentID, now, func(*Consent) ([]byte, error) {
				return []byte(marker), nil
			})
			if !found || !errors.Is(err, tc.wantErr) {
				t.Fatalf("Revoke = found %v, err %v; want found, err %v", found, err, tc.wantErr)
			}

			var records int
			if err := store.pool.QueryRow(ctx,
				"SELECT count(*) FROM ldv_outbox WHERE record = $1::jsonb", marker,
			).Scan(&records); err != nil {
				t.Fatalf("count outbox records: %v", err)
			}
			fetched, _, err := store.Get(ctx, consentID)
			if err != nil {
				t.Fatalf("get consent: %v", err)
			}
			wantRecords, wantStatus := 0, tc.status
			if tc.wantErr == nil {
				wantRecords, wantStatus = 1, "REVOKED"
			}
			if records != wantRecords || fetched.Status != wantStatus {
				t.Fatalf("outbox records %d, status %q; want %d, %q", records, fetched.Status, wantRecords, wantStatus)
			}
		})
	}

	if _, found, err := store.Revoke(ctx, "test-"+uuid.NewString(), now, noRecord); found || err != nil {
		t.Fatalf("Revoke of an unknown consent = found %v, err %v; want not found", found, err)
	}
}

// A consent with a refresh token keeps its hash and peer across a reopened
// store and is found by the hash, also once revoked (the refresh core then
// refuses it on its status). No column holds an encrypted value.
func TestPostgreSQLStoreKeepsTheRefreshTokenHashAndPeer(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	store, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create PostgreSQL store: %v", err)
	}
	t.Cleanup(store.Close)

	now := time.Now().UTC().Truncate(time.Microsecond)
	token := "token-" + uuid.NewString()
	withToken := &Consent{
		ConsentID: "test-refresh-" + uuid.NewString(), Status: "ACTIVE", SubjectRef: "EP-refresh",
		DienstverlenrOIN: "99999999900000000300", Scopes: []string{"inkomen:read"},
		ScopeEntries: []ScopeEntry{{Bronhouder: "MinBZK", ScopeID: "inkomen:read", ConsentedFields: []string{"verzamelinkomen"}}},
		UseCase:      "hypotheek", CreatedAt: now, ValidUntil: now.Add(time.Hour),
		RefreshTokenHash: refresh.HashToken(token), ClientPeer: "99999999900000000300",
	}
	plain := &Consent{
		ConsentID: "test-plain-" + uuid.NewString(), Status: "ACTIVE", SubjectRef: "EP-refresh",
		DienstverlenrOIN: "99999999900000000300", Scopes: []string{"inkomen:read"}, ScopeEntries: []ScopeEntry{},
		UseCase: "hypotheek", CreatedAt: now, ValidUntil: now.Add(time.Hour),
	}
	for _, consent := range []*Consent{withToken, plain} {
		id := consent.ConsentID
		t.Cleanup(func() {
			if _, err := store.pool.Exec(ctx, "DELETE FROM consents WHERE consent_id = $1", id); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		})
		if err := store.Create(ctx, consent, nil); err != nil {
			t.Fatalf("create: %v", err)
		}
	}

	reopened, err := NewPostgreSQLStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(reopened.Close)
	found, ok, err := reopened.ByRefreshToken(ctx, refresh.HashToken(token))
	if err != nil || !ok {
		t.Fatalf("by refresh token: %v %v", ok, err)
	}
	if found.ConsentID != withToken.ConsentID || found.ClientPeer != withToken.ClientPeer || found.Status != "ACTIVE" ||
		found.SubjectRef != "EP-refresh" || len(found.ScopeEntries) != 1 || !found.ValidUntil.Equal(withToken.ValidUntil) {
		t.Fatalf("found %+v", found)
	}
	if _, ok, err := reopened.ByRefreshToken(ctx, refresh.HashToken("unknown")); err != nil || ok {
		t.Fatalf("unknown token: %v %v", ok, err)
	}
	var hash []byte
	var peer string
	if err := reopened.pool.QueryRow(ctx, "SELECT refresh_token_hash, client_peer FROM consents WHERE consent_id = $1",
		plain.ConsentID).Scan(&hash, &peer); err != nil || hash != nil || peer != "" {
		t.Fatalf("a consent without a refresh token keeps hash %x, peer %q (%v)", hash, peer, err)
	}

	if _, ok, err := reopened.Revoke(ctx, withToken.ConsentID, now, noRecord); err != nil || !ok {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	revoked, ok, err := reopened.ByRefreshToken(ctx, refresh.HashToken(token))
	if err != nil || !ok || revoked.Status != "REVOKED" {
		t.Fatalf("revoked consent by its token: %+v %v %v", revoked, ok, err)
	}

	var columns []string
	rows, err := reopened.pool.Query(ctx, "SELECT column_name FROM information_schema.columns WHERE table_name = 'consents'")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, name)
	}
	rows.Close()
	for _, name := range columns {
		if strings.Contains(name, "encrypted") {
			t.Fatalf("consents has a column %q", name)
		}
	}
}
