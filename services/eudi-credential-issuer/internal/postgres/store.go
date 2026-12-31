// Package postgres keeps the issuer's state in PostgreSQL, so the issuer
// processes are stateless and can run as several replicas.
package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/statuslist"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var schemaNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// allocateAttempts bounds the random probes for a free status index.
const allocateAttempts = 64

// Store implements issuance.Sessions, issuance.OneTime and
// issuance.StatusLists.
type Store struct {
	pool   *pgxpool.Pool
	schema string
}

// Open connects to databaseURL and uses schema for all tables.
func Open(ctx context.Context, databaseURL, schema string) (*Store, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, errors.New("database URL is required")
	}
	if !schemaNamePattern.MatchString(schema) {
		return nil, fmt.Errorf("schema %q is invalid", schema)
	}
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("create connection pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	return &Store{pool: pool, schema: schema}, nil
}

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// Migrate creates the schema and applies the pending migrations, under an
// advisory lock so concurrent starts do not race.
func (s *Store) Migrate(ctx context.Context) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtext('gbo_credential_issuer_migrations'))`); err != nil {
		return fmt.Errorf("lock migrations: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock(hashtext('gbo_credential_issuer_migrations'))`)
	}()
	if _, err := conn.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS `+pgx.Identifier{s.schema}.Sanitize()); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version integer PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return fmt.Errorf("initialize migrations: %w", err)
	}
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		version, err := strconv.Atoi(prefix)
		if !ok || err != nil {
			return fmt.Errorf("migration %q has no numeric prefix", entry.Name())
		}
		var applied bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&applied); err != nil {
			return fmt.Errorf("inspect migration %d: %w", version, err)
		}
		if applied {
			continue
		}
		body, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", version, err)
		}
		if _, err = tx.Exec(ctx, string(body)); err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, version, entry.Name())
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply migration %d: %w", version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %d: %w", version, err)
		}
	}
	return nil
}

// Purge removes expired state. Sessions hold personal data; they are kept
// until their access tokens can no longer use them, and no longer.
// Purge goes by the real time only: a record the test clock expired early
// stays until its real expiry, so a reset of the clock has the same outcome
// whenever the purge ran. A refresh token is kept
// issuance.ExpiredRefreshKept after it expired. Which copies were issued
// together is forgotten once nothing needs it (forgetBatches).
func (s *Store) Purge(ctx context.Context, now time.Time, tokenTTL time.Duration) error {
	kept := issuance.ExpiredRefreshKept
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM one_time_values WHERE expires_at <= $1`, []any{now}},
		{`DELETE FROM seen_identifiers WHERE expires_at <= $1`, []any{now}},
		{`DELETE FROM access_tokens WHERE expires_at <= $1`, []any{now}},
		{`DELETE FROM disclosure_sessions WHERE expires_at <= $1`, []any{now}},
		// A revoked copy is not checked again, and its check would still tell
		// which copies belong together.
		{`DELETE FROM wallet_checks c WHERE expires_at <= $1
			OR EXISTS (SELECT 1 FROM status_entries e WHERE e.list = c.list AND e.idx = c.idx AND e.revoked)`, []any{now}},
		{`DELETE FROM pending_authorizations WHERE kind <> '` + pendingRefresh + `' AND expires_at <= $1`, []any{now}},
		{`DELETE FROM pending_authorizations WHERE kind = '` + pendingRefresh + `' AND expires_at <= $1`, []any{now.Add(-kept)}},
		// The request goes when the refresh token expires. The row stays for
		// as long as a request from before that can still be answered, so
		// that RevokeHandedOut can end it.
		{`UPDATE renewals SET request = '' WHERE expires_at <= $1 AND request <> ''`, []any{now}},
		{`DELETE FROM renewals WHERE expires_at <= $1`, []any{now.Add(-issuance.ExpiredRenewalKept)}},
		{`DELETE FROM sessions WHERE expires_at <= $1
			AND NOT EXISTS (SELECT 1 FROM access_tokens t WHERE t.session_id = sessions.id)`, []any{now.Add(-tokenTTL)}},
	} {
		if _, err := s.pool.Exec(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return s.forgetBatches(ctx)
}

// forgetBatches removes from the status entries what tells that copies
// belong together, as soon as it is no longer needed (ARF ISSU_35b). A
// revoked entry needs none of it. Lineage, configuration and batch serve to
// replace copies, so they go when no renewal and no session is left to issue
// the credential again with; the reference then stays, to revoke by. The
// entry itself always stays: its index is in use and its status is published.
//
// Entries that a revocation has locked wait for the next purge: waiting for
// them here, with others locked, could deadlock.
func (s *Store) forgetBatches(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE status_entries e SET lineage = '', configuration = '', batch = '',
			reference = CASE WHEN e.revoked THEN '' ELSE e.reference END
		FROM (SELECT list, idx FROM status_entries s
			WHERE (s.revoked AND (s.lineage <> '' OR s.reference <> ''))
			OR (s.lineage <> '' AND NOT EXISTS (SELECT 1 FROM sessions WHERE id = s.lineage OR lineage = s.lineage)
				AND NOT EXISTS (SELECT 1 FROM renewals WHERE lineage = s.lineage))
			FOR UPDATE SKIP LOCKED) done
		WHERE e.list = done.list AND e.idx = done.idx`)
	return err
}

// Sessions, access tokens and refresh tokens keep their real expiry in
// expires_at, which an issuer from before the test clock reads and writes,
// so a rollback needs no database change. clock_expires_at is their expiry
// by the test clock; it is empty in rows such an issuer wrote, and then
// expires_at. clockExpiry is that expiry.
const clockExpiry = `coalesce(clock_expires_at, expires_at)`

// realOr is the real expiry of a record: realExpires, or expires when it
// has none.
func realOr(realExpires, expires time.Time) time.Time {
	if realExpires.IsZero() {
		return expires
	}
	return realExpires
}

// pendingRefresh is the kind of the refresh tokens among the pending
// authorizations, as the issuer names it.
const pendingRefresh = issuance.PendingRefresh

func (s *Store) CreateSession(ctx context.Context, sess issuance.Session) error {
	docs, err := json.Marshal(sess.Documents)
	if err != nil {
		return err
	}
	var binding []byte
	if sess.Binding != nil {
		if binding, err = json.Marshal(sess.Binding); err != nil {
			return err
		}
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO sessions (id, provider, profile, code_hash, expires_at, clock_expires_at, reference, documents, code_binding, tx_code_hash, lineage)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		sess.ID, sess.Provider, sess.Profile, sess.CodeHash, realOr(sess.RealExpiresAt, sess.ExpiresAt), sess.ExpiresAt, sess.Reference, docs, binding, sess.TxCodeHash, sess.Lineage)
	return err
}

func (s *Store) RedeemCode(ctx context.Context, provider, profile, codeHash, txCodeHash string, now time.Time) (issuance.Session, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return issuance.Session{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var sess issuance.Session
	var docs, binding []byte
	err = tx.QueryRow(ctx, `SELECT id, provider, profile, code_hash, `+clockExpiry+`, expires_at, reference, documents, code_binding, tx_code_hash, lineage
		FROM sessions WHERE code_hash = $1 AND provider = $2 AND profile = $3 AND NOT code_used AND `+clockExpiry+` > $4
		FOR UPDATE`, codeHash, provider, profile, now).
		Scan(&sess.ID, &sess.Provider, &sess.Profile, &sess.CodeHash, &sess.ExpiresAt, &sess.RealExpiresAt, &sess.Reference, &docs, &binding, &sess.TxCodeHash, &sess.Lineage)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.Session{}, issuance.ErrNotFound
	}
	if err != nil {
		return issuance.Session{}, err
	}
	switch {
	case sess.TxCodeHash == "" && txCodeHash != "":
		return issuance.Session{}, issuance.ErrTxCodeUnexpected
	case sess.TxCodeHash != "" && txCodeHash == "":
		return issuance.Session{}, issuance.ErrTxCodeMissing
	case sess.TxCodeHash != "" && sess.TxCodeHash != txCodeHash:
		if _, err := tx.Exec(ctx, `UPDATE sessions SET tx_code_attempts = tx_code_attempts + 1,
			code_used = tx_code_attempts + 1 >= $2 WHERE id = $1`, sess.ID, issuance.MaxTxCodeAttempts); err != nil {
			return issuance.Session{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return issuance.Session{}, err
		}
		return issuance.Session{}, issuance.ErrTxCodeMismatch
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET code_used = true WHERE id = $1`, sess.ID); err != nil {
		return issuance.Session{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return issuance.Session{}, err
	}
	return sess, decodeSession(&sess, docs, binding)
}

func (s *Store) UnusedCode(ctx context.Context, provider, profile, codeHash string, now time.Time) (issuance.Session, error) {
	var id string
	err := s.pool.QueryRow(ctx, `SELECT id FROM sessions
		WHERE code_hash = $1 AND provider = $2 AND profile = $3 AND NOT code_used AND `+clockExpiry+` > $4`,
		codeHash, provider, profile, now).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.Session{}, issuance.ErrNotFound
	}
	if err != nil {
		return issuance.Session{}, err
	}
	return s.Session(ctx, id)
}

// decodeSession decodes the JSON columns of a session.
func decodeSession(sess *issuance.Session, docs, binding []byte) error {
	if binding != nil {
		sess.Binding = &issuance.CodeBinding{}
		if err := json.Unmarshal(binding, sess.Binding); err != nil {
			return fmt.Errorf("decode code binding: %w", err)
		}
	}
	return decodeDocuments(docs, sess)
}

// decodeDocuments keeps numbers as json.Number, so whole numbers beyond
// 2^53 survive the round trip.
func decodeDocuments(raw []byte, sess *issuance.Session) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&sess.Documents); err != nil {
		return fmt.Errorf("decode session documents: %w", err)
	}
	return nil
}

func (s *Store) SaveToken(ctx context.Context, t issuance.AccessToken) error {
	uri, idx, until := fromMaintained(t.WIAStatus)
	_, err := s.pool.Exec(ctx, `INSERT INTO access_tokens (hash, session_id, jkt, client_id, wallet_provider, expires_at, clock_expires_at,
			wia_status_uri, wia_status_idx, wia_status_until) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		t.Hash, t.SessionID, t.JKT, t.ClientID, t.WalletProvider, realOr(t.RealExpiresAt, t.ExpiresAt), t.ExpiresAt, uri, idx, until)
	return err
}

// fromMaintained and toMaintained store a wallet provider's status entry
// in three columns: an empty uri is none.
func fromMaintained(m *statuslist.Maintained) (string, int, *time.Time) {
	if m == nil {
		return "", 0, nil
	}
	until := m.Until
	return m.Reference.URI, m.Reference.Index, &until
}

func toMaintained(uri string, idx int, until *time.Time) *statuslist.Maintained {
	if uri == "" || until == nil {
		return nil
	}
	return &statuslist.Maintained{Reference: statuslist.Reference{URI: uri, Index: idx}, Until: *until}
}

func (s *Store) AddWalletChecks(ctx context.Context, checks []issuance.WalletCheck) error {
	batch := &pgx.Batch{}
	for _, c := range checks {
		wu, wi, wt := fromMaintained(c.WIA)
		ku, ki, kt := fromMaintained(c.KA)
		batch.Queue(`INSERT INTO wallet_checks (list, idx, provider, profile, session_id, configuration, expires_at,
				wia_status_uri, wia_status_idx, wia_status_until, ka_status_uri, ka_status_idx, ka_status_until, checked_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT (list, idx) DO NOTHING`,
			c.List, c.Index, c.Provider, c.Profile, c.Session, c.Configuration, c.Expires, wu, wi, wt, ku, ki, kt, c.CheckedAt)
	}
	return s.pool.SendBatch(ctx, batch).Close()
}

// walletCheckColumns are the columns scanWalletCheck reads, of wallet_checks c.
const walletCheckColumns = `c.list, c.idx, c.provider, c.profile, c.session_id, c.configuration, c.expires_at,
	c.wia_status_uri, c.wia_status_idx, c.wia_status_until, c.ka_status_uri, c.ka_status_idx, c.ka_status_until, c.checked_at`

// liveWalletCheck keeps the copies that have not expired at $1 and whose
// status entry is not revoked.
const liveWalletCheck = `c.expires_at > $1
	AND NOT EXISTS (SELECT 1 FROM status_entries e WHERE e.list = c.list AND e.idx = c.idx AND e.revoked)`

func (s *Store) DueWalletChecks(ctx context.Context, checkedBefore, now time.Time) ([]issuance.WalletCheck, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+walletCheckColumns+` FROM wallet_checks c
		WHERE `+liveWalletCheck+` AND c.checked_at <= $2
		ORDER BY c.list, c.idx`, now, checkedBefore)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanWalletCheck)
}

func (s *Store) WalletChecksWith(ctx context.Context, ref statuslist.Reference, now time.Time) ([]issuance.WalletCheck, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+walletCheckColumns+` FROM wallet_checks c
		WHERE `+liveWalletCheck+`
			AND ((c.wia_status_uri = $2 AND c.wia_status_idx = $3) OR (c.ka_status_uri = $2 AND c.ka_status_idx = $3))
		ORDER BY c.list, c.idx`, now, ref.URI, ref.Index)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanWalletCheck)
}

func scanWalletCheck(row pgx.CollectableRow) (issuance.WalletCheck, error) {
	var c issuance.WalletCheck
	var wu, ku string
	var wi, ki int
	var wt, kt *time.Time
	err := row.Scan(&c.List, &c.Index, &c.Provider, &c.Profile, &c.Session, &c.Configuration, &c.Expires,
		&wu, &wi, &wt, &ku, &ki, &kt, &c.CheckedAt)
	c.WIA, c.KA = toMaintained(wu, wi, wt), toMaintained(ku, ki, kt)
	return c, err
}

func (s *Store) MarkWalletChecked(ctx context.Context, list string, index int, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE wallet_checks SET checked_at = $3 WHERE list = $1 AND idx = $2`, list, index, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return issuance.ErrNotFound
	}
	return nil
}

func (s *Store) RemoveWalletCheck(ctx context.Context, list string, index int) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM wallet_checks WHERE list = $1 AND idx = $2`, list, index)
	return err
}

func (s *Store) Token(ctx context.Context, tokenHash string) (issuance.AccessToken, issuance.Session, error) {
	t := issuance.AccessToken{Hash: tokenHash}
	var sess issuance.Session
	var docs []byte
	var wiaURI string
	var wiaIdx int
	var wiaUntil *time.Time
	err := s.pool.QueryRow(ctx, `SELECT t.session_id, t.jkt, t.client_id, t.wallet_provider, coalesce(t.clock_expires_at, t.expires_at), t.expires_at,
			t.wia_status_uri, t.wia_status_idx, t.wia_status_until,
			s.id, s.provider, s.profile, s.code_hash, coalesce(s.clock_expires_at, s.expires_at), s.expires_at, s.reference, s.documents, s.lineage
		FROM access_tokens t JOIN sessions s ON s.id = t.session_id
		WHERE t.hash = $1`, tokenHash).
		Scan(&t.SessionID, &t.JKT, &t.ClientID, &t.WalletProvider, &t.ExpiresAt, &t.RealExpiresAt, &wiaURI, &wiaIdx, &wiaUntil,
			&sess.ID, &sess.Provider, &sess.Profile, &sess.CodeHash, &sess.ExpiresAt, &sess.RealExpiresAt, &sess.Reference, &docs, &sess.Lineage)
	t.WIAStatus = toMaintained(wiaURI, wiaIdx, wiaUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.AccessToken{}, issuance.Session{}, issuance.ErrNotFound
	}
	if err != nil {
		return issuance.AccessToken{}, issuance.Session{}, err
	}
	if err := decodeDocuments(docs, &sess); err != nil {
		return issuance.AccessToken{}, issuance.Session{}, err
	}
	return t, sess, nil
}

func (s *Store) ReserveIssue(ctx context.Context, sessionID, credentialID, owner string, now, until time.Time) (bool, error) {
	// One statement: a new row is a reservation; an existing one is taken
	// over only when it is a reservation that has expired.
	var reserved bool
	err := s.pool.QueryRow(ctx, `INSERT INTO issued_credentials (session_id, credential_id, state, reserved_until, owner)
		VALUES ($1, $2, 'reserved', $4, $5)
		ON CONFLICT (session_id, credential_id) DO UPDATE SET reserved_until = EXCLUDED.reserved_until, owner = EXCLUDED.owner
		WHERE issued_credentials.state = 'reserved' AND issued_credentials.reserved_until <= $3
		RETURNING true`, sessionID, credentialID, now, until, owner).Scan(&reserved)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return reserved, err
}

func (s *Store) CompleteIssue(ctx context.Context, sessionID, credentialID string, batch issuance.Batch, replace bool) (bool, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockBatches(ctx, tx, batch); err != nil {
		return false, 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE issued_credentials SET state = 'issued', reserved_until = NULL
		WHERE session_id = $1 AND credential_id = $2 AND state = 'reserved' AND owner = $3`, sessionID, credentialID, batch.ID)
	if err != nil || tag.RowsAffected() != 1 {
		return false, 0, err
	}
	replaced := 0
	if replace {
		var ended bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM renewals WHERE lineage = $1 AND configuration = $2 AND ended)`,
			batch.Lineage, batch.Configuration).Scan(&ended); err != nil || ended {
			return false, 0, err
		}
		if replaced, err = revokeHandedOut(ctx, tx, batch); err != nil {
			return false, 0, err
		}
		if _, err := tx.Exec(ctx, `UPDATE renewals SET handed_out = true WHERE lineage = $1 AND configuration = $2`,
			batch.Lineage, batch.Configuration); err != nil {
			return false, 0, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE status_entries SET handed_out = true
		WHERE lineage = $1 AND lineage <> '' AND configuration = $2 AND batch = $3`,
		batch.Lineage, batch.Configuration, batch.ID); err != nil {
		return false, 0, err
	}
	superseded := false
	if err := updateDocuments(ctx, tx, sessionID, func(docs []issuance.Document) []issuance.Document {
		superseded = issuance.Superseded(docs, credentialID, batch)
		return issuance.IssuedDocuments(docs, credentialID)
	}); err != nil || superseded {
		return false, 0, err
	}
	if replace {
		if err := updateLineage(ctx, tx, batch, issuance.SupersededDocuments); err != nil {
			return false, 0, err
		}
	}
	return true, replaced, tx.Commit(ctx)
}

// revokeHandedOut revokes the entries of the copies handed out for batch's
// lineage and configuration, under lockBatches.
func revokeHandedOut(ctx context.Context, tx pgx.Tx, batch issuance.Batch) (int, error) {
	tag, err := tx.Exec(ctx, `UPDATE status_entries SET revoked = true
		WHERE lineage = $1 AND lineage <> '' AND configuration = $2 AND handed_out AND NOT revoked`, batch.Lineage, batch.Configuration)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (s *Store) ReleaseIssue(ctx context.Context, sessionID, credentialID, owner string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM issued_credentials
		WHERE session_id = $1 AND credential_id = $2 AND state = 'reserved' AND owner = $3`, sessionID, credentialID, owner)
	return err
}

func (s *Store) Put(ctx context.Context, kind, value string, expiry time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO one_time_values (kind, value, expires_at) VALUES ($1, $2, $3)`, kind, value, expiry)
	return err
}

func (s *Store) Take(ctx context.Context, kind, value string, now time.Time) (bool, error) {
	var valid bool
	err := s.pool.QueryRow(ctx, `DELETE FROM one_time_values WHERE kind = $1 AND value = $2 RETURNING expires_at > $3`,
		kind, value, now).Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return valid, err
}

func (s *Store) FirstUse(ctx context.Context, kind, id string, expiry, now time.Time) (bool, error) {
	// A row that has expired may be taken over; a live row means a replay.
	var inserted bool
	err := s.pool.QueryRow(ctx, `INSERT INTO seen_identifiers (kind, id, expires_at) VALUES ($1, $2, $3)
		ON CONFLICT (kind, id) DO UPDATE SET expires_at = EXCLUDED.expires_at WHERE seen_identifiers.expires_at <= $4
		RETURNING true`, kind, id, expiry, now).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return inserted, err
}

func (s *Store) Allocate(ctx context.Context, list string, size int, batch issuance.Batch) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockReference(ctx, tx, batch.Reference); err != nil {
		return 0, err
	}
	idx, err := allocate(ctx, tx, list, size, batch)
	if err != nil {
		return 0, err
	}
	return idx, tx.Commit(ctx)
}

// lockReference serialises allocation and revocation for one reference,
// until the transaction ends. Without it an allocation that read "not
// revoked" could commit after a revocation had already updated the
// entries.
func lockReference(ctx context.Context, tx pgx.Tx, reference string) error {
	if reference == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('gbo_issuer_reference:' || $1))`, reference)
	return err
}

// lockBatches serialises the completion and revocation of the batches of
// one lineage, until the transaction ends: the second of two batches waits
// for the first, and then replaces it. It takes the reference lock first, as
// RevokeReference does: two updates of the same entries at once could
// deadlock.
func lockBatches(ctx context.Context, tx pgx.Tx, batch issuance.Batch) error {
	if err := lockReference(ctx, tx, batch.Reference); err != nil || batch.Lineage == "" {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('gbo_issuer_lineage:' || $1))`, batch.Lineage)
	return err
}

func allocate(ctx context.Context, tx pgx.Tx, list string, size int, batch issuance.Batch) (int, error) {
	for range allocateAttempts {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(size)))
		if err != nil {
			return 0, err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO status_entries (list, idx, reference, revoked, lineage, configuration, batch)
			VALUES ($1, $2, $3, $3 <> '' AND EXISTS (SELECT 1 FROM revoked_references WHERE reference = $3), $4, $5, $6)
			ON CONFLICT DO NOTHING`, list, n.Int64(), batch.Reference, batch.Lineage, batch.Configuration, batch.ID)
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() == 1 {
			return int(n.Int64()), nil
		}
	}
	// The list is nearly full: pick at random among the free indices. A
	// concurrent allocation can take the same index; then try again until
	// none is free.
	for {
		var free bool
		if err := tx.QueryRow(ctx, `SELECT count(*) < $2 FROM status_entries WHERE list = $1`, list, size).Scan(&free); err != nil {
			return 0, err
		}
		if !free {
			return 0, fmt.Errorf("status list %q is full", list)
		}
		var idx int
		err := tx.QueryRow(ctx, `INSERT INTO status_entries (list, idx, reference, revoked, lineage, configuration, batch)
			SELECT $1, g, $3, $3 <> '' AND EXISTS (SELECT 1 FROM revoked_references WHERE reference = $3), $4, $5, $6
			FROM generate_series(0, $2 - 1) g
			WHERE NOT EXISTS (SELECT 1 FROM status_entries e WHERE e.list = $1 AND e.idx = g)
			ORDER BY random() LIMIT 1
			ON CONFLICT DO NOTHING
			RETURNING idx`, list, size, batch.Reference, batch.Lineage, batch.Configuration, batch.ID).Scan(&idx)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		return idx, err
	}
}

func (s *Store) Revoke(ctx context.Context, list string, index int) (bool, error) {
	// Of two at once, the second waits for the first's row lock and then
	// finds the entry revoked: only one sees it change.
	tag, err := s.pool.Exec(ctx, `UPDATE status_entries SET revoked = true WHERE list = $1 AND idx = $2 AND NOT revoked`, list, index)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM status_entries WHERE list = $1 AND idx = $2)`, list, index).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, issuance.ErrNotFound
	}
	return false, nil
}

func (s *Store) RevokeReference(ctx context.Context, reference string) (int, error) {
	if reference == "" {
		return 0, nil
	}
	// Under the reference lock: entries allocated before are revoked by the
	// update, entries allocated after see the recorded reference and are
	// born revoked (see Allocate).
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockReference(ctx, tx, reference); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO revoked_references (reference) VALUES ($1) ON CONFLICT DO NOTHING`, reference); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE status_entries SET revoked = true WHERE reference = $1 AND NOT revoked`, reference)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), tx.Commit(ctx)
}

func (s *Store) RevokeHandedOut(ctx context.Context, batch issuance.Batch, reissue bool) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockBatches(ctx, tx, batch); err != nil {
		return 0, err
	}
	var handedOut bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM renewals WHERE lineage = $1 AND configuration = $2 AND handed_out)`,
		batch.Lineage, batch.Configuration).Scan(&handedOut); err != nil {
		return 0, err
	}
	if handedOut && !reissue {
		return 0, issuance.ErrHandedOut
	}
	n, err := revokeHandedOut(ctx, tx, batch)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE renewals SET ended = true, request = '' WHERE lineage = $1 AND configuration = $2`,
		batch.Lineage, batch.Configuration); err != nil {
		return 0, err
	}
	if err := updateLineage(ctx, tx, batch, issuance.EndedDocuments); err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

func (s *Store) ReferenceRevoked(ctx context.Context, reference string) (bool, error) {
	var revoked bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM revoked_references WHERE reference = $1)`, reference).Scan(&revoked)
	return revoked, err
}

func (s *Store) Revoked(ctx context.Context, list string) ([]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT idx FROM status_entries WHERE list = $1 AND revoked ORDER BY idx`, list)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int])
}

func (s *Store) CreateDisclosure(ctx context.Context, d issuance.DisclosureSession) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO disclosure_sessions
		(id, provider, profile, offer, nonce, state, response_key_id, response_key, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		d.ID, d.Provider, d.Profile, d.Offer, d.Nonce, d.State, d.ResponseKeyID, d.ResponseKey, d.ExpiresAt)
	return err
}

func (s *Store) TakeDisclosure(ctx context.Context, id string, now time.Time) (issuance.DisclosureSession, error) {
	var d issuance.DisclosureSession
	err := s.pool.QueryRow(ctx, `DELETE FROM disclosure_sessions WHERE id = $1
		RETURNING id, provider, profile, offer, nonce, state, response_key_id, response_key, expires_at`, id).
		Scan(&d.ID, &d.Provider, &d.Profile, &d.Offer, &d.Nonce, &d.State, &d.ResponseKeyID, &d.ResponseKey, &d.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.DisclosureSession{}, issuance.ErrNotFound
	}
	if err != nil {
		return issuance.DisclosureSession{}, err
	}
	if !now.Before(d.ExpiresAt) {
		return issuance.DisclosureSession{}, issuance.ErrNotFound
	}
	return d, nil
}

func (s *Store) PutPending(ctx context.Context, p issuance.PendingAuthorization) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO pending_authorizations (kind, id, payload, expires_at, clock_expires_at) VALUES ($1, $2, $3, $4, $5)`,
		p.Kind, p.ID, p.Payload, realOr(p.RealExpiresAt, p.ExpiresAt), p.ExpiresAt)
	return err
}

func (s *Store) TakePending(ctx context.Context, kind, id string, now time.Time) (issuance.PendingAuthorization, error) {
	p := issuance.PendingAuthorization{Kind: kind, ID: id}
	err := s.pool.QueryRow(ctx, `DELETE FROM pending_authorizations WHERE kind = $1 AND id = $2
		RETURNING payload, `+clockExpiry+`, expires_at`, kind, id).Scan(&p.Payload, &p.ExpiresAt, &p.RealExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.PendingAuthorization{}, issuance.ErrNotFound
	}
	if err != nil {
		return issuance.PendingAuthorization{}, err
	}
	if !now.Before(p.ExpiresAt) {
		return issuance.PendingAuthorization{}, issuance.ErrNotFound
	}
	return p, nil
}

func (s *Store) Pending(ctx context.Context, kind, id string, now time.Time) (issuance.PendingAuthorization, error) {
	p := issuance.PendingAuthorization{Kind: kind, ID: id}
	err := s.pool.QueryRow(ctx, `SELECT payload, `+clockExpiry+`, expires_at FROM pending_authorizations
		WHERE kind = $1 AND id = $2 AND `+clockExpiry+` > $3`, kind, id, now).Scan(&p.Payload, &p.ExpiresAt, &p.RealExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.PendingAuthorization{}, issuance.ErrNotFound
	}
	if err != nil {
		return issuance.PendingAuthorization{}, err
	}
	return p, nil
}

func (s *Store) Session(ctx context.Context, id string) (issuance.Session, error) {
	var sess issuance.Session
	var docs, binding []byte
	err := s.pool.QueryRow(ctx, `SELECT id, provider, profile, code_hash, `+clockExpiry+`, expires_at, reference, documents, code_binding, tx_code_hash, lineage
		FROM sessions WHERE id = $1`, id).
		Scan(&sess.ID, &sess.Provider, &sess.Profile, &sess.CodeHash, &sess.ExpiresAt, &sess.RealExpiresAt, &sess.Reference, &docs, &binding, &sess.TxCodeHash, &sess.Lineage)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.Session{}, issuance.ErrNotFound
	}
	if err != nil {
		return issuance.Session{}, err
	}
	return sess, decodeSession(&sess, docs, binding)
}

func (s *Store) SaveRenewal(ctx context.Context, r issuance.Renewal) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	batch := issuance.Batch{Lineage: r.Lineage, Configuration: r.Configuration}
	if err := lockBatches(ctx, tx, batch); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO renewals (lineage, configuration, request, expires_at, clock_expires_at) VALUES ($1, $2, $3, $4, $5)`,
		r.Lineage, r.Configuration, r.Request, realOr(r.RealExpiresAt, r.ExpiresAt), r.ExpiresAt); err != nil {
		return err
	}
	if err := updateLineage(ctx, tx, batch, issuance.RenewableDocuments); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) Renewals(ctx context.Context, lineage string, now time.Time) ([]issuance.Renewal, error) {
	rows, err := s.pool.Query(ctx, `SELECT lineage, configuration, request, clock_expires_at, expires_at, ended, handed_out FROM renewals
		WHERE lineage = $1 AND NOT ended AND clock_expires_at > $2 ORDER BY configuration`, lineage, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[issuance.Renewal])
}

func (s *Store) Renewal(ctx context.Context, lineage, configuration string) (issuance.Renewal, error) {
	rows, err := s.pool.Query(ctx, `SELECT lineage, configuration, request, clock_expires_at, expires_at, ended, handed_out FROM renewals
		WHERE lineage = $1 AND configuration = $2`, lineage, configuration)
	if err != nil {
		return issuance.Renewal{}, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[issuance.Renewal])
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.Renewal{}, issuance.ErrNotFound
	}
	return r, err
}

func (s *Store) LimitSession(ctx context.Context, id string, configurations []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := updateDocuments(ctx, tx, id, func(docs []issuance.Document) []issuance.Document {
		return issuance.LimitDocuments(docs, configurations)
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// updateLineage replaces the documents of every session of batch's lineage
// by update of them and batch's configuration, under lockBatches.
func updateLineage(ctx context.Context, tx pgx.Tx, batch issuance.Batch, update func([]issuance.Document, string) []issuance.Document) error {
	if batch.Lineage == "" {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id FROM sessions WHERE id = $1 OR lineage = $1 ORDER BY id`, batch.Lineage)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		err := updateDocuments(ctx, tx, id, func(docs []issuance.Document) []issuance.Document { return update(docs, batch.Configuration) })
		// A session may be purged meanwhile.
		if err != nil && !errors.Is(err, issuance.ErrNotFound) {
			return err
		}
	}
	return nil
}

// updateDocuments replaces the documents of a session by update of them.
func updateDocuments(ctx context.Context, tx pgx.Tx, id string, update func([]issuance.Document) []issuance.Document) error {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT documents FROM sessions WHERE id = $1 FOR UPDATE`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuance.ErrNotFound
	}
	if err != nil {
		return err
	}
	var sess issuance.Session
	if err := decodeDocuments(raw, &sess); err != nil {
		return err
	}
	if raw, err = json.Marshal(update(sess.Documents)); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE sessions SET documents = $2 WHERE id = $1`, id, raw)
	return err
}
