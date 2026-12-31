// Package memstore keeps the issuer's state in memory. It is for tests and
// for a local run without a database; state is lost on restart and not
// shared between replicas.
package memstore

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/statuslist"
)

// Store implements issuance.Sessions, issuance.OneTime and
// issuance.StatusLists.
type Store struct {
	mu       sync.Mutex
	sessions map[string]issuance.Session
	byCode   map[string]string
	used     map[string]bool
	tokens   map[string]issuance.AccessToken
	issued   map[string]bool
	reserved map[string]reservation
	values   map[string]time.Time
	status   map[string]map[int]*entry
	revoked  map[string]bool
	disclose map[string]issuance.DisclosureSession
	pending  map[string]issuance.PendingAuthorization
	attempts map[string]int
	checks   map[checkKey]issuance.WalletCheck
	renewals map[renewalKey]issuance.Renewal
}

type checkKey struct {
	list  string
	index int
}

type entry struct {
	revoked   bool
	batch     issuance.Batch
	handedOut bool
}

// New returns an empty store.
func New() *Store {
	return &Store{
		sessions: map[string]issuance.Session{}, byCode: map[string]string{}, used: map[string]bool{},
		tokens: map[string]issuance.AccessToken{}, issued: map[string]bool{}, reserved: map[string]reservation{}, values: map[string]time.Time{},
		status: map[string]map[int]*entry{}, revoked: map[string]bool{}, disclose: map[string]issuance.DisclosureSession{},
		pending: map[string]issuance.PendingAuthorization{}, attempts: map[string]int{},
		checks: map[checkKey]issuance.WalletCheck{}, renewals: map[renewalKey]issuance.Renewal{},
	}
}

func (s *Store) AddWalletChecks(_ context.Context, checks []issuance.WalletCheck) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range checks {
		s.checks[checkKey{c.List, c.Index}] = c
	}
	return nil
}

func (s *Store) DueWalletChecks(_ context.Context, checkedBefore, now time.Time) ([]issuance.WalletCheck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []issuance.WalletCheck
	for k, c := range s.checks {
		if c.CheckedAt.After(checkedBefore) || !now.Before(c.Expires) {
			continue
		}
		if e, ok := s.status[k.list][k.index]; ok && e.revoked {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].List != out[j].List {
			return out[i].List < out[j].List
		}
		return out[i].Index < out[j].Index
	})
	return out, nil
}

func (s *Store) WalletChecksWith(_ context.Context, ref statuslist.Reference, now time.Time) ([]issuance.WalletCheck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []issuance.WalletCheck
	for k, c := range s.checks {
		if !now.Before(c.Expires) {
			continue
		}
		if e, ok := s.status[k.list][k.index]; ok && e.revoked {
			continue
		}
		if (c.WIA != nil && c.WIA.Reference == ref) || (c.KA != nil && c.KA.Reference == ref) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].List != out[j].List {
			return out[i].List < out[j].List
		}
		return out[i].Index < out[j].Index
	})
	return out, nil
}

func (s *Store) MarkWalletChecked(_ context.Context, list string, index int, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.checks[checkKey{list, index}]
	if !ok {
		return issuance.ErrNotFound
	}
	c.CheckedAt = at
	s.checks[checkKey{list, index}] = c
	return nil
}

func (s *Store) RemoveWalletCheck(_ context.Context, list string, index int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.checks, checkKey{list, index})
	return nil
}

func (s *Store) CreateSession(_ context.Context, sess issuance.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.byCode[sess.CodeHash]; dup {
		return errors.New("memstore: duplicate code")
	}
	sess.RealExpiresAt = realOr(sess.RealExpiresAt, sess.ExpiresAt)
	s.sessions[sess.ID] = sess
	s.byCode[sess.CodeHash] = sess.ID
	return nil
}

func (s *Store) RedeemCode(_ context.Context, provider, profile, codeHash, txCodeHash string, now time.Time) (issuance.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byCode[codeHash]
	if !ok || s.used[codeHash] {
		return issuance.Session{}, issuance.ErrNotFound
	}
	sess := s.sessions[id]
	if sess.Provider != provider || sess.Profile != profile || !now.Before(sess.ExpiresAt) {
		return issuance.Session{}, issuance.ErrNotFound
	}
	switch {
	case sess.TxCodeHash == "" && txCodeHash != "":
		return issuance.Session{}, issuance.ErrTxCodeUnexpected
	case sess.TxCodeHash != "" && txCodeHash == "":
		return issuance.Session{}, issuance.ErrTxCodeMissing
	case sess.TxCodeHash != "" && sess.TxCodeHash != txCodeHash:
		s.attempts[codeHash]++
		if s.attempts[codeHash] >= issuance.MaxTxCodeAttempts {
			s.used[codeHash] = true
		}
		return issuance.Session{}, issuance.ErrTxCodeMismatch
	}
	s.used[codeHash] = true
	return sess, nil
}

func (s *Store) UnusedCode(_ context.Context, provider, profile, codeHash string, now time.Time) (issuance.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[s.byCode[codeHash]]
	if !ok || s.used[codeHash] || sess.Provider != provider || sess.Profile != profile || !now.Before(sess.ExpiresAt) {
		return issuance.Session{}, issuance.ErrNotFound
	}
	return sess, nil
}

func (s *Store) SaveToken(_ context.Context, t issuance.AccessToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t.RealExpiresAt = realOr(t.RealExpiresAt, t.ExpiresAt)
	s.tokens[t.Hash] = t
	return nil
}

func (s *Store) Token(_ context.Context, tokenHash string) (issuance.AccessToken, issuance.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[tokenHash]
	if !ok {
		return issuance.AccessToken{}, issuance.Session{}, issuance.ErrNotFound
	}
	return t, s.sessions[t.SessionID], nil
}

// reservation is who reserved a credential, until when.
type reservation struct {
	owner string
	until time.Time
}

func (s *Store) ReserveIssue(_ context.Context, sessionID, credentialID, owner string, now, until time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionID + "/" + credentialID
	if s.issued[key] {
		return false, nil
	}
	if r, ok := s.reserved[key]; ok && now.Before(r.until) {
		return false, nil
	}
	s.reserved[key] = reservation{owner: owner, until: until}
	return true, nil
}

func (s *Store) CompleteIssue(_ context.Context, sessionID, credentialID string, batch issuance.Batch, replace bool) (bool, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionID + "/" + credentialID
	if r, ok := s.reserved[key]; !ok || r.owner != batch.ID || s.issued[key] {
		return false, 0, nil
	}
	if issuance.Superseded(s.sessions[sessionID].Documents, credentialID, batch) {
		return false, 0, nil
	}
	replaced := 0
	if replace {
		if r, ok := s.renewals[renewalKey{batch.Lineage, batch.Configuration}]; ok && r.Ended {
			return false, 0, nil
		}
		replaced = s.revokeHandedOut(batch)
	}
	delete(s.reserved, key)
	s.issued[key] = true
	for _, entries := range s.status {
		for _, e := range entries {
			if batch.Lineage != "" && e.batch == batch {
				e.handedOut = true
			}
		}
	}
	sess := s.sessions[sessionID]
	sess.Documents = issuance.IssuedDocuments(sess.Documents, credentialID)
	s.sessions[sessionID] = sess
	if replace {
		s.updateLineage(batch, issuance.SupersededDocuments)
	}
	return true, replaced, nil
}

func (s *Store) ReleaseIssue(_ context.Context, sessionID, credentialID, owner string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionID + "/" + credentialID
	if r, ok := s.reserved[key]; ok && r.owner == owner {
		delete(s.reserved, key)
	}
	return nil
}

func (s *Store) Put(_ context.Context, kind, value string, expiry time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[kind+"/"+value] = expiry
	return nil
}

func (s *Store) Take(_ context.Context, kind, value string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := kind + "/" + value
	exp, ok := s.values[key]
	delete(s.values, key)
	return ok && now.Before(exp), nil
}

func (s *Store) FirstUse(_ context.Context, kind, id string, expiry, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := "seen/" + kind + "/" + id
	if exp, ok := s.values[key]; ok && now.Before(exp) {
		return false, nil
	}
	s.values[key] = expiry
	return true, nil
}

func (s *Store) Allocate(_ context.Context, list string, size int, batch issuance.Batch) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries := s.status[list]
	if entries == nil {
		entries = map[int]*entry{}
		s.status[list] = entries
	}
	if len(entries) >= size {
		return 0, errors.New("memstore: status list is full")
	}
	for {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(size)))
		if err != nil {
			return 0, err
		}
		idx := int(n.Int64())
		if _, taken := entries[idx]; !taken {
			entries[idx] = &entry{batch: batch, revoked: batch.Reference != "" && s.revoked[batch.Reference]}
			return idx, nil
		}
	}
}

func (s *Store) Revoke(_ context.Context, list string, index int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.status[list][index]
	if !ok {
		return false, issuance.ErrNotFound
	}
	was := !e.revoked
	e.revoked = true
	return was, nil
}

func (s *Store) RevokeReference(_ context.Context, reference string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if reference == "" {
		return 0, nil
	}
	s.revoked[reference] = true
	n := 0
	for _, entries := range s.status {
		for _, e := range entries {
			if e.batch.Reference == reference && !e.revoked {
				e.revoked = true
				n++
			}
		}
	}
	return n, nil
}

func (s *Store) RevokeHandedOut(_ context.Context, batch issuance.Batch, reissue bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copies := s.handedOut(batch)
	if len(copies) > 0 && !reissue {
		return 0, issuance.ErrHandedOut
	}
	key := renewalKey{batch.Lineage, batch.Configuration}
	if r, ok := s.renewals[key]; ok {
		r.Request, r.Ended = "", true
		s.renewals[key] = r
	}
	s.updateLineage(batch, issuance.EndedDocuments)
	return s.revokeHandedOut(batch), nil
}

// updateLineage replaces the documents of every session of batch's lineage
// by update of them and batch's configuration; s.mu is held.
func (s *Store) updateLineage(batch issuance.Batch, update func([]issuance.Document, string) []issuance.Document) {
	if batch.Lineage == "" {
		return
	}
	for id, sess := range s.sessions {
		if id == batch.Lineage || sess.Lineage == batch.Lineage {
			sess.Documents = update(sess.Documents, batch.Configuration)
			s.sessions[id] = sess
		}
	}
}

// revokeHandedOut revokes the entries of the copies handed out for batch's
// lineage and configuration.
func (s *Store) revokeHandedOut(batch issuance.Batch) int {
	copies := s.handedOut(batch)
	for _, e := range copies {
		e.revoked = true
	}
	return len(copies)
}

// handedOut are the valid entries of the copies handed out for batch's
// lineage and configuration; s.mu is held.
func (s *Store) handedOut(batch issuance.Batch) []*entry {
	var out []*entry
	for _, entries := range s.status {
		for _, e := range entries {
			if batch.Lineage != "" && e.batch.Lineage == batch.Lineage && e.batch.Configuration == batch.Configuration && e.handedOut && !e.revoked {
				out = append(out, e)
			}
		}
	}
	return out
}

func (s *Store) HandedOut(_ context.Context, batch issuance.Batch) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.handedOut(batch)) > 0, nil
}

func (s *Store) ReferenceRevoked(_ context.Context, reference string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[reference], nil
}

func (s *Store) Revoked(_ context.Context, list string) ([]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []int
	for idx, e := range s.status[list] {
		if e.revoked {
			out = append(out, idx)
		}
	}
	sort.Ints(out)
	return out, nil
}

func (s *Store) CreateDisclosure(_ context.Context, d issuance.DisclosureSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.disclose[d.ID]; dup {
		return errors.New("memstore: duplicate disclosure session")
	}
	s.disclose[d.ID] = d
	return nil
}

func (s *Store) TakeDisclosure(_ context.Context, id string, now time.Time) (issuance.DisclosureSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.disclose[id]
	if !ok {
		return issuance.DisclosureSession{}, issuance.ErrNotFound
	}
	delete(s.disclose, id)
	if !now.Before(d.ExpiresAt) {
		return issuance.DisclosureSession{}, issuance.ErrNotFound
	}
	return d, nil
}

func (s *Store) PutPending(_ context.Context, p issuance.PendingAuthorization) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := p.Kind + " " + p.ID
	if _, dup := s.pending[key]; dup {
		return errors.New("memstore: duplicate pending authorization")
	}
	p.Payload = append([]byte(nil), p.Payload...)
	p.RealExpiresAt = realOr(p.RealExpiresAt, p.ExpiresAt)
	s.pending[key] = p
	return nil
}

func (s *Store) TakePending(_ context.Context, kind, id string, now time.Time) (issuance.PendingAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := kind + " " + id
	p, ok := s.pending[key]
	delete(s.pending, key)
	if !ok || !now.Before(p.ExpiresAt) {
		return issuance.PendingAuthorization{}, issuance.ErrNotFound
	}
	return p, nil
}

func (s *Store) Pending(_ context.Context, kind, id string, now time.Time) (issuance.PendingAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[kind+" "+id]
	if !ok || !now.Before(p.ExpiresAt) {
		return issuance.PendingAuthorization{}, issuance.ErrNotFound
	}
	return p, nil
}

func (s *Store) Session(_ context.Context, id string) (issuance.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return issuance.Session{}, issuance.ErrNotFound
	}
	return sess, nil
}

func (s *Store) LimitSession(_ context.Context, id string, configurations []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return issuance.ErrNotFound
	}
	sess.Documents = issuance.LimitDocuments(sess.Documents, configurations)
	s.sessions[id] = sess
	return nil
}

type renewalKey struct{ lineage, configuration string }

func (s *Store) SaveRenewal(_ context.Context, r issuance.Renewal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := renewalKey{r.Lineage, r.Configuration}
	if _, dup := s.renewals[key]; dup {
		return errors.New("memstore: duplicate renewal")
	}
	r.RealExpiresAt = realOr(r.RealExpiresAt, r.ExpiresAt)
	s.renewals[key] = r
	return nil
}

func (s *Store) Renewals(_ context.Context, lineage string, now time.Time) ([]issuance.Renewal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []issuance.Renewal
	for key, r := range s.renewals {
		if key.lineage == lineage && !r.Ended && now.Before(r.ExpiresAt) {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b issuance.Renewal) int { return strings.Compare(a.Configuration, b.Configuration) })
	return out, nil
}

func (s *Store) Renewal(_ context.Context, lineage, configuration string) (issuance.Renewal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.renewals[renewalKey{lineage, configuration}]
	if !ok {
		return issuance.Renewal{}, issuance.ErrNotFound
	}
	return r, nil
}

// realOr is the real expiry of a record: realExpires, or expires when it
// has none.
func realOr(realExpires, expires time.Time) time.Time {
	if realExpires.IsZero() {
		return expires
	}
	return realExpires
}
