package issuance

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"gbo-demo/oid4vc-kit/oid4vci"
)

// Re-issuance. A credential whose data the issuer does not have, after a
// refresh or while the source was away, is issued from a new answer of the
// source. What the issuer keeps for that is the source request it made
// before, sealed: never the data. For the lifetime of the refresh token it
// is a Renewal, one per credential configuration.
//
// What the source answers decides about the copies the wallet has already:
//
//	data          new copies, and the earlier ones are revoked
//	no data       no new copies, the earlier ones are revoked, and the
//	              renewal has ended
//	refused       no new copies; the earlier ones stay valid
//	unavailable   deferred (deferred.go); the earlier ones stay valid

// sealRequest encrypts a source request with AES-GCM under the provider's
// sealing key. It opens only for the same lineage and credential
// configuration, so one that is stored with another issuance is no use, and
// only while that configuration has the same format and type: a refresh token
// gives no other credential than the citizen got.
func sealRequest(prov *provider, lineage string, c CredentialConfiguration, req SourceRequest) (string, error) {
	plain, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	gcm, err := sealingCipher(prov)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plain, sealedFor(prov, lineage, c))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func unsealRequest(prov *provider, lineage string, c CredentialConfiguration, sealed string) (SourceRequest, error) {
	gcm, err := sealingCipher(prov)
	if err != nil {
		return SourceRequest{}, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < gcm.NonceSize() {
		return SourceRequest{}, errors.New("the sealed source request is malformed")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], sealedFor(prov, lineage, c))
	if err != nil {
		return SourceRequest{}, errors.New("the sealed source request does not open")
	}
	var req SourceRequest
	// Numbers stay as the offer caller sent them.
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	return req, dec.Decode(&req)
}

// sealingCipher derives the provider's sealing key from its request
// encryption key, which every replica has. With another request encryption
// key, what was sealed before no longer opens.
func sealingCipher(prov *provider) (cipher.AEAD, error) {
	if prov.RequestEncryptionKey == nil {
		return nil, errors.New("the provider has no request encryption key to derive a sealing key from")
	}
	key, err := hkdf.Key(sha256.New, prov.RequestEncryptionKey.D.Bytes(), nil, "gbo source request v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealedFor is the associated data of a sealed request. JSON keeps the
// parts apart.
func sealedFor(prov *provider, lineage string, c CredentialConfiguration) []byte {
	b, _ := json.Marshal([]string{prov.Name, lineage, c.ID, c.format(), c.attestationType()})
	return b
}

// current completes i with what is true now: other requests of the wallet
// went on since its session or its deferred transaction started. With a
// refresh token the renewal has the source request, and it is gone when the
// refresh token has expired or the source has told that it has no data.
// Copies the wallet has got meanwhile make this a re-issuance.
func (s *Service) current(ctx context.Context, i issuing, now time.Time) (issuing, error) {
	r, err := s.sessions.Renewal(ctx, i.session.lineage(), i.c.ID)
	if errors.Is(err, ErrNotFound) {
		return i, nil
	}
	if err != nil {
		return issuing{}, err
	}
	i.renewable = true
	i.doc.Request, i.reissue = r.Request, i.reissue || r.HandedOut
	if r.Ended || !s.timers(now).Before(r.ExpiresAt) || !now.Before(r.RealExpiresAt) {
		i.doc.Request = ""
	}
	return i, nil
}

// noLongerIssued refuses a credential of which the source request is gone.
func noLongerIssued() error {
	return refuse(oid4vci.ErrCredentialRequestDenied, "this credential can no longer be issued; ask for a new offer")
}

// fromSource completes the document of i with a new answer of the source:
// its claims and a validity from now. It returns ErrSourceUnavailable when
// the source did not answer, and a refusal when it answered without data to
// issue.
func (s *Service) fromSource(ctx context.Context, i issuing, now time.Time) (Document, error) {
	denied := func(description string) (Document, error) {
		return Document{}, refuse(oid4vci.ErrCredentialRequestDenied, description)
	}
	if i.doc.Request == "" {
		return Document{}, noLongerIssued()
	}
	req, err := unsealRequest(i.prov, i.session.lineage(), i.c, i.doc.Request)
	if err != nil {
		return denied(err.Error() + "; ask for a new offer")
	}
	req.Reissue = i.reissue
	fetched, err := s.source.Fetch(ctx, i.c.ID, req)
	switch {
	case errors.Is(err, ErrNoData) || (err == nil && len(fetched) == 0):
		revoked, err := s.status.RevokeHandedOut(ctx, i.session.batch("", i.doc), i.reissue)
		if errors.Is(err, ErrHandedOut) {
			// Copies were handed out while the source was asked as for a
			// first issuance: its answer is not about those. Ask again.
			return Document{}, errors.Join(ErrSourceUnavailable, err)
		}
		if err != nil {
			return Document{}, err
		}
		s.recordRevoked(ctx, i, revoked, RevokedNoData)
		return denied("the source has no data for this person")
	case errors.Is(err, ErrRefused):
		return denied("the source refused the request")
	case errors.Is(err, ErrBadSourceData):
		// An answer that cannot be read is no answer.
		return Document{}, errors.Join(ErrSourceUnavailable, err)
	case err != nil:
		return Document{}, err
	}
	source, err := s.oneDocument(i.p, i.c, fetched)
	if err != nil {
		return Document{}, err
	}
	doc := i.doc
	doc.Claims = source.Attributes
	doc.NotBefore, doc.Expires, doc.WithoutStatus = validity(now, s.validityOf(i.c), i.session.Reference)
	return doc, nil
}

// oneDocument is the one document of c's type and format in what the
// source answered, checked against c. The credential identifier was handed
// out before the source answered, so further documents have no identifier
// the wallet knows: more than one is refused, not cut short, before any is
// checked. Data that cannot be issued is a refusal too, not a server error.
func (s *Service) oneDocument(p Profile, c CredentialConfiguration, fetched []SourceDocument) (SourceDocument, error) {
	matching, err := s.matchingDocuments(p, c, fetched)
	if err == nil && len(matching) > 1 {
		return SourceDocument{}, refuse(oid4vci.ErrCredentialRequestDenied, "the source answered with more than one document; one can be issued")
	}
	if err == nil {
		err = s.checkSourceDocument(p, c, matching[0])
	}
	if errors.Is(err, ErrBadSourceData) {
		return SourceDocument{}, refuse(oid4vci.ErrCredentialRequestDenied, "the source answered with data that cannot be issued")
	}
	if err != nil {
		return SourceDocument{}, err
	}
	return matching[0], nil
}

// IssuedDocuments returns docs without the data of the document that was
// issued: neither its claims nor its source request are needed again. For
// the stores.
func IssuedDocuments(docs []Document, credentialID string) []Document {
	out := make([]Document, len(docs))
	for i, d := range docs {
		if d.CredentialID == credentialID {
			d.Claims, d.Request = nil, ""
		}
		out[i] = d
	}
	return out
}

// Superseded reports whether the claims a batch was issued from are no
// longer those of the document. For the stores.
func Superseded(docs []Document, credentialID string, batch Batch) bool {
	return batch.FromOffer && slices.ContainsFunc(docs, func(d Document) bool { return d.CredentialID == credentialID && d.Claims == nil })
}

// SupersededDocuments returns docs without the claims of the credentials of
// a configuration: a later answer of the source was issued, so for one of
// them the source has to be asked again. For the stores.
func SupersededDocuments(docs []Document, configurationID string) []Document {
	return updated(docs, configurationID, func(d *Document) { d.Claims, d.Reissue = nil, true })
}

// RenewableDocuments returns docs without the source request of the
// credentials of a configuration: their Renewal has it. For the stores.
func RenewableDocuments(docs []Document, configurationID string) []Document {
	return updated(docs, configurationID, func(d *Document) { d.Request = "" })
}

// EndedDocuments returns docs without the claims and the source request of
// the credentials of a configuration: they can no longer be issued. For the
// stores.
func EndedDocuments(docs []Document, configurationID string) []Document {
	return updated(docs, configurationID, func(d *Document) { d.Claims, d.Request = nil, "" })
}

func updated(docs []Document, configurationID string, update func(*Document)) []Document {
	out := slices.Clone(docs)
	for i := range out {
		if out[i].ConfigurationID == configurationID {
			update(&out[i])
		}
	}
	return out
}
