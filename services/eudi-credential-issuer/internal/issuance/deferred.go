package issuance

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/oid4vc-kit/dpop"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/statuslist"
)

// Deferred issuance (OpenID4VCI 1.0 section 9; cases V1-V5). When
// the source is unavailable after a citizen logged in, the wallet gets its
// code anyway; the credential request answers with a transaction_id, and the
// deferred credential request asks the source again with the BSN from the
// login. That BSN is kept sealed, apart from the session, for at most
// DeferralTTL; then it is purged and the transaction is unknown.

// DeferralInterval is how long a wallet waits between deferred requests.
const DeferralInterval = 5 * time.Second

const (
	// pendingSubject holds the sealed BSN of a pending document until its
	// credential request; pendingDeferral a transaction until it ends.
	pendingSubject  = "subject"
	pendingDeferral = "deferral"
	// kindDeferred marks a pending credential as deferred, once.
	kindDeferred = "deferred"
)

// deferral is a deferred transaction: the credential it will issue, the
// keys it binds to, and the sealed BSN to ask the source with.
type deferral struct {
	SessionID       string            `json:"session_id"`
	CredentialID    string            `json:"credential_id"`
	ConfigurationID string            `json:"configuration_id"`
	Offer           string            `json:"offer"`
	Keys            []json.RawMessage `json:"keys"`
	Subject         string            `json:"subject"`
	// WIA and KAs: the wallet provider's status of the Wallet Instance and
	// of each key's key storage as checked at the credential request, for
	// a PID's validity and its checks once the source answers.
	WIA *statuslist.Maintained   `json:"wia_status,omitempty"`
	KAs []*statuslist.Maintained `json:"ka_statuses,omitempty"`
}

// createPendingSession stores a session for offer o whose source has not
// answered: one document without claims per configuration, and the sealed
// BSN apart, once per document, so each credential request can start its own
// deferral. It returns the code.
func (s *Service) createPendingSession(ctx context.Context, t Target, p Profile, o DisclosureOffer, binding *CodeBinding, bsn, reference string) (string, error) {
	prov := s.providers[t.Provider]
	now := s.now()
	sealed, err := sealSubject(prov, bsn)
	if err != nil {
		return "", err
	}
	sess := Session{Provider: t.Provider, Profile: p.Name, Reference: reference, ExpiresAt: s.timers(now).Add(CodeLifetime), RealExpiresAt: now.Add(CodeLifetime), Binding: binding, Pending: &PendingSource{Offer: o.Key, Until: now.Add(s.cfg.DeferralTTL)}}
	for _, id := range o.ConfigurationIDs {
		credentialID, err := randomToken()
		if err != nil {
			return "", err
		}
		c := s.configs[id]
		sess.Documents = append(sess.Documents, Document{CredentialID: credentialID, ConfigurationID: id,
			Format: c.format(), AttestationType: c.attestationType(), Subject: c.subject()})
	}
	code, err := randomToken()
	if err != nil {
		return "", err
	}
	if sess.ID, err = randomToken(); err != nil {
		return "", err
	}
	sess.CodeHash = hash(code)
	if err := s.sessions.CreateSession(ctx, sess); err != nil {
		return "", err
	}
	for _, d := range sess.Documents {
		if err := s.putPending(ctx, pendingSubject, subjectID(sess.ID, d.CredentialID), sealed, now.Add(s.cfg.DeferralTTL)); err != nil {
			return "", err
		}
	}
	return code, nil
}

// deferCredential answers the credential request for a document whose source
// has not answered: it starts the deferred transaction, once per credential.
func (s *Service) deferCredential(ctx context.Context, prov *provider, session Session, doc Document, keys []jose.JSONWebKey,
	encrypter jose.Encrypter, now time.Time, wia *statuslist.Maintained, kas []*statuslist.Maintained) (CredentialResult, error) {
	if ok, err := s.onetime.FirstUse(ctx, kindDeferred, session.ID+"/"+doc.CredentialID, now.Add(s.cfg.DeferralTTL), now); err != nil {
		return CredentialResult{}, err
	} else if !ok {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidCredentialRequest, "this credential is deferred already")
	}
	var sealed string
	subject, err := s.sessions.TakePending(ctx, pendingSubject, hash(subjectID(session.ID, doc.CredentialID)), now)
	if errors.Is(err, ErrNotFound) {
		return CredentialResult{}, refuse(oid4vci.ErrCredentialRequestDenied, "the deferral has expired")
	}
	if err != nil {
		return CredentialResult{}, err
	}
	if err := json.Unmarshal(subject.Payload, &sealed); err != nil {
		return CredentialResult{}, err
	}
	d := deferral{SessionID: session.ID, CredentialID: doc.CredentialID, ConfigurationID: doc.ConfigurationID, Offer: session.Pending.Offer, Subject: sealed,
		WIA: wia, KAs: kas}
	for _, k := range keys {
		raw, err := k.MarshalJSON()
		if err != nil {
			return CredentialResult{}, err
		}
		d.Keys = append(d.Keys, raw)
	}
	txID, err := randomToken()
	if err != nil {
		return CredentialResult{}, err
	}
	// The BSN is kept no longer than the deferral began with.
	if err := s.putPending(ctx, pendingDeferral, txID, d, subject.ExpiresAt); err != nil {
		return CredentialResult{}, err
	}
	return deferredResult(encrypter, txID)
}

// subjectID names the sealed BSN of one pending document.
func subjectID(sessionID, credentialID string) string { return sessionID + "/" + credentialID }

func deferredResult(encrypter jose.Encrypter, txID string) (CredentialResult, error) {
	resp := oid4vci.CredentialResponse{TransactionID: txID, Interval: int64(DeferralInterval.Seconds())}
	out := CredentialResult{Response: resp, Deferred: true}
	if encrypter != nil {
		enc, err := encryptResult(encrypter, resp)
		if err != nil {
			return CredentialResult{}, err
		}
		enc.Deferred = true
		return enc, nil
	}
	return out, nil
}

// DeferredCall is a deferred credential request with its authorization.
type DeferredCall struct {
	Target           Target
	Authorization    string
	DPoP             []string
	Request          oid4vci.DeferredRequest
	Encrypted        bool
	EncryptedRequest string
}

// keepTimeout bounds putting a deferred transaction back.
const keepTimeout = 5 * time.Second

// takeDeferral takes the deferred transaction of session, with keep to put
// it back for a later request. A transaction of another session is unknown.
// One whose offer reference was revoked while the source was away ends with
// credential_request_denied: nothing more is issued for it, and the source
// is not asked.
func (s *Service) takeDeferral(ctx context.Context, session Session, transactionID string, now time.Time) (deferral, func() error, error) {
	unknown := refuse(oid4vci.ErrInvalidTransactionID, "the transaction_id is unknown, finished or expired")
	pending, err := s.sessions.TakePending(ctx, pendingDeferral, hash(transactionID), now)
	if errors.Is(err, ErrNotFound) {
		return deferral{}, nil, unknown
	}
	if err != nil {
		return deferral{}, nil, err
	}
	// Putting the transaction back must outlive the request: a wallet that
	// drops the connection while the issuer waits on a list or the source
	// would otherwise lose its transaction.
	keep := func() error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keepTimeout)
		defer cancel()
		return s.sessions.PutPending(ctx, pending)
	}
	var d deferral
	if err := json.Unmarshal(pending.Payload, &d); err != nil {
		return deferral{}, nil, err
	}
	if d.SessionID != session.ID {
		return deferral{}, nil, errors.Join(unknown, keep())
	}
	if revoked, err := s.referenceRevoked(ctx, session); err != nil {
		return deferral{}, nil, errors.Join(err, keep())
	} else if revoked {
		return deferral{}, nil, refuse(oid4vci.ErrCredentialRequestDenied, "the offer has been revoked")
	}
	return d, keep, nil
}

// Deferred handles a deferred credential request: it asks the source again.
// Unavailable: 202 with the same transaction_id. No data: the transaction
// ends with credential_request_denied (V5). Data: the credential. The
// outcome goes to the session's timeline, as for Credential.
func (s *Service) Deferred(ctx context.Context, call DeferredCall) (CredentialResult, error) {
	var ev Event
	res, err := s.deferred(ctx, call, &ev)
	if ev.Session != "" {
		s.recordCredential(ctx, ev, res, err)
	}
	return res, err
}

// deferred is Deferred; it fills ev with what the request turns out to be.
func (s *Service) deferred(ctx context.Context, call DeferredCall, ev *Event) (CredentialResult, error) {
	prov, p, err := s.resolve(call.Target)
	if err != nil {
		return CredentialResult{}, err
	}
	if !s.offersLogin(call.Target.Provider, p) {
		return CredentialResult{}, ErrUnknownProfile
	}
	now := s.now()
	token, session, err := s.authorize(ctx, call.Target, call.Authorization, "DPoP")
	if err != nil {
		return CredentialResult{}, err
	}
	*ev = Event{Provider: prov.Name, Profile: p.Name, Session: sessionLabel(session.ID)}
	if err := s.deferredDPoP(ctx, call, token.JKT, now); err != nil {
		return CredentialResult{}, err
	}
	req, encrypter, err := s.openDeferred(prov, call)
	if err != nil {
		return CredentialResult{}, err
	}
	if req.TransactionID == "" {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidCredentialRequest, "transaction_id is required")
	}
	d, keep, err := s.takeDeferral(ctx, session, req.TransactionID, now)
	if err != nil {
		return CredentialResult{}, err
	}
	keys := make([]jose.JSONWebKey, len(d.Keys))
	for i, raw := range d.Keys {
		if err := keys[i].UnmarshalJSON(raw); err != nil {
			return CredentialResult{}, errors.Join(err, keep())
		}
	}
	// The batch size was checked at the credential request; the copies are
	// the keys the wallet gave then.
	ev.Configuration, ev.KeysOffered = d.ConfigurationID, len(keys)
	for _, k := range keys {
		ev.KeyFingerprints = append(ev.KeyFingerprints, KeyFingerprint(k))
	}
	// The wallet provider may have revoked the Wallet Instance or the key
	// storage while the issuance waited: read their status again before the
	// source is asked. A list that cannot be read is one more wait.
	switch err := s.recheckWallet(ctx, p, d, ev); {
	case hasCode(err, ErrTemporarilyUnavailable):
		ev.Error, ev.ErrorDescription = ErrTemporarilyUnavailable, err.(*Error).Description
		if err := keep(); err != nil {
			return CredentialResult{}, err
		}
		return deferredResult(encrypter, req.TransactionID)
	case err != nil:
		return CredentialResult{}, err
	}
	bsn, err := openSubject(prov, d.Subject)
	if err != nil {
		return CredentialResult{}, err
	}
	o, ok := s.loginOffers[call.Target.Provider+"/"+d.Offer]
	pending, okd := findDocument(session, d.CredentialID)
	if !ok || !okd {
		return CredentialResult{}, refuse(oid4vci.ErrCredentialRequestDenied, "the offer is no longer configured")
	}
	c, err := s.documentConfiguration(prov, p, pending)
	if err != nil {
		return CredentialResult{}, refuse(oid4vci.ErrCredentialRequestDenied, "the offer is no longer configured")
	}
	fetched, err := s.source.FetchLogin(ctx, d.ConfigurationID, bsn, o.Parameters)
	switch {
	case errors.Is(err, ErrSourceUnavailable):
		if err := keep(); err != nil {
			return CredentialResult{}, err
		}
		return deferredResult(encrypter, req.TransactionID)
	case errors.Is(err, ErrNoData) || (err == nil && len(fetched) == 0):
		return CredentialResult{}, refuse(oid4vci.ErrCredentialRequestDenied, "the source has no data for this person")
	case err != nil:
		return CredentialResult{}, errors.Join(err, keep())
	}
	source, err := s.deferredDocument(p, c, fetched)
	if err != nil {
		return CredentialResult{}, err
	}
	notBefore, expires, withoutStatus := validity(now, s.validityOf(c), session.Reference)
	// The statuses were read at the credential request; a PID still ends
	// before the wallet provider stops keeping them (LC_GEN-3), and is
	// checked again like any other.
	var by string
	if notBefore, expires, by, err = s.copyValidity(prov, c, notBefore, expires, d.WIA, earliest(d.KAs), now); err != nil {
		return CredentialResult{}, err
	}
	ev.ExpiresCappedBy = by
	doc := Document{CredentialID: d.CredentialID, ConfigurationID: d.ConfigurationID, Claims: source.Attributes,
		NotBefore: notBefore, Expires: expires, WithoutStatus: withoutStatus,
		Format: c.format(), AttestationType: c.attestationType(), Subject: c.subject()}
	ev.NotBefore, ev.ExpiresAt = &notBefore, &expires
	out, err := s.issueOnce(ctx, prov, p, c, session, doc, token.WalletProvider, keys, encrypter, now, d.WIA, d.KAs)
	var refusal *Error
	if err != nil && !errors.As(err, &refusal) {
		// Nothing was issued (issueOnce releases what it reserved): the
		// wallet may ask again with the same transaction_id.
		return CredentialResult{}, errors.Join(err, keep())
	}
	if err != nil {
		return CredentialResult{}, err
	}
	// The session now holds the claims, so a refresh re-issues them.
	return out, s.sessions.CompleteDocument(ctx, session.ID, doc)
}

// CompleteDocuments returns docs with the document of doc's credential id
// replaced by doc, or ErrNotFound. For the stores.
func CompleteDocuments(docs []Document, doc Document) ([]Document, error) {
	out := make([]Document, len(docs))
	found := false
	for i, d := range docs {
		if d.CredentialID == doc.CredentialID {
			d, found = doc, true
		}
		out[i] = d
	}
	if !found {
		return nil, ErrNotFound
	}
	return out, nil
}

// AllComplete tells whether every document has its claims.
func AllComplete(docs []Document) bool {
	for _, d := range docs {
		if d.Claims == nil {
			return false
		}
	}
	return true
}

// openDeferred returns the deferred request, decrypted when the wallet
// encrypted it, and the encrypter for an encrypted response (section 9.1).
func (s *Service) openDeferred(prov *provider, call DeferredCall) (oid4vci.DeferredRequest, jose.Encrypter, error) {
	req := call.Request
	if call.Encrypted {
		body, err := oid4vci.DecryptRequest(call.EncryptedRequest, []oid4vci.RequestKey{prov.requestKey})
		if err != nil {
			return req, nil, refuse(oid4vci.ErrInvalidCredentialRequest, err.Error())
		}
		req = oid4vci.DeferredRequest{}
		if err := json.Unmarshal(body, &req); err != nil {
			return req, nil, refuse(oid4vci.ErrInvalidCredentialRequest, "the decrypted request is not a JSON deferred request")
		}
	}
	if req.ResponseEncryption == nil {
		return req, nil, nil
	}
	if !call.Encrypted {
		return req, nil, refuse(oid4vci.ErrInvalidEncryptionParameters, "an encrypted response must be asked for in an encrypted request")
	}
	e, err := oid4vci.NewResponseEncrypter(*req.ResponseEncryption)
	if err != nil {
		return req, nil, refuse(oid4vci.ErrInvalidEncryptionParameters, err.Error())
	}
	return req, e, nil
}

// subjectKey is the provider's key to seal a BSN with, derived from its
// request encryption key, which every replica has.
func subjectKey(prov *provider) ([]byte, error) {
	if prov.RequestEncryptionKey == nil {
		return nil, errors.New("the provider has no request encryption key to derive a sealing key from")
	}
	return hkdf.Key(sha256.New, prov.RequestEncryptionKey.D.Bytes(), nil, "gbo deferred subject v1", 32)
}

// sealSubject encrypts bsn with AES-GCM under the provider's sealing key.
func sealSubject(prov *provider, bsn string) (string, error) {
	key, err := subjectKey(prov)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(bsn), []byte(prov.Name))), nil
}

func openSubject(prov *provider, sealed string) (string, error) {
	key, err := subjectKey(prov)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("the sealed subject is too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(prov.Name))
	if err != nil {
		return "", errors.New("the sealed subject does not open")
	}
	return string(plain), nil
}

// deferredDPoP verifies the DPoP proof of a deferred credential request,
// once, and that it is the key the access token is bound to.
func (s *Service) deferredDPoP(ctx context.Context, call DeferredCall, jkt string, now time.Time) error {
	accessToken := strings.TrimSpace(call.Authorization[len("DPoP"):])
	proof, err := dpop.Verify(call.DPoP, dpop.Expected{Method: "POST", URL: s.Identifier(call.Target) + "/deferred_credential", AccessToken: accessToken}, now)
	if err != nil {
		return refuse(oid4vci.ErrInvalidDPoPProof, err.Error())
	}
	if proof.JKT != jkt {
		return refuse(oid4vci.ErrInvalidDPoPProof, "the DPoP key is not the key the access token is bound to")
	}
	if ok, err := s.onetime.FirstUse(ctx, kindDPoP, proof.JTI, proof.IAT.Add(dpop.Window), now); err != nil {
		return err
	} else if !ok {
		return refuse(oid4vci.ErrInvalidDPoPProof, "the DPoP proof has been used before")
	}
	return nil
}

// recheckWallet reads the status of the deferral's Wallet Instance and key
// storage again, and notes it in ev. A revoked one ends the transaction
// with credential_request_denied; one that cannot be read is a
// temporarily_unavailable refusal for the caller to wait on.
func (s *Service) recheckWallet(ctx context.Context, p Profile, d deferral, ev *Event) error {
	if !s.checksWallets() {
		return nil
	}
	if d.WIA != nil {
		ev.WIAStatusRef = statusRef(d.WIA)
		revoked, err := s.cfg.WalletStatus.Revoked(ctx, d.WIA.Reference, p.statusAnchors(false))
		switch {
		case err != nil:
			return refuse(ErrTemporarilyUnavailable, "the status of the wallet instance cannot be read: "+err.Error())
		case revoked:
			ev.WIAStatus = WalletStatusRevoked
			return refuse(oid4vci.ErrCredentialRequestDenied, "the wallet instance has been revoked while the issuance waited")
		}
		ev.WIAStatus = WalletStatusValid
	}
	err := s.checkKAs(ctx, p, d.KAs)
	noteKAs(ev, true, d.KAs, err)
	if errors.Is(err, errKeyStorageRevoked) {
		return refuse(oid4vci.ErrCredentialRequestDenied, "the key storage of the key attestation has been revoked while the issuance waited")
	}
	return err
}

// deferredDocument is the one document of c's type and format in what the
// source answered, checked against c. A deferred credential is one
// document: its credential identifier was handed out before the source
// answered, so further documents have no identifier the wallet knows.
// More than one is refused, not cut short, before any is checked. As the
// transaction is used up, data that cannot be issued is a refusal too, not
// a server error.
func (s *Service) deferredDocument(p Profile, c CredentialConfiguration, fetched []SourceDocument) (SourceDocument, error) {
	matching, err := s.matchingDocuments(p, c, fetched)
	if err == nil && len(matching) > 1 {
		return SourceDocument{}, refuse(oid4vci.ErrCredentialRequestDenied, "the source answered with more than one document; a deferred credential is one document")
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
