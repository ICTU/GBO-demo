package issuance

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/oid4vc-kit/dpop"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/statuslist"
)

// Deferred issuance (OpenID4VCI 1.0 section 9; cases V1-V5). When the
// source is away at a credential request for a document without claims, the
// answer is a transaction_id, and the deferred credential request asks the
// source again. The transaction holds what that takes, for at most
// DeferralTTL: then it is purged and unknown.

// DeferralInterval is how long a wallet waits between deferred requests.
const DeferralInterval = 5 * time.Second

// pendingDeferral is the kind of a deferred transaction, until it ends.
const pendingDeferral = "deferral"

// deferral is a deferred transaction: the credential it will issue and the
// keys it binds to. It belongs to a lineage and not to one session: the
// wallet may go on with it after a refresh.
type deferral struct {
	Lineage         string            `json:"lineage"`
	ConfigurationID string            `json:"configuration_id"`
	Keys            []json.RawMessage `json:"keys"`
	// Request is the source request, sealed, of an issuance without a
	// refresh token. Otherwise the renewal has it, and it goes with that:
	// it is not kept twice (sourceRequest).
	Request string `json:"request,omitempty"`
	// Reissue is that of issuing, when the transaction started.
	Reissue bool `json:"reissue"`
	// WIA and KAs: the wallet provider's status of the Wallet Instance and
	// of each key's key storage as checked at the credential request, for
	// a PID's validity and its checks once the source answers.
	WIA *statuslist.Maintained   `json:"wia_status,omitempty"`
	KAs []*statuslist.Maintained `json:"ka_statuses,omitempty"`
}

// deferCredential answers a credential request whose source is away, under
// the reservation of batch: it starts a deferred transaction. The credential
// itself is then done with, so a wallet that asks for it again is refused.
func (s *Service) deferCredential(ctx context.Context, i issuing, batch Batch, now time.Time) (CredentialResult, error) {
	d := deferral{Lineage: batch.Lineage, ConfigurationID: i.c.ID, Reissue: i.reissue, WIA: i.wia, KAs: i.kas}
	if _, err := s.sessions.Renewal(ctx, d.Lineage, d.ConfigurationID); errors.Is(err, ErrNotFound) {
		d.Request = i.doc.Request
	} else if err != nil {
		return CredentialResult{}, err
	}
	for _, k := range i.keys {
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
	if err := s.putPending(ctx, pendingDeferral, txID, d, now.Add(s.cfg.DeferralTTL)); err != nil {
		return CredentialResult{}, err
	}
	// Nothing is replaced: no copies are handed out yet.
	if completed, _, err := s.sessions.CompleteIssue(ctx, i.session.ID, i.doc.CredentialID, batch, false); err != nil {
		return CredentialResult{}, err
	} else if !completed {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidCredentialRequest, "another request for this credential came before this one")
	}
	return deferredResult(i.encrypter, txID)
}

// sourceRequest is the sealed source request of a deferred transaction, or
// empty when nothing can be issued for it any more: its refresh token has
// expired, or the source has told since that it has no data.
func (s *Service) sourceRequest(ctx context.Context, d deferral, now time.Time) (string, error) {
	r, err := s.sessions.Renewal(ctx, d.Lineage, d.ConfigurationID)
	switch {
	case errors.Is(err, ErrNotFound):
		return d.Request, nil
	case err != nil:
		return "", err
	case r.Ended || !s.timers(now).Before(r.ExpiresAt) || !now.Before(r.RealExpiresAt):
		return "", nil
	}
	return r.Request, nil
}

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

// takeDeferral takes the deferred transaction of session's lineage, with
// keep to put it back for a later request. A transaction of another lineage
// is unknown. One whose offer reference was revoked while the source was away ends with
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
	if d.Lineage != session.lineage() {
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
// ends with credential_request_denied (V5), as it does when the source
// refuses a re-issuance. Data: the credential. The outcome goes to the
// session's timeline, as for Credential.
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
	if p.Kind != KindEUDI {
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
	// What was true when the transaction started may have changed since:
	// other requests of the wallet went on. Copies it got meanwhile make
	// this a re-issuance.
	request, err := s.sourceRequest(ctx, d, now)
	if err != nil {
		return CredentialResult{}, errors.Join(err, keep())
	}
	if request == "" {
		return CredentialResult{}, refuse(oid4vci.ErrCredentialRequestDenied, "this credential can no longer be issued; ask for a new offer")
	}
	handedOut, err := s.status.HandedOut(ctx, Batch{Lineage: d.Lineage, Configuration: d.ConfigurationID})
	if err != nil {
		return CredentialResult{}, errors.Join(err, keep())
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
	c, ok := s.configs[d.ConfigurationID]
	if !ok || !c.offeredOn(p) {
		return CredentialResult{}, refuse(oid4vci.ErrCredentialRequestDenied, "the credential configuration is no longer offered")
	}
	// The transaction is reserved under a credential identifier of its own:
	// the one the wallet asked for was done with when it was deferred.
	doc := Document{CredentialID: "deferred " + hash(req.TransactionID), ConfigurationID: c.ID, Request: request}
	out, err := s.issueOnce(ctx, issuing{prov: prov, p: p, c: c, session: session, doc: doc, reissue: d.Reissue || handedOut, deferred: true,
		walletProvider: token.WalletProvider, keys: keys, encrypter: encrypter, wia: d.WIA, kas: d.KAs, ev: ev}, now)
	var refusal *Error
	switch {
	case errors.Is(err, ErrSourceUnavailable):
		if err := keep(); err != nil {
			return CredentialResult{}, err
		}
		return deferredResult(encrypter, req.TransactionID)
	case err != nil && !errors.As(err, &refusal):
		// Nothing was issued: the wallet may ask again with the same
		// transaction_id.
		return CredentialResult{}, errors.Join(err, keep())
	}
	return out, err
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
