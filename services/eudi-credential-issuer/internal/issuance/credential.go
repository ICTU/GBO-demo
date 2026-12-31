package issuance

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/oid4vc-kit/dpop"
	"gbo-demo/oid4vc-kit/keyattest"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/sdjwtvc"
	"gbo-demo/oid4vc-kit/statuslist"
)

// Nonce returns a fresh c_nonce (section 7); it is accepted once.
func (s *Service) Nonce(ctx context.Context, t Target) (string, error) {
	if _, _, err := s.resolve(t); err != nil {
		return "", err
	}
	n, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := s.onetime.Put(ctx, scoped(kindNonce, s.Identifier(t)), n, s.now().Add(s.cfg.NonceTTL)); err != nil {
		return "", err
	}
	return n, nil
}

// CredentialCall is a credential request with its authorization.
type CredentialCall struct {
	Target Target
	// Authorization is the Authorization header: "DPoP <access token>".
	Authorization string
	DPoP          []string
	Request       oid4vci.CredentialRequest
	// Encrypted tells that the wallet sent the request as a JWE
	// (application/jwt, section 10), held in EncryptedRequest; Request is
	// then ignored.
	Encrypted        bool
	EncryptedRequest string
}

// CredentialResult is a credential response: Encrypted holds it as a JWE
// when the wallet asked for an encrypted response, Response otherwise.
type CredentialResult struct {
	Response  oid4vci.CredentialResponse
	Encrypted string
	// Deferred tells that the response defers the issuance: HTTP 202.
	Deferred bool
}

// Credential issues the credentials of one credential identifier, one per
// holder key, in the order of the keys (section 8). The keys come from the
// proofs, from the key attestation they carry, as HAIP and ARF
// ISSU_30 require.
func (s *Service) Credential(ctx context.Context, call CredentialCall) (CredentialResult, error) {
	var ev Event
	res, err := s.credential(ctx, call, &ev)
	// A request without a session of this issuer is nobody's to show.
	if ev.Session != "" {
		s.recordCredential(ctx, ev, res, err)
	}
	return res, err
}

// credential is Credential; it fills ev with what the request turns out to
// be, as far as it gets.
func (s *Service) credential(ctx context.Context, call CredentialCall, ev *Event) (CredentialResult, error) {
	prov, p, err := s.resolve(call.Target)
	if err != nil {
		return CredentialResult{}, err
	}
	now := s.now()
	id := s.Identifier(call.Target)

	token, session, err := s.authorize(ctx, call.Target, call.Authorization, "DPoP")
	if session.ID != "" {
		// Also for an expired token: its refusal belongs to its session.
		*ev = Event{Provider: prov.Name, Profile: p.Name, Session: sessionLabel(session.ID)}
	}
	if err != nil {
		return CredentialResult{}, err
	}
	accessToken := strings.TrimSpace(call.Authorization[len("DPoP"):])
	proof, err := dpop.Verify(call.DPoP, dpop.Expected{Method: "POST", URL: id + "/credential", AccessToken: accessToken}, now)
	if err != nil {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidDPoPProof, err.Error())
	}
	if proof.JKT != token.JKT {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidDPoPProof, "the DPoP key is not the key the access token is bound to")
	}
	if ok, err := s.onetime.FirstUse(ctx, kindDPoP, proof.JTI, proof.IAT.Add(dpop.Window), now); err != nil {
		return CredentialResult{}, err
	} else if !ok {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidDPoPProof, "the DPoP proof has been used before")
	}

	req, encrypter, err := s.openRequest(prov, call)
	if err != nil {
		return CredentialResult{}, err
	}
	if req.CredentialConfigurationID != "" || req.CredentialIdentifier == "" {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidCredentialRequest, "ask for a credential_identifier from the token response")
	}
	doc, ok := findDocument(session, req.CredentialIdentifier)
	if !ok {
		return CredentialResult{}, refuse(oid4vci.ErrUnknownCredentialID, "unknown credential_identifier")
	}
	if revoked, err := s.referenceRevoked(ctx, session); err != nil {
		return CredentialResult{}, err
	} else if revoked {
		return CredentialResult{}, refuse(oid4vci.ErrCredentialRequestDenied, "the offer has been revoked")
	}
	// A credential is not issued once its validity has passed: between the
	// token and the credential request, or after a refresh.
	if !doc.Expires.IsZero() && !now.Before(doc.Expires) {
		return CredentialResult{}, refuse(oid4vci.ErrCredentialRequestDenied, "the credential's validity has passed; ask for a new offer")
	}
	c, err := s.documentConfiguration(prov, p, doc)
	if err != nil {
		return CredentialResult{}, err
	}
	ev.Configuration = c.ID
	ev.BatchSize, ev.BatchSizeFrom = s.batchSize(prov, p, c, token.WalletProvider)
	keys, kas, proofType, err := s.holderKeys(ctx, p, token.WalletProvider, id, req.Proofs, ev.BatchSize)
	ev.ProofType, ev.KeysOffered = proofType, len(keys)
	for _, k := range keys {
		ev.KeyFingerprints = append(ev.KeyFingerprints, KeyFingerprint(k))
	}
	noteKAs(ev, s.checksWallets(), kas, err)
	if err == nil && c.isMDoc() {
		err = checkMDocKeys(keys)
	}
	if err != nil {
		return CredentialResult{}, err
	}
	return s.issueOnce(ctx, issuing{prov: prov, p: p, c: c, session: session, doc: doc, reissue: doc.Reissue,
		walletProvider: token.WalletProvider, keys: keys, encrypter: encrypter, wia: token.WIAStatus, kas: kas, ev: ev}, now)
}

// noteKAs sets the key storage status of a credential request's event:
// valid when every key attestation was checked, missing when one had no
// status to check, revoked when the check refused the request, and none
// when the request was refused before or without the check deciding.
func noteKAs(ev *Event, checks bool, kas []*statuslist.Maintained, err error) {
	if !checks || len(kas) == 0 {
		return
	}
	status := ""
	switch {
	case err == nil:
		status = WalletStatusValid
	case errors.Is(err, errKeyStorageRevoked):
		status = WalletStatusRevoked
	}
	ev.KAStatus = status
	seen := map[statuslist.Reference]bool{}
	for _, st := range kas {
		if st == nil {
			if err == nil {
				ev.KAStatus = WalletStatusMissing
			}
			continue
		}
		if !seen[st.Reference] {
			seen[st.Reference] = true
			ev.KAStatusRefs = append(ev.KAStatusRefs, *statusRef(st))
		}
	}
}

// earliest is the key storage status kept for the shortest time.
func earliest(kas []*statuslist.Maintained) *statuslist.Maintained {
	var out *statuslist.Maintained
	for _, st := range kas {
		if st != nil && (out == nil || st.Until.Before(out.Until)) {
			out = st
		}
	}
	return out
}

// issuing is a credential request, direct or deferred, that has been
// checked: what to issue, for which keys and with which wallet statuses.
type issuing struct {
	prov    *provider
	p       Profile
	c       CredentialConfiguration
	session Session
	// doc is the document to issue; without claims the source is asked.
	doc Document
	// reissue tells that the wallet renews the credential.
	reissue bool
	// renewable tells that the wallet has, or had, a refresh token for the
	// credential (Service.current).
	renewable bool
	// deferred tells that this is a deferred transaction: when the source
	// is still away, the caller keeps it, and none is started.
	deferred       bool
	walletProvider string
	keys           []jose.JSONWebKey
	encrypter      jose.Encrypter
	// wia and kas are the status of the Wallet Instance and of each key's
	// key storage.
	wia *statuslist.Maintained
	kas []*statuslist.Maintained
	ev  *Event
}

// issueOnce issues the credentials of one document, once. The credential
// is reserved before the source is asked and before anything is allocated
// for it, so a repeated or concurrent request asks no source and uses up no
// status list entries. The reservation is released when issuing fails, and
// expires if the process dies in between.
func (s *Service) issueOnce(ctx context.Context, i issuing, now time.Time) (CredentialResult, error) {
	owner, err := randomToken()
	if err != nil {
		return CredentialResult{}, err
	}
	if reserved, err := s.sessions.ReserveIssue(ctx, i.session.ID, i.doc.CredentialID, owner, now, now.Add(issueReservation)); err != nil {
		return CredentialResult{}, err
	} else if !reserved {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidCredentialRequest, "this credential has been issued or deferred already, or is being issued")
	}
	out, err := s.issueReserved(ctx, i, owner, now)
	if err != nil {
		return CredentialResult{}, errors.Join(err, s.sessions.ReleaseIssue(ctx, i.session.ID, i.doc.CredentialID, owner))
	}
	return out, nil
}

// issueReserved issues the credentials of one document under the
// reservation of owner. The response carries a notification id on the eudi
// profile. When the source is away it defers the issuance.
func (s *Service) issueReserved(ctx context.Context, i issuing, owner string, now time.Time) (CredentialResult, error) {
	i, err := s.current(ctx, i, now)
	if err != nil {
		return CredentialResult{}, err
	}
	prov, c, session := i.prov, i.c, i.session
	batch := session.batch(owner, i.doc)
	doc := i.doc
	if doc.Claims == nil {
		doc, err = s.fromSource(ctx, i, now)
		if errors.Is(err, ErrSourceUnavailable) && !i.deferred {
			return s.deferCredential(ctx, i, batch, now)
		}
		if err != nil {
			return CredentialResult{}, err
		}
	}
	// A PID ends before the wallet provider stops keeping the status of its
	// Wallet Instance and key storage (LC_GEN-3).
	if doc.NotBefore, doc.Expires, i.ev.ExpiresCappedBy, err = s.copyValidity(prov, c, doc.NotBefore, doc.Expires, i.wia, earliest(i.kas), now); err != nil {
		return CredentialResult{}, err
	}
	i.ev.NotBefore, i.ev.ExpiresAt = &doc.NotBefore, &doc.Expires
	// The NL Wallet refuses a credential without a status reference.
	if i.p.nlWallet(i.walletProvider) {
		doc.WithoutStatus = false
	}
	var resp oid4vci.CredentialResponse
	var indices []int
	if c.isMDoc() {
		resp, indices, err = s.issueMDoc(ctx, prov, c, doc, batch, i.keys, now)
	} else {
		iss, claims := credentialContent(prov, s.Identifier(Target{Provider: session.Provider, Profile: session.Profile}), c, doc, i.p.Kind == KindNL)
		resp, indices, err = s.issue(ctx, prov, iss, claims, c, doc, batch, i.keys, now)
	}
	if err != nil {
		return CredentialResult{}, err
	}
	// The eudi profile tells the wallet where to notify (section 11); the
	// id is good for one notification about this configuration's copies.
	if i.p.Kind == KindEUDI {
		if resp.NotificationID, err = randomToken(); err != nil {
			return CredentialResult{}, err
		}
		if err := s.onetime.Put(ctx, notificationKind(session.ID, c.ID), resp.NotificationID, now.Add(s.cfg.TokenTTL)); err != nil {
			return CredentialResult{}, err
		}
	}
	out := CredentialResult{Response: resp}
	// The wallet's key was checked before issuing, so encrypting fails only
	// on an internal error; like a failed issue, that leaves the allocated
	// status entries unused.
	if i.encrypter != nil {
		if out, err = encryptResult(i.encrypter, resp); err != nil {
			return CredentialResult{}, err
		}
	}
	// A PID valid longer than 24 hours is checked again (LC_GEN-4). Kept
	// before the issue completes: when keeping them fails, the reservation
	// is released and the wallet can ask again. A completion that fails
	// after it leaves checks of entries no wallet got, which only revoke
	// those entries.
	if err := s.keepWalletChecks(ctx, prov, i.p, c, session, doc, indices, i.wia, i.kas, now); err != nil {
		return CredentialResult{}, err
	}
	// A credential that can be issued again replaces the copies the wallet
	// got before; those of one that cannot have no successor. A request that
	// took longer than its reservation may have lost it to another; then the
	// other issues, and this one returns nothing.
	completed, replaced, err := s.sessions.CompleteIssue(ctx, session.ID, doc.CredentialID, batch, i.renewable)
	if err != nil {
		return CredentialResult{}, err
	}
	if !completed {
		return CredentialResult{}, refuse(oid4vci.ErrInvalidCredentialRequest, "another request for this credential came before this one")
	}
	s.recordRevoked(ctx, i, replaced, RevokedReplaced)
	return out, nil
}

// keepWalletChecks keeps the copies of a PID valid longer than 24 hours
// to check again.
func (s *Service) keepWalletChecks(ctx context.Context, prov *provider, p Profile, c CredentialConfiguration, session Session, doc Document,
	indices []int, wia *statuslist.Maintained, kas []*statuslist.Maintained, now time.Time) error {
	if !s.checksWallets() || s.cfg.WalletChecks == nil || !pidChecked(c, doc) {
		return nil
	}
	checks := walletChecks(prov.Name, p, session, c, doc.Expires, statusKey(prov.Name, c.StatusList), indices, wia, kas, now)
	if len(checks) == 0 {
		return nil
	}
	return s.cfg.WalletChecks.AddWalletChecks(ctx, checks)
}

// openRequest returns the credential request of a call, decrypted when the
// wallet encrypted it, and the encrypter for the response when the wallet
// asked for an encrypted one.
func (s *Service) openRequest(prov *provider, call CredentialCall) (oid4vci.CredentialRequest, jose.Encrypter, error) {
	req := call.Request
	encrypted := call.Encrypted
	if encrypted {
		body, err := oid4vci.DecryptRequest(call.EncryptedRequest, []oid4vci.RequestKey{prov.requestKey})
		if err != nil {
			return req, nil, refuse(oid4vci.ErrInvalidCredentialRequest, err.Error())
		}
		req = oid4vci.CredentialRequest{}
		if err := json.Unmarshal(body, &req); err != nil {
			return req, nil, refuse(oid4vci.ErrInvalidCredentialRequest, "the decrypted request is not a JSON credential request")
		}
	}
	if req.ResponseEncryption == nil {
		return req, nil, nil
	}
	// Section 8.2: otherwise an attacker could substitute the key.
	if !encrypted {
		return req, nil, refuse(oid4vci.ErrInvalidEncryptionParameters, "an encrypted response must be asked for in an encrypted request")
	}
	e, err := oid4vci.NewResponseEncrypter(*req.ResponseEncryption)
	if err != nil {
		return req, nil, refuse(oid4vci.ErrInvalidEncryptionParameters, err.Error())
	}
	return req, e, nil
}

// encryptResult encrypts the credential response (section 10); errors are
// not encrypted.
func encryptResult(e jose.Encrypter, resp oid4vci.CredentialResponse) (CredentialResult, error) {
	body, err := json.Marshal(resp)
	if err != nil {
		return CredentialResult{}, err
	}
	jwe, err := oid4vci.EncryptResponse(e, body)
	if err != nil {
		return CredentialResult{}, err
	}
	return CredentialResult{Encrypted: jwe}, nil
}

// issueReservation is how long a credential stays reserved for the request
// that issues it.
const issueReservation = time.Minute

// credentialContent derives what a credential of doc carries besides vct,
// nbf and exp, for the NL Wallet's preview and for the signed credential
// alike: the attributes with the PID metadata, and iss. iss is the
// credential issuer identifier id when the issuer certificate names it as a
// SAN URI, and never on the nl profile: the NL Wallet reads iss as an attribute, which
// neither its preview nor the claim metadata has.
func credentialContent(prov *provider, id string, c CredentialConfiguration, doc Document, nl bool) (iss string, claims map[string]any) {
	if !nl && slices.ContainsFunc(prov.IssuerChain[0].URIs, func(u *url.URL) bool { return u.String() == id }) {
		iss = id
	}
	claims = doc.Claims
	if c.PIDMetadata != nil {
		claims = maps.Clone(doc.Claims)
		maps.Copy(claims, c.PIDMetadata.claims(doc.Expires))
	}
	return iss, claims
}

// issue signs one credential per holder key, each with its own status list
// entry unless the document goes without, with the iss and claims of
// credentialContent.
func (s *Service) issue(ctx context.Context, prov *provider, iss string, claims map[string]any, c CredentialConfiguration, doc Document, batch Batch, keys []jose.JSONWebKey, now time.Time) (oid4vci.CredentialResponse, []int, error) {
	// iat is rounded to the day, so the copies of a batch cannot be linked
	// by it (RFC 9901 section 10.1).
	issuedAt := now.UTC().Truncate(24 * time.Hour)
	out := oid4vci.CredentialResponse{}
	var indices []int
	for _, k := range keys {
		var status *sdjwtvc.StatusReference
		if !doc.WithoutStatus {
			idx, err := s.status.Allocate(ctx, statusKey(prov.Name, c.StatusList), s.cfg.StatusListSize, batch)
			if err != nil {
				return oid4vci.CredentialResponse{}, nil, err
			}
			indices = append(indices, idx)
			status = &sdjwtvc.StatusReference{Index: idx, URI: s.StatusListURI(prov.Name, c.StatusList)}
		}
		cred, err := prov.signer.Issue(sdjwtvc.Credential{
			VCT:       c.VCT,
			Issuer:    iss,
			IssuedAt:  issuedAt,
			NotBefore: doc.NotBefore,
			Expires:   doc.Expires,
			HolderKey: &k,
			Status:    status,
			Claims:    claims,
		})
		if err != nil {
			return oid4vci.CredentialResponse{}, nil, err
		}
		out.Credentials = append(out.Credentials, oid4vci.IssuedCredential{Credential: cred})
	}
	return out, indices, nil
}

// referenceRevoked reports whether the session's offer reference has been
// revoked: then nothing more is issued for it.
func (s *Service) referenceRevoked(ctx context.Context, session Session) (bool, error) {
	if session.Reference == "" {
		return false, nil
	}
	return s.status.ReferenceRevoked(ctx, session.Reference)
}

// authorize resolves the access token of an Authorization header with the
// given scheme to an unexpired token and its session of this profile. For
// a token of this profile that has expired, by the test clock or in real
// time, it returns the token and its session with the refusal, so the
// refusal can go in that session's timeline; the wallet gets the same
// answer as for an unknown token.
func (s *Service) authorize(ctx context.Context, t Target, header, scheme string) (AccessToken, Session, error) {
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], scheme) || strings.TrimSpace(parts[1]) == "" {
		return AccessToken{}, Session{}, refuse(oid4vci.ErrInvalidToken, "a "+scheme+" access token is required")
	}
	refused := refuse(oid4vci.ErrInvalidToken, "the access token is unknown or expired")
	token, session, err := s.sessions.Token(ctx, hash(strings.TrimSpace(parts[1])))
	switch {
	case errors.Is(err, ErrNotFound):
		return AccessToken{}, Session{}, refused
	case err != nil:
		return AccessToken{}, Session{}, err
	case session.Provider != t.Provider || session.Profile != t.Profile:
		return AccessToken{}, Session{}, refused
	}
	now := s.now()
	if !s.timers(now).Before(token.ExpiresAt) || !now.Before(token.RealExpiresAt) {
		return token, session, refused
	}
	return token, session, nil
}

// holderKeys verifies the key proofs and returns the keys to bind the
// credentials to, at most batchSize, the key storage status of each key's
// key attestation (nil without one), and the proof type. All proofs must
// carry the same c_nonce, which is used up. More keys than batchSize are
// refused, and returned with the refusal for the timeline. A key
// attestation whose key storage has been revoked is refused (TS3 section
// 2.4.3), with the statuses for the timeline.
func (s *Service) holderKeys(ctx context.Context, p Profile, walletProvider, id string, proofs *oid4vci.Proofs, batchSize int) (keys []jose.JSONWebKey, kas []*statuslist.Maintained, pt string, err error) {
	if proofs == nil || (len(proofs.JWT) == 0) == (len(proofs.Attestation) == 0) {
		return nil, nil, "", refuse(oid4vci.ErrInvalidProof, "proofs must contain jwt or attestation proofs")
	}
	now := s.now()
	storages := keyStorages{}
	var nonces []string
	if len(proofs.Attestation) > 0 {
		pt = ProofTypeAttestation
		keys, nonces, err = attestationProofKeys(p, walletProvider, proofs.Attestation, now, &storages)
	} else {
		keys, nonces, pt, err = jwtProofKeys(p, walletProvider, id, proofs.JWT, now, &storages)
	}
	if err != nil {
		return nil, nil, pt, err
	}
	if storages.conflict {
		return nil, nil, pt, refuse(oid4vci.ErrInvalidProof, "a key is attested twice with a different key storage status")
	}
	if keys, err = distinct(keys); err != nil {
		return nil, nil, pt, err
	}
	kas = storages.of(keys)
	// More keys than the batch size are refused rather than capped; which
	// of the two is an open question in the technical design.
	if len(keys) > batchSize {
		return keys, nil, pt, refuse(oid4vci.ErrInvalidProof, fmt.Sprintf("at most %d keys per request", batchSize))
	}
	// Before the nonce is used, so the wallet can try again when the
	// status could not be read.
	if err := s.checkKAs(ctx, p, kas); err != nil {
		return keys, kas, pt, err
	}
	for _, n := range nonces {
		// A proof without c_nonce is an invalid proof (section 8.3.1.2).
		if n == "" || n != nonces[0] {
			return nil, nil, pt, refuse(oid4vci.ErrInvalidProof, "every proof must carry the same c_nonce")
		}
	}
	if ok, err := s.onetime.Take(ctx, scoped(kindNonce, id), nonces[0], now); err != nil {
		return nil, nil, pt, err
	} else if !ok {
		return nil, nil, pt, refuse(oid4vci.ErrInvalidNonce, "the c_nonce is unknown, expired or used")
	}
	return keys, kas, pt, nil
}

// attestationProofKeys verifies one attestation proof (a key attestation)
// and returns its keys and nonce.
func attestationProofKeys(p Profile, walletProvider string, proofs []string, now time.Time, storages *keyStorages) ([]jose.JSONWebKey, []string, error) {
	if len(proofs) != 1 {
		return nil, nil, refuse(oid4vci.ErrInvalidProof, "exactly one attestation proof is expected")
	}
	ka, err := verifyKeyAttestation(p, walletProvider, proofs[0], now, false)
	if err != nil {
		return nil, nil, err
	}
	storages.add(ka)
	return ka.Keys, []string{ka.Nonce}, nil
}

// verifyKeyAttestation checks a key attestation for a wallet that
// walletProvider attested: signed by that provider, not by another one the
// profile trusts, and with the levels the profile requires.
func verifyKeyAttestation(p Profile, walletProvider, attestation string, now time.Time, requireExp bool) (keyattest.Verified, error) {
	ka, err := keyattest.Verify(attestation, p.KeyAttestationProviders, now, requireExp)
	if err != nil {
		return keyattest.Verified{}, refuse(oid4vci.ErrInvalidProof, err.Error())
	}
	if ka.Anchor != walletProvider {
		return keyattest.Verified{}, refuse(oid4vci.ErrInvalidProof, "the key attestation is from another wallet provider than the client attestation")
	}
	return ka, checkLevels(p, ka)
}

// jwtProofKeys verifies jwt proofs and returns their keys, nonces and the
// proof type: jwt, or jwt with key attestation when the keys are attested.
func jwtProofKeys(p Profile, walletProvider, id string, proofs []string, now time.Time, storages *keyStorages) ([]jose.JSONWebKey, []string, string, error) {
	pt := ProofTypeJWT
	var keys []jose.JSONWebKey
	var nonces []string
	for _, raw := range proofs {
		jp, err := oid4vci.VerifyJWTProof(raw, id, now)
		if err != nil {
			return nil, nil, pt, refuse(oid4vci.ErrInvalidProof, err.Error())
		}
		nonces = append(nonces, jp.Nonce)
		// HAIP and the ARF: the proof key must be attested, and every
		// attested key gets a credential.
		pt = ProofTypeJWTKeyAttestation
		if jp.KeyAttestation == "" {
			return nil, nil, pt, refuse(oid4vci.ErrInvalidProof, "a key attestation is required")
		}
		ka, err := verifyKeyAttestation(p, walletProvider, jp.KeyAttestation, now, true)
		if err != nil {
			return nil, nil, pt, err
		}
		if !containsKey(ka.Keys, jp.Key) {
			return nil, nil, pt, refuse(oid4vci.ErrInvalidProof, "the proof is not signed by an attested key")
		}
		if ka.Nonce != jp.Nonce {
			return nil, nil, pt, refuse(oid4vci.ErrInvalidProof, "the key attestation carries another nonce than the proof")
		}
		storages.add(ka)
		keys = append(keys, ka.Keys...)
	}
	return keys, nonces, pt, nil
}

// keyStorages is the key storage status of each attested key, by
// thumbprint. A key attested twice with a different status is a conflict:
// which of the two would decide its validity and its revocation?
type keyStorages struct {
	status   map[string]*statuslist.Maintained
	conflict bool
}

func (k *keyStorages) add(ka keyattest.Verified) {
	if k.status == nil {
		k.status = map[string]*statuslist.Maintained{}
	}
	for _, key := range ka.Keys {
		tp, err := thumbprint(key)
		if err != nil {
			continue
		}
		if prev, seen := k.status[tp]; seen && !sameMaintained(prev, ka.Status) {
			k.conflict = true
		}
		k.status[tp] = ka.Status
	}
}

// of returns the status of each key, in order.
func (k *keyStorages) of(keys []jose.JSONWebKey) []*statuslist.Maintained {
	out := make([]*statuslist.Maintained, len(keys))
	for i, key := range keys {
		tp, _ := thumbprint(key)
		out[i] = k.status[tp]
	}
	return out
}

func sameMaintained(a, b *statuslist.Maintained) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Reference == b.Reference && a.Until.Equal(b.Until)
}

// distinct removes repeated keys: a key attested in more than one key
// attestation of a request gets one credential.
func distinct(keys []jose.JSONWebKey) ([]jose.JSONWebKey, error) {
	seen := map[string]bool{}
	var out []jose.JSONWebKey
	for _, k := range keys {
		tp, err := thumbprint(k)
		if err != nil {
			return nil, refuse(oid4vci.ErrInvalidProof, "a proof key has no thumbprint")
		}
		if seen[tp] {
			continue
		}
		seen[tp] = true
		out = append(out, k)
	}
	return out, nil
}

// checkLevels requires the key attestation to assert at least one of the
// key storage and one of the user authentication levels of the profile
// (ARF ISSU_27d).
func checkLevels(p Profile, ka keyattest.Verified) error {
	if !anyOf(ka.KeyStorage, p.KeyStorage) || !anyOf(ka.UserAuthentication, p.UserAuthentication) {
		return refuse(oid4vci.ErrInvalidProof, "the key attestation does not assert the required key storage and user authentication levels")
	}
	return nil
}

func anyOf(have, want []string) bool {
	for _, h := range have {
		if slices.Contains(want, h) {
			return true
		}
	}
	return false
}

func containsKey(keys []jose.JSONWebKey, k jose.JSONWebKey) bool {
	want, err := thumbprint(k)
	if err != nil {
		return false
	}
	for _, c := range keys {
		if tp, err := thumbprint(c); err == nil && tp == want {
			return true
		}
	}
	return false
}

func thumbprint(k jose.JSONWebKey) (string, error) {
	tp, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

func findDocument(s Session, credentialID string) (Document, bool) {
	for _, d := range s.Documents {
		if d.CredentialID == credentialID {
			return d, true
		}
	}
	return Document{}, false
}

// documentConfiguration is the configuration doc is issued under on
// profile p. After a configuration change it may belong to another
// provider, which this provider then no longer offers, not be offered on
// p any more, or have another format or type than the claims were checked
// against, which would sign them unchecked.
func (s *Service) documentConfiguration(prov *provider, p Profile, doc Document) (CredentialConfiguration, error) {
	c, ok := s.configs[doc.ConfigurationID]
	if !ok || c.Provider != prov.Name || !c.offeredOn(p) {
		return CredentialConfiguration{}, refuse(oid4vci.ErrUnknownCredentialID, "the credential configuration is no longer offered")
	}
	if doc.format() != c.format() || (doc.AttestationType != "" && doc.AttestationType != c.attestationType()) {
		return CredentialConfiguration{}, refuse(oid4vci.ErrUnknownCredentialID, "the credential configuration has changed since the offer")
	}
	return c, nil
}
