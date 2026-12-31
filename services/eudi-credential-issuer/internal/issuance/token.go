package issuance

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"gbo-demo/oid4vc-kit/clientattest"
	"gbo-demo/oid4vc-kit/dpop"
	"gbo-demo/oid4vc-kit/oid4vci"
)

// Challenge returns a fresh attestation challenge for the client
// attestation PoP; it is accepted once, within the nonce lifetime.
func (s *Service) Challenge(ctx context.Context, t Target) (string, error) {
	if _, _, err := s.resolve(t); err != nil {
		return "", err
	}
	c, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := s.onetime.Put(ctx, scoped(kindChallenge, s.Identifier(t)), c, s.now().Add(s.cfg.NonceTTL)); err != nil {
		return "", err
	}
	return c, nil
}

// TokenRequest is a token request with the headers that authenticate it.
type TokenRequest struct {
	Target            Target
	GrantType         string
	PreAuthorizedCode string
	TxCode            string
	// Code, CodeVerifier and RedirectURI are the authorization code grant.
	Code         string
	CodeVerifier string
	RedirectURI  string
	// RefreshToken is the refresh token grant.
	RefreshToken string
	// ClientID is the client_id form parameter, if sent.
	ClientID string
	// AuthorizationDetails, if sent, limits the token for a code to the
	// credential configurations it names (section 6.1.1).
	AuthorizationDetails string
	// ClientAttestation and ClientAttestationPoP are the WIA headers.
	ClientAttestation    string
	ClientAttestationPoP string
	DPoP                 []string
}

// Token redeems a pre-authorized code, or an authorization code on a
// profile that offers the authorization code flow, for a DPoP-bound access
// token. The wallet must authenticate with a Wallet Instance Attestation of
// a provider trusted for this profile (HAIP 1.0 section 4.4). Client
// authentication and DPoP are checked before the code is used, so a failed
// request does not burn the code.
func (s *Service) Token(ctx context.Context, req TokenRequest) (oid4vci.TokenResponse, error) {
	_, p, err := s.resolve(req.Target)
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	code, err := s.grantCode(p, req)
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	now := s.now()
	id := s.Identifier(req.Target)
	att, err := s.authenticateWallet(ctx, req.Target, p, req.ClientAttestation, req.ClientAttestationPoP, req.ClientID, now)
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}

	proof, err := s.tokenDPoP(ctx, req.DPoP, id, now)
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	// The WIA's status, for a provider of a PID. A status that cannot be
	// read is refused before the code is used, so the wallet can try again;
	// a revoked Wallet Instance once the code names its session, so the
	// refusal goes in that session's timeline.
	wia, wiaRevoked, err := s.tokenWIA(ctx, req.Target.Provider, p, att)
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}

	if req.GrantType == oid4vci.GrantRefreshToken {
		return s.refresh(ctx, req, att, wia, wiaRevoked, proof.JKT, now)
	}
	// One reading of the test clock, so both see the same code.
	at := s.timers(now)
	limit, err := s.requestedLimit(ctx, req, p, code, att, proof.JKT, now, at)
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	session, err := s.sessions.RedeemCode(ctx, req.Target.Provider, p.Name, hash(code), txCodeHash(code, req.TxCode), at)
	switch {
	case errors.Is(err, ErrNotFound):
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidGrant, "the code is unknown, used or expired")
	case errors.Is(err, ErrTxCodeMissing):
		// OpenID4VCI 1.0 section 6.3: a malformed request, no failed attempt.
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidRequest, "the offer asks for a transaction code")
	case errors.Is(err, ErrTxCodeMismatch):
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidGrant, "the transaction code is wrong")
	case errors.Is(err, ErrTxCodeUnexpected):
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidRequest, "tx_code is not expected for this offer")
	}
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	if err := checkBinding(req, session.Binding, att, proof.JKT); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	if wiaRevoked != nil {
		s.recordTokenRefused(ctx, req, p, session.ID, att, wiaRevoked)
		return oid4vci.TokenResponse{}, wiaRevoked
	}
	if revoked, err := s.referenceRevoked(ctx, session); err != nil {
		return oid4vci.TokenResponse{}, err
	} else if revoked {
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidGrant, "the offer has been revoked")
	}
	// The code's expiry in real time; the store checked the test clock's.
	if !now.Before(session.RealExpiresAt) {
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidGrant, "the code is unknown, used or expired")
	}
	// The code is used up, so the session is this token's alone: limited to
	// the same configurations, so are its credential requests and refreshes.
	if limit != nil {
		session.Documents = LimitDocuments(session.Documents, limit)
		if err := s.sessions.LimitSession(ctx, session.ID, limit); err != nil {
			return oid4vci.TokenResponse{}, err
		}
	}
	if allExpired(session, now) {
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidGrant, "the credentials of the offer have expired; ask for a new offer")
	}

	resp, err := s.grant(ctx, req.Target, p, session, att, wia, proof.JKT, now, nil, "")
	if err == nil {
		s.recordToken(ctx, req, p, session.ID, "", att, wia, now)
	}
	return resp, err
}

// checkBinding checks that a code with binding b is redeemed with its own
// grant, and an authorization code only as its pushed request allows.
func checkBinding(req TokenRequest, b *CodeBinding, att clientattest.Verified, jkt string) error {
	switch {
	case req.GrantType == oid4vci.GrantPreAuthorizedCode && b != nil,
		req.GrantType == GrantAuthorizationCode && b == nil:
		return refuse(oid4vci.ErrInvalidGrant, "the code is unknown, used or expired")
	case b != nil && !sameWallet(b.ClientID, b.WalletProvider, att):
		return refuse(oid4vci.ErrInvalidGrant, "the code was issued to another client")
	case b != nil && b.RedirectURI != req.RedirectURI:
		return refuse(oid4vci.ErrInvalidGrant, "redirect_uri does not match the authorization request")
	case b != nil && !pkceMatches(b.CodeChallenge, req.CodeVerifier):
		return refuse(oid4vci.ErrInvalidGrant, "code_verifier does not match the code_challenge")
	case b != nil && b.DPoPJKT != "" && b.DPoPJKT != jkt:
		return refuse(oid4vci.ErrInvalidGrant, "the code is bound to another DPoP key")
	}
	return nil
}

// requestedLimit returns the credential configurations the wallet limits its
// token to with authorization_details (OpenID4VCI 1.0 section 6.1.1), or nil
// when it asks for everything the code is for. Details the code's session does
// not have, or whose credentials have expired, are refused before the code is
// used, so the wallet can try again.
func (s *Service) requestedLimit(ctx context.Context, req TokenRequest, p Profile, code string, att clientattest.Verified, jkt string, now, at time.Time) ([]string, error) {
	if req.AuthorizationDetails == "" {
		return nil, nil
	}
	ids, err := s.detailedConfigurations(req.AuthorizationDetails)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, refuse(oid4vci.ErrInvalidAuthorizationDetails, "authorization_details names no credential configuration")
	}
	session, err := s.sessions.UnusedCode(ctx, req.Target.Provider, p.Name, hash(code), at)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if err != nil || checkBinding(req, session.Binding, att, jkt) != nil {
		// Redeeming the code refuses it. Another wallet does not learn here
		// what the code is for.
		return ids, nil
	}
	granted := configurationIDs(session)
	for _, id := range ids {
		if !slices.Contains(granted, id) {
			return nil, refuse(oid4vci.ErrInvalidAuthorizationDetails, "authorization_details names a credential configuration the code is not for")
		}
	}
	session.Documents = LimitDocuments(session.Documents, ids)
	if allExpired(session, now) {
		return nil, refuse(oid4vci.ErrInvalidGrant, "the credentials asked for have expired")
	}
	return ids, nil
}

// LimitDocuments returns the documents of the credential configurations. For
// the stores.
func LimitDocuments(docs []Document, configurations []string) []Document {
	var out []Document
	for _, d := range docs {
		if slices.Contains(configurations, d.ConfigurationID) {
			out = append(out, d)
		}
	}
	return out
}

// tokenDPoP verifies the DPoP proof of a token request, once. htu is
// checked against the public URL: the issuer runs behind a proxy, so the
// request URL it sees is not the one the wallet used.
func (s *Service) tokenDPoP(ctx context.Context, proofs []string, id string, now time.Time) (dpop.Proof, error) {
	proof, err := dpop.Verify(proofs, dpop.Expected{Method: "POST", URL: id + "/token"}, now)
	if err != nil {
		return dpop.Proof{}, refuse(oid4vci.ErrInvalidDPoPProof, err.Error())
	}
	if ok, err := s.onetime.FirstUse(ctx, kindDPoP, proof.JTI, proof.IAT.Add(dpop.Window), now); err != nil {
		return dpop.Proof{}, err
	} else if !ok {
		return dpop.Proof{}, refuse(oid4vci.ErrInvalidDPoPProof, "the DPoP proof has been used before")
	}
	return proof, nil
}

// tokenWIA checks the WIA's status: its status, or the refusal of a
// revoked Wallet Instance apart from other errors.
func (s *Service) tokenWIA(ctx context.Context, provider string, p Profile, att clientattest.Verified) (string, error, error) {
	wia, err := s.checkWIA(ctx, provider, p, att)
	if hasCode(err, oid4vci.ErrInvalidClientAttestation) {
		return "", err, nil
	}
	return wia, nil, err
}

// hasCode reports whether err is a refusal with code.
func hasCode(err error, code string) bool {
	var pe *Error
	return errors.As(err, &pe) && pe.Code == code
}

// recordToken records a token issued in session; previous is the session a
// refresh continues, if it is another. wia is the WIA's status as checked.
func (s *Service) recordToken(ctx context.Context, req TokenRequest, p Profile, session, previous string, att clientattest.Verified, wia string, now time.Time) {
	expires := s.timers(now).Add(s.cfg.TokenTTL)
	e := Event{Kind: EventTokenIssued, Provider: req.Target.Provider, Profile: p.Name, Session: sessionLabel(session),
		GrantType: req.GrantType, WalletProvider: att.Anchor, TokenExpiresAt: &expires, WIAStatus: wia}
	if wia == WalletStatusValid {
		e.WIAStatusRef = statusRef(att.Status)
	}
	if previous != "" {
		e.PreviousSession = sessionLabel(previous)
	}
	s.record(ctx, e)
}

// recordTokenRefused records a token request of session refused for the
// WIA's status.
func (s *Service) recordTokenRefused(ctx context.Context, req TokenRequest, p Profile, session string, att clientattest.Verified, refusal error) {
	var pe *Error
	errors.As(refusal, &pe)
	s.record(ctx, Event{Kind: EventTokenRefused, Provider: req.Target.Provider, Profile: p.Name, Session: sessionLabel(session),
		GrantType: req.GrantType, WalletProvider: att.Anchor, Error: pe.Code, ErrorDescription: pe.Description,
		WIAStatus: WalletStatusRevoked, WIAStatusRef: statusRef(att.Status)})
}

// grantCode checks the parameters of the request's grant on profile p and
// returns the code it redeems: the pre-authorized or authorization code, or
// none for a refresh token.
func (s *Service) grantCode(p Profile, req TokenRequest) (string, error) {
	switch req.GrantType {
	case oid4vci.GrantPreAuthorizedCode:
		if req.PreAuthorizedCode == "" {
			return "", refuse(oid4vci.ErrInvalidRequest, "pre-authorized_code is required")
		}
		return req.PreAuthorizedCode, nil
	case GrantAuthorizationCode:
		if !s.offersLogin(req.Target.Provider, p) {
			return "", refuse(oid4vci.ErrUnsupportedGrantType, "only the pre-authorized code grant is supported")
		}
		if req.Code == "" || req.TxCode != "" {
			return "", refuse(oid4vci.ErrInvalidRequest, "code is required and tx_code is not expected")
		}
		return req.Code, nil
	case oid4vci.GrantRefreshToken:
		if p.Kind != KindEUDI {
			return "", refuse(oid4vci.ErrUnsupportedGrantType, "refresh tokens are not offered on this profile")
		}
		if req.RefreshToken == "" || req.TxCode != "" {
			return "", refuse(oid4vci.ErrInvalidRequest, "refresh_token is required and tx_code is not expected")
		}
		return "", nil
	default:
		return "", refuse(oid4vci.ErrUnsupportedGrantType, "only the pre-authorized code, authorization code and refresh token grants are supported")
	}
}

// sameWallet reports whether att is of the wallet a grant was given to: the
// same client_id from the same wallet provider. A grant that names no provider,
// from before the issuer kept it, is of no wallet.
func sameWallet(clientID, provider string, att clientattest.Verified) bool {
	return clientID == att.ClientID && provider != "" && provider == att.Anchor
}

// refreshGrant is what the issuer keeps of a refresh token: the session whose
// claims it re-issues, the wallet it was issued to and its DPoP key.
type refreshGrant struct {
	SessionID string `json:"session_id"`
	Provider  string `json:"provider"`
	Profile   string `json:"profile"`
	ClientID  string `json:"client_id"`
	// WalletProvider names the anchor set that accepted the wallet's WIA.
	WalletProvider string `json:"wallet_provider,omitempty"`
	JKT            string `json:"jkt"`
}

// PendingRefresh is the kind of pending authorization that holds a refresh
// token.
const PendingRefresh = "refresh"

const pendingRefresh = PendingRefresh

// ExpiredRefreshKept is how long the issuer keeps a refresh token after it
// expired: a wallet that uses it then is refused in the timeline of its
// session, not as an unknown token. It holds no claims.
const ExpiredRefreshKept = 24 * time.Hour

// grant issues an access token for session, and on the eudi profile a
// refresh token if every configuration of the session has refresh on; the
// session's claims are then kept until the refresh token expires. A refresh
// passes its refresh token and its expiry: it is not rotated (FAPI 2.0
// section 5.3.2.1), so it keeps the lifetime it was issued with.
func (s *Service) grant(ctx context.Context, t Target, p Profile, session Session, att clientattest.Verified, wia string, jkt string, now time.Time, refreshing *PendingAuthorization, refreshToken string) (oid4vci.TokenResponse, error) {
	token, err := randomToken()
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	at := s.timers(now)
	saved := AccessToken{
		Hash: hash(token), SessionID: session.ID, JKT: jkt, ClientID: att.ClientID,
		WalletProvider: att.Anchor, ExpiresAt: at.Add(s.cfg.TokenTTL), RealExpiresAt: now.Add(s.cfg.TokenTTL),
	}
	if wia == WalletStatusValid {
		saved.WIAStatus = att.Status
	}
	if err := s.sessions.SaveToken(ctx, saved); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	resp := oid4vci.TokenResponse{
		AccessToken:          token,
		TokenType:            "DPoP",
		ExpiresIn:            int64(s.cfg.TokenTTL.Seconds()),
		AuthorizationDetails: authorizationDetails(session),
	}
	if p.Kind != KindEUDI {
		return resp, nil
	}
	if refreshing != nil {
		resp.RefreshToken = refreshToken
		return resp, s.sessions.ExtendSession(ctx, session.ID, refreshing.ExpiresAt, refreshing.RealExpiresAt)
	}
	r := s.refreshOf(configurationIDs(session))
	if !r.Enabled {
		return resp, nil
	}
	if resp.RefreshToken, err = randomToken(); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	until, realUntil := at.Add(r.Lifetime), now.Add(r.Lifetime)
	if err := s.putPendingUntil(ctx, pendingRefresh, resp.RefreshToken, refreshGrant{
		SessionID: session.ID, Provider: t.Provider, Profile: p.Name, ClientID: att.ClientID, WalletProvider: att.Anchor, JKT: jkt,
	}, until, realUntil); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	if err := s.sessions.ExtendSession(ctx, session.ID, until, realUntil); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	return resp, nil
}

// refresh redeems a refresh token: until it expires, by the wallet and DPoP
// key it was issued to, for an offer not revoked. The new session holds the
// claims of the first issuance under new credential identifiers (R2): the
// source is not asked again.
func (s *Service) refresh(ctx context.Context, req TokenRequest, att clientattest.Verified, wia string, wiaRevoked error, jkt string, now time.Time) (oid4vci.TokenResponse, error) {
	_, p, err := s.resolve(req.Target)
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	at := s.timers(now)
	rec, err := s.sessions.Pending(ctx, pendingRefresh, hash(req.RefreshToken), at.Add(-ExpiredRefreshKept))
	if errors.Is(err, ErrNotFound) {
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidGrant, "the refresh token is unknown or expired")
	}
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	var g refreshGrant
	if err := json.Unmarshal(rec.Payload, &g); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	// From here the refresh token names its session, so a refusal goes to
	// that session's timeline.
	refused := func(description string) (oid4vci.TokenResponse, error) {
		// The session's provider and profile, from the grant: the request
		// may have come in at another issuer identifier.
		s.record(ctx, Event{Kind: EventTokenRefused, Provider: g.Provider, Profile: g.Profile, Session: sessionLabel(g.SessionID),
			GrantType: req.GrantType, WalletProvider: att.Anchor, Error: oid4vci.ErrInvalidGrant, ErrorDescription: description})
		return oid4vci.TokenResponse{}, refuse(oid4vci.ErrInvalidGrant, description)
	}
	switch {
	case g.Provider != req.Target.Provider || g.Profile != p.Name:
		return refused("the refresh token is unknown or expired")
	case wiaRevoked != nil:
		s.recordTokenRefused(ctx, req, p, g.SessionID, att, wiaRevoked)
		return oid4vci.TokenResponse{}, wiaRevoked
	case !at.Before(rec.ExpiresAt) || !now.Before(rec.RealExpiresAt):
		return refused("the refresh token has expired")
	case !sameWallet(g.ClientID, g.WalletProvider, att):
		return refused("the refresh token was issued to another wallet")
	case g.JKT != jkt:
		return refused("the refresh token is bound to another DPoP key")
	}
	old, err := s.sessions.Session(ctx, g.SessionID)
	if errors.Is(err, ErrNotFound) {
		return refused("the refresh token is unknown or expired")
	}
	if err != nil {
		return oid4vci.TokenResponse{}, err
	}
	if revoked, err := s.referenceRevoked(ctx, old); err != nil {
		return oid4vci.TokenResponse{}, err
	} else if revoked {
		return refused("the offer has been revoked")
	}
	// A session whose source has not answered yet has no claims to re-issue.
	// Its refresh gives a new access token for the same session, so the
	// wallet can go on with its deferred transactions after the first token
	// expired; after the deferral the BSN is gone and there is nothing left.
	if old.Pending != nil {
		if !old.Pending.Until.IsZero() && !now.Before(old.Pending.Until) {
			return refused("the deferral has expired")
		}
		resp, err := s.grant(ctx, req.Target, p, old, att, wia, jkt, now, &rec, req.RefreshToken)
		if err == nil {
			s.recordToken(ctx, req, p, old.ID, "", att, wia, now)
		}
		return resp, err
	}
	// A session of its own: the credentials of the first issuance stay
	// issued, these are new, with the validity in force now (H1, H2). Its
	// code is random and handed to nobody.
	next := Session{Provider: old.Provider, Profile: old.Profile, Reference: old.Reference, Lineage: old.lineage(), ExpiresAt: rec.ExpiresAt, RealExpiresAt: rec.RealExpiresAt}
	var code string
	if next.ID, err = randomToken(); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	if code, err = randomToken(); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	next.CodeHash = hash(code)
	for _, d := range old.Documents {
		if d.CredentialID, err = randomToken(); err != nil {
			return oid4vci.TokenResponse{}, err
		}
		if c, ok := s.configs[d.ConfigurationID]; ok {
			d.NotBefore, d.Expires, d.WithoutStatus = validity(now, s.validityOf(c), old.Reference)
		}
		next.Documents = append(next.Documents, d)
	}
	if err := s.sessions.CreateSession(ctx, next); err != nil {
		return oid4vci.TokenResponse{}, err
	}
	resp, err := s.grant(ctx, req.Target, p, next, att, wia, jkt, now, &rec, req.RefreshToken)
	if err == nil {
		s.recordToken(ctx, req, p, next.ID, old.ID, att, wia, now)
	}
	return resp, err
}

// authenticateWallet checks the Wallet Instance Attestation and its PoP,
// with a fresh attestation challenge, for the token and PAR endpoints.
// clientID, when sent, must be the attested one.
func (s *Service) authenticateWallet(ctx context.Context, t Target, p Profile, attestation, pop, clientID string, now time.Time) (clientattest.Verified, error) {
	id := s.Identifier(t)
	if attestation == "" || pop == "" {
		return clientattest.Verified{}, refuse(oid4vci.ErrInvalidClientAttestation, "client attestation and PoP are required")
	}
	att, err := clientattest.Verify(attestation, pop, p.WalletProviders, id, now)
	if errors.Is(err, clientattest.ErrExpired) {
		return clientattest.Verified{}, refuse(oid4vci.ErrUseFreshAttestation, err.Error())
	}
	if err != nil {
		return clientattest.Verified{}, refuse(oid4vci.ErrInvalidClientAttestation, err.Error())
	}
	if clientID != "" && clientID != att.ClientID {
		return clientattest.Verified{}, refuse(oid4vci.ErrInvalidClientAttestation, "client_id does not match the client attestation")
	}
	// Without a valid challenge the client gets a fresh one with
	// use_attestation_challenge (draft-ietf-oauth-attestation-based-client-auth
	// -07 section 6.2, -12 section 6.1).
	if att.Challenge == "" {
		return clientattest.Verified{}, s.useChallenge(ctx, t, "the attestation PoP must carry a challenge")
	}
	if ok, err := s.onetime.Take(ctx, scoped(kindChallenge, id), att.Challenge, now); err != nil {
		return clientattest.Verified{}, err
	} else if !ok {
		return clientattest.Verified{}, s.useChallenge(ctx, t, "the attestation challenge is unknown, expired or used")
	}
	if ok, err := s.onetime.FirstUse(ctx, kindPoP, att.PoPID, att.PoPExpiry, now); err != nil {
		return clientattest.Verified{}, err
	} else if !ok {
		return clientattest.Verified{}, refuse(oid4vci.ErrInvalidClientAttestation, "the attestation PoP has been used before")
	}
	return att, nil
}

// useChallenge returns the use_attestation_challenge refusal with a fresh
// challenge.
func (s *Service) useChallenge(ctx context.Context, t Target, description string) error {
	c, err := s.Challenge(ctx, t)
	if err != nil {
		return err
	}
	return &Error{Code: oid4vci.ErrUseAttestationChallenge, Description: description, Challenge: c}
}

// authorizationDetails lists, per credential configuration, the
// credential identifiers the wallet may ask for.
func authorizationDetails(s Session) []oid4vci.AuthorizationDetail {
	var out []oid4vci.AuthorizationDetail
	index := map[string]int{}
	for _, d := range s.Documents {
		i, ok := index[d.ConfigurationID]
		if !ok {
			i = len(out)
			index[d.ConfigurationID] = i
			out = append(out, oid4vci.AuthorizationDetail{
				Type: oid4vci.AuthorizationDetailsType, CredentialConfigurationID: d.ConfigurationID,
			})
		}
		out[i].CredentialIdentifiers = append(out[i].CredentialIdentifiers, d.CredentialID)
	}
	return out
}

// configurationIDs lists the credential configurations of a session, each
// once.
// allExpired reports whether every credential of the session is past its
// exp, so there is nothing left to issue. The validity is fixed when the
// offer is made, so the NL preview equals the credential; a short one can
// pass before the wallet redeems the offer. A credential still waiting for
// its source has no validity yet.
func allExpired(s Session, now time.Time) bool {
	if len(s.Documents) == 0 {
		return false
	}
	for _, d := range s.Documents {
		if d.Expires.IsZero() || now.Before(d.Expires) {
			return false
		}
	}
	return true
}

func configurationIDs(s Session) []string {
	var out []string
	seen := map[string]bool{}
	for _, d := range s.Documents {
		if !seen[d.ConfigurationID] {
			seen[d.ConfigurationID] = true
			out = append(out, d.ConfigurationID)
		}
	}
	return out
}
