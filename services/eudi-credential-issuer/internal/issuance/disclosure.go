package issuance

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/sdjwtvc"
)

// Disclosure-based issuance: the wallet discloses who it belongs to
// (OpenID4VP 1.0), the BSN from a citizen's PID or the EUID from a company's
// EBWOID. The issuer fetches the documents for that subject from the source
// and answers with a redirect_uri that carries a pre-authorized
// Credential Offer, which the wallet then redeems as usual.

// PIDType is the type of the PID the issuer asks for: the NL PID, which
// the NL Wallet holds and the test PID copies.
const PIDType = "urn:eudi:pid:nl:1"

// pidQueryID is the id of the DCQL credential query for the PID.
const pidQueryID = "pid"

// pidQuery asks for the BSN of the PID, and nothing else, of an issuer the
// profile's trusted authorities name, if it names any.
func pidQuery(p Profile) oid4vp.Query {
	q := oid4vp.CredentialQuery{
		ID: pidQueryID, Format: sdjwtvc.Type,
		Meta:   oid4vp.Meta{VCTValues: []string{PIDType}},
		Claims: []oid4vp.ClaimQuery{{Path: []string{"bsn"}}},
	}
	if len(p.PIDTrustedAuthorities) > 0 {
		q.TrustedAuthorities = []oid4vp.TrustedAuthority{{Type: oid4vp.TrustedAuthorityAKI, Values: p.PIDTrustedAuthorities}}
	}
	return oid4vp.Query{Credentials: []oid4vp.CredentialQuery{q}}
}

// EBWOIDType is the type of the European Business Wallet Owner
// Identification Data, as the WE BUILD rulebook (rb-ebwoid) names it: the
// company's EUID in id and its name in name.
const EBWOIDType = "uri:eu.ebw.oid.1"

// ebwoidQueryID is the id of the DCQL credential query for the EBWOID.
const ebwoidQueryID = "ebwoid"

// ebwoidQuery asks for the EUID and the name of the company.
func ebwoidQuery() oid4vp.Query {
	return oid4vp.Query{Credentials: []oid4vp.CredentialQuery{{
		ID: ebwoidQueryID, Format: sdjwtvc.Type,
		Meta:   oid4vp.Meta{VCTValues: []string{EBWOIDType}},
		Claims: []oid4vp.ClaimQuery{{Path: []string{"id"}}, {Path: []string{"name"}}},
	}}}
}

// dutchEUID is the EUID of a company in the Dutch business register, with its
// KvK number: the sources behind this issuer know no others.
var dutchEUID = regexp.MustCompile(`^NLNHR\.[0-9]{8}$`)

// subjectQuery is what the wallet is asked to disclose for o.
func subjectQuery(p Profile, o DisclosureOffer) oid4vp.Query {
	if o.Subject == SubjectOrganisation {
		return ebwoidQuery()
	}
	return pidQuery(p)
}

// disclosureOffer returns the offer of t's provider with key, if t's profile
// has it: the NL Wallet belongs to a citizen, so the nl profile has no offer
// for an organisation.
func (s *Service) disclosureOffer(p Profile, provider, key string) (DisclosureOffer, bool) {
	o, ok := s.disclosureOffers[provider+"/"+key]
	return o, ok && (p.Kind != KindNL || o.Subject != SubjectOrganisation)
}

// ErrUnknownOffer means no disclosure offer has the key.
var ErrUnknownOffer = errors.New("unknown disclosure offer")

// DisclosureResponsePath is the path below an issuer identifier where the
// wallet posts its response; the session id follows it.
const DisclosureResponsePath = "/vp/response/"

// DisclosureRequest starts a disclosure session for the offer and returns
// the signed request object the wallet fetches from request_uri. Each
// fetch starts a new session.
func (s *Service) DisclosureRequest(ctx context.Context, t Target, offerKey string) (string, error) {
	prov, p, err := s.resolve(t)
	if err != nil {
		return "", err
	}
	o, ok := s.disclosureOffer(p, t.Provider, offerKey)
	if !ok || prov.requestSigner == nil {
		return "", ErrUnknownOffer
	}
	if _, err := s.subjectVerifier(ctx, o); err != nil {
		return "", err
	}
	key, err := oid4vp.NewResponseKey()
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key.Key)
	if err != nil {
		return "", err
	}
	var id, nonce, state string
	for _, v := range []*string{&id, &nonce, &state} {
		if *v, err = randomToken(); err != nil {
			return "", err
		}
	}
	now := s.now()
	expires := now.Add(s.cfg.DisclosureTTL)
	if err := s.sessions.CreateDisclosure(ctx, DisclosureSession{
		ID: id, Provider: t.Provider, Profile: p.Name, Offer: o.Key, Nonce: nonce, State: state,
		ResponseKeyID: key.KeyID, ResponseKey: der, ExpiresAt: expires,
	}); err != nil {
		return "", err
	}
	// The NL Wallet base64url-decodes the WRPRC in verifier_info; the EUDI
	// wallets read the JWT as is.
	encoding := oid4vp.RegistrationJWT
	if p.Kind == KindNL {
		encoding = oid4vp.RegistrationBase64URL
	}
	return prov.requestSigner.Sign(oid4vp.Request{
		Session: oid4vp.Session{
			ClientID: prov.requestSigner.ClientID(), Nonce: nonce, State: state, Query: subjectQuery(p, o), Key: key,
		},
		ResponseURI:             s.Identifier(t) + DisclosureResponsePath + id,
		RegistrationCertificate: string(prov.VerifierRegistrationCertificate),
		Encoding:                encoding,
		IssuedAt:                now,
		Expires:                 expires,
	})
}

// DisclosureForm is what a wallet posts to the response_uri: the
// encrypted response, or an error when the user declined or the wallet
// failed (OpenID4VP 1.0 section 8.5).
type DisclosureForm struct {
	Response string
	Error    string
	State    string
}

// DisclosureResponse ends the session and handles the wallet's answer. For
// a verified PID or EBWOID it fetches the documents for its subject and
// returns the redirect_uri: the Credential Offer, or on a KindEUDI profile the page
// whose button opens it (OfferPage). A wallet error ends the session
// without one: the redirect_uri is empty and the error nil.
//
// Refusals: an unknown, expired or used session and a response the
// verifier refuses are invalid_request; a source without data is
// ErrNoData; an unreachable source or PID status list and unusable source
// data are server errors.
func (s *Service) DisclosureResponse(ctx context.Context, t Target, sessionID string, f DisclosureForm) (string, error) {
	prov, p, err := s.resolve(t)
	if err != nil {
		return "", err
	}
	now := s.now()
	d, err := s.sessions.TakeDisclosure(ctx, sessionID, now)
	if errors.Is(err, ErrNotFound) || (err == nil && (d.Provider != t.Provider || d.Profile != p.Name)) {
		return "", refuse(oid4vci.ErrInvalidRequest, "unknown, expired or used session")
	}
	if err != nil {
		return "", err
	}
	// The session may come from a replica with another configuration.
	o, ok := s.disclosureOffer(p, d.Provider, d.Offer)
	if !ok || prov.requestSigner == nil {
		return "", fmt.Errorf("disclosure offer %q of the session is not configured here", d.Offer)
	}
	if f.Error != "" {
		// The wallet echoes state with its error (OpenID4VP 1.0 section
		// 8.5); the session has ended either way.
		if f.State != d.State {
			return "", refuse(oid4vci.ErrInvalidRequest, "the error does not carry the session's state")
		}
		return "", nil
	}
	v, err := s.subjectVerifier(ctx, o)
	if err != nil {
		// Nothing was checked yet, so the wallet may answer again. That must
		// outlive a wallet that drops the connection.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keepTimeout)
		defer cancel()
		return "", errors.Join(err, s.sessions.CreateDisclosure(ctx, d))
	}
	// Loading the trust may take a while; the session counts to its end.
	if now = s.now(); !now.Before(d.ExpiresAt) {
		return "", refuse(oid4vci.ErrInvalidRequest, "unknown, expired or used session")
	}
	key, err := x509.ParsePKCS8PrivateKey(d.ResponseKey)
	if err != nil {
		return "", err
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return "", errors.New("the session's response key is not an EC key")
	}
	disclosure, err := v.VerifyResponse(ctx, f.Response, oid4vp.Session{
		ClientID: prov.requestSigner.ClientID(), Nonce: d.Nonce, State: d.State, Query: subjectQuery(p, o),
		Key: oid4vp.ResponseKey{KeyID: d.ResponseKeyID, Key: ecKey},
	}, now)
	if errors.Is(err, oid4vp.ErrStatusUnavailable) {
		return "", err
	}
	if err != nil {
		return "", refuse(oid4vci.ErrInvalidRequest, err.Error())
	}
	queryID, attestationType, attributes, err := disclosedSubject(o, disclosure.Claims)
	if err != nil {
		return "", err
	}
	disclosed := DisclosedAttestation{
		QueryID: queryID, AttestationType: attestationType, Attributes: attributes,
		CA: disclosure.Issuer.Issuer.CommonName, Signed: claimTime(disclosure.Claims, "iat"),
		ValidFrom: claimTime(disclosure.Claims, "nbf"), ValidUntil: claimTime(disclosure.Claims, "exp"),
	}
	offer, err := s.createOffer(ctx, t, p, o.ConfigurationIDs, "", s.cfg.DisclosureTTL, "", func(id string) ([]SourceDocument, error) {
		return s.source.FetchDisclosed(ctx, id, disclosed, o.Parameters)
	})
	if errors.Is(err, ErrNoData) && p.Kind == KindEUDI {
		return "", &NoDataError{Page: s.noDataPage(t, o.Key)}
	}
	if err != nil {
		return "", err
	}
	if p.Kind == KindEUDI {
		return s.offerPage(t, o.Key, preAuthorizedCode(offer)), nil
	}
	return offer.Links["openid-credential-offer"], nil
}

// disclosedSubject reads who the wallet belongs to from the verified claims
// of what subjectQuery asked for. The source is not asked about a company
// outside the Dutch business register, nor about one without a name.
func disclosedSubject(o DisclosureOffer, claims map[string]any) (queryID, attestationType string, attributes map[string]any, err error) {
	if o.Subject == SubjectOrganisation {
		euid, _ := claims["id"].(string)
		name, _ := claims["name"].(string)
		if !dutchEUID.MatchString(euid) || name == "" {
			return "", "", nil, refuse(oid4vci.ErrInvalidRequest, "the EBWOID does not name a company in the Dutch business register")
		}
		return ebwoidQueryID, EBWOIDType, map[string]any{"id": euid, "name": name}, nil
	}
	bsn, _ := claims["bsn"].(string)
	if bsn == "" {
		return "", "", nil, refuse(oid4vci.ErrInvalidRequest, "the PID has no BSN")
	}
	return pidQueryID, PIDType, map[string]any{"bsn": bsn}, nil
}

// subjectVerifier checks what a wallet discloses for o: a PID against the
// PID issuers, an EBWOID against its own. The PID issuers of a trust list may
// change, so an EBWOID needs that list too: no issuer may be on both sides.
func (s *Service) subjectVerifier(ctx context.Context, o DisclosureOffer) (oid4vp.Verifier, error) {
	if o.Subject == SubjectOrganisation {
		pid, err := s.pidVerifier(ctx)
		if err != nil {
			return pid, err
		}
		if err := apart(pid.Anchors, s.cfg.EBWOIDAnchors); err != nil {
			return pid, err
		}
		return oid4vp.Verifier{Anchors: s.cfg.EBWOIDAnchors, FetchStatus: s.cfg.FetchPIDStatus}, nil
	}
	return s.pidVerifier(ctx)
}

func (s *Service) pidVerifier(ctx context.Context) (oid4vp.Verifier, error) {
	v := s.verifier
	if s.cfg.PIDTrust != nil {
		trust, err := s.cfg.PIDTrust.Load(ctx)
		if err != nil || len(trust.Anchors) == 0 {
			return v, fmt.Errorf("%w: %v", ErrPIDTrustUnavailable, err)
		}
		v.Anchors = trust.Anchors
	}
	return v, nil
}

// NoDataError refuses a disclosure on a KindEUDI profile whose source has
// no data. The EUDI wallets show a refusal as a generic error, so the
// wallet is sent to Page, which says so; the NL Wallet has its own screen
// for no_issuable_attestations.
type NoDataError struct {
	Page string
}

func (e *NoDataError) Error() string { return ErrNoData.Error() }

func (e *NoDataError) Unwrap() error { return ErrNoData }

// offerPage is the page a wallet of a KindEUDI profile is sent to with an
// offer. The EUDI wallets open a redirect_uri only as an https link in the
// browser, so an openid-credential-offer link there is dropped without a
// message. The page's address holds the offer's pre-authorized code, as the
// link itself would: it works once and as long as the offer.
func (s *Service) offerPage(t Target, offerKey, code string) string {
	return s.Identifier(t) + "/vp/" + offerKey + "/card/" + code
}

// preAuthorizedCode returns the code of an offer createOffer made.
func preAuthorizedCode(o Offer) string {
	grant, _ := o.CredentialOffer.Grants[oid4vci.GrantPreAuthorizedCode].(oid4vci.PreAuthorizedCodeGrant)
	return grant.PreAuthorizedCode
}

// OfferPage is what the offer page shows: the organization of the provider,
// the name of the attestation and the link that opens the wallet with the
// Credential Offer.
type OfferPage struct {
	Organization string
	Attestation  string
	// Link is empty once the offer has expired or was used.
	Link string
}

// OfferPage describes the page of the offer behind code, or returns
// ErrUnknownOffer. It does not use the code up, so the page may be reloaded.
func (s *Service) OfferPage(ctx context.Context, t Target, offerKey, code string) (OfferPage, error) {
	names, err := s.NoDataPage(t, offerKey)
	if err != nil {
		return OfferPage{}, err
	}
	page := OfferPage{Organization: names.Organization, Attestation: names.Attestation}
	now := s.now()
	session, err := s.sessions.UnusedCode(ctx, t.Provider, t.Profile, hash(code), s.timers(now))
	if errors.Is(err, ErrNotFound) {
		return page, nil
	}
	if err != nil {
		return OfferPage{}, err
	}
	// As at the token endpoint, a session has expired once either clock has
	// passed, and nothing is left to issue once its credentials have expired.
	// The code of another offer has no page here.
	ids := s.disclosureOffers[t.Provider+"/"+offerKey].ConfigurationIDs
	if !now.Before(session.RealExpiresAt) || allExpired(session, now) || !sessionFor(session, ids) {
		return page, nil
	}
	links, err := offerLinks(s.profiles[t.Profile], s.preAuthorizedOffer(t, ids,
		oid4vci.PreAuthorizedCodeGrant{PreAuthorizedCode: code}))
	if err != nil {
		return OfferPage{}, err
	}
	page.Link = links["openid-credential-offer"]
	return page, nil
}

// noDataPage is the page a wallet is sent to after a disclosure the source
// has no data for. It names the offer only, not the citizen.
func (s *Service) noDataPage(t Target, offerKey string) string {
	return s.Identifier(t) + "/vp/" + offerKey + "/no-data"
}

// NoData is what the no-data page of an offer shows: the organization of
// the provider and the name of the attestation.
type NoData struct {
	Organization string
	Attestation  string
}

// NoDataPage describes the no-data page of an offer on a KindEUDI
// profile, or returns ErrUnknownOffer.
func (s *Service) NoDataPage(t Target, offerKey string) (NoData, error) {
	prov, p, err := s.resolve(t)
	if err != nil {
		return NoData{}, err
	}
	o, ok := s.disclosureOffer(p, t.Provider, offerKey)
	if !ok || p.Kind != KindEUDI {
		return NoData{}, ErrUnknownOffer
	}
	return NoData{Organization: issuerName(prov.AccessChain[0]), Attestation: displayName(s.configs[o.ConfigurationIDs[0]].Display)}, nil
}

// sessionFor reports whether every document of the session is of one of the
// configurations ids.
func sessionFor(session Session, ids []string) bool {
	return !slices.ContainsFunc(session.Documents, func(d Document) bool { return !slices.Contains(ids, d.ConfigurationID) })
}

// displayName prefers the Dutch name of a credential.
func displayName(display []Display) string {
	for _, d := range display {
		if d.Locale == "nl" {
			return d.Name
		}
	}
	if len(display) > 0 {
		return display[0].Name
	}
	return ""
}

// claimTime reads a NumericDate claim; zero when it is absent.
func claimTime(claims map[string]any, name string) time.Time {
	if f, ok := claims[name].(float64); ok {
		return time.Unix(int64(f), 0).UTC()
	}
	return time.Time{}
}

// DisclosureLink is how a wallet of one profile starts a disclosure offer:
// its client_id, its request_uri and the link that carries both.
type DisclosureLink struct {
	ClientID   string `json:"client_id"`
	RequestURI string `json:"request_uri"`
	Link       string `json:"link"`
	// LoginLink is the credential offer of the same offer for the
	// authorization code flow, where the citizen logs in instead of
	// disclosing the PID; empty when the profile does not offer it.
	LoginLink string `json:"login_link,omitempty"`
}

// DisclosureOfferLinks are the fixed links of one disclosure offer, per
// profile.
type DisclosureOfferLinks struct {
	Provider string                    `json:"provider"`
	Key      string                    `json:"key"`
	Profiles map[string]DisclosureLink `json:"profiles"`
}

// DisclosureOfferLinks lists every disclosure offer with its fixed link per
// profile, sorted by provider and key: openid4vp:// for KindEUDI, the
// wallet's universal link for KindNL when its base is configured. The
// links are public; a frontend shows them as QR codes.
func (s *Service) DisclosureOfferLinks() []DisclosureOfferLinks {
	out := make([]DisclosureOfferLinks, 0, len(s.disclosureOffers))
	for _, o := range s.disclosureOffers {
		prov := s.providers[o.Provider]
		entry := DisclosureOfferLinks{Provider: o.Provider, Key: o.Key, Profiles: map[string]DisclosureLink{}}
		for _, p := range s.profiles {
			if _, ok := s.disclosureOffer(p, o.Provider, o.Key); !ok {
				continue
			}
			requestURI := s.Identifier(Target{Provider: o.Provider, Profile: p.Name}) + "/vp/" + o.Key + "/request"
			query := url.Values{"client_id": {prov.requestSigner.ClientID()}, "request_uri": {requestURI}}.Encode()
			var link string
			switch {
			case p.Kind == KindEUDI:
				link = "openid4vp://?" + query
			case p.Kind == KindNL && p.UniversalLinkBase != "":
				link = strings.TrimRight(p.UniversalLinkBase, "/") + "/disclosure_based_issuance?" + query
			default:
				continue
			}
			entry.Profiles[p.Name] = DisclosureLink{ClientID: prov.requestSigner.ClientID(), RequestURI: requestURI, Link: link,
				LoginLink: s.LoginLink(Target{Provider: o.Provider, Profile: p.Name}, o.Key)}
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		return out[i].Key < out[j].Key
	})
	return out
}
