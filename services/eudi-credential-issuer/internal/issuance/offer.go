package issuance

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/sdjwtvc"
)

// OfferRequest asks for a Credential Offer with a pre-authorized code. The
// caller (a frontend or service provider backend) has identified the
// subject already.
type OfferRequest struct {
	Profile          string
	ConfigurationIDs []string
	// Subject identifies the person to the source, for example a BSN.
	Subject    map[string]any
	Parameters map[string]string
	// TxCode asks for a transaction code; phase 1 supports none.
	TxCode bool
	// Reference is the caller's own reference for the credentials of this
	// offer; revoking by it revokes all of them. Optional.
	Reference string
}

// Offer is a created Credential Offer with the links that carry it.
type Offer struct {
	CredentialOffer oid4vci.CredentialOffer
	// TxCodeValue is the transaction code, for the caller to deliver
	// through another channel; it is not in the offer.
	TxCodeValue string
	// Links are the ways to hand the offer to a wallet of the profile,
	// keyed by kind ("universal_link", "openid-credential-offer", "haip-vci").
	Links map[string]string
}

// Offer errors that are not protocol refusals.
var (
	ErrUnknownProfile       = errors.New("unknown profile")
	ErrUnknownProvider      = errors.New("unknown provider")
	ErrUnknownConfiguration = errors.New("unknown credential configuration")
	ErrTxCodeUnsupported    = errors.New("a transaction code is not supported for this profile")
	ErrBadSourceData        = errors.New("the source returned data that does not fit the credential configuration")
	ErrMixedProviders       = errors.New("an offer holds credential configurations of one provider only")
)

// CreateOffer fetches the data for the subject from the source and stores
// it in a new session behind a fresh pre-authorized code. Nothing is stored
// when the source has no data or is unavailable; the caller may try again.
func (s *Service) CreateOffer(ctx context.Context, req OfferRequest) (Offer, error) {
	p, ok := s.profiles[req.Profile]
	if !ok {
		return Offer{}, ErrUnknownProfile
	}
	var txCode string
	if req.TxCode {
		// The NL Wallet refuses a whole offer with a tx_code, so only the
		// eudi profile offers one (T1).
		if p.Kind != KindEUDI {
			return Offer{}, ErrTxCodeUnsupported
		}
		var err error
		if txCode, err = newTxCode(); err != nil {
			return Offer{}, err
		}
	}
	ids := uniq(req.ConfigurationIDs)
	if len(ids) == 0 {
		return Offer{}, ErrUnknownConfiguration
	}
	// The provider follows from the configurations; one offer is from one
	// provider, under one issuer identifier.
	var providerName string
	for _, id := range ids {
		c, ok := s.configs[id]
		if !ok {
			return Offer{}, fmt.Errorf("%w: %q", ErrUnknownConfiguration, id)
		}
		if providerName != "" && c.Provider != providerName {
			return Offer{}, ErrMixedProviders
		}
		providerName = c.Provider
	}
	t := Target{Provider: providerName, Profile: p.Name}
	return s.createOffer(ctx, t, p, ids, req.Reference, s.cfg.OfferTTL, txCode, SourceRequest{Subject: req.Subject, Parameters: req.Parameters})
}

// The transaction code a wallet asks for (T2): six digits, typed in.
const (
	txCodeLength      = 6
	txCodeDescription = "Vul de code in die u apart hebt ontvangen."
)

// newTxCode returns a random transaction code of txCodeLength digits.
func newTxCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", txCodeLength, n.Int64()), nil
}

// txCodeHash is what is kept of a transaction code: its hash bound to the
// offer's code, so equal codes of two offers do not look alike.
func txCodeHash(code, txCode string) string {
	if txCode == "" {
		return ""
	}
	return hash(code + "|" + txCode)
}

// createOffer asks the source req for each configuration and stores the
// documents in a new session behind a fresh pre-authorized code that
// expires after ttl.
func (s *Service) createOffer(ctx context.Context, t Target, p Profile, ids []string, reference string, ttl time.Duration, txCode string, req SourceRequest) (Offer, error) {
	code, err := s.createSession(ctx, t, p, ids, reference, ttl, sessionOptions{txCode: txCode}, req)
	if err != nil {
		return Offer{}, err
	}
	grant := oid4vci.PreAuthorizedCodeGrant{PreAuthorizedCode: code}
	if txCode != "" {
		grant.TxCode = &oid4vci.TxCode{InputMode: "numeric", Length: txCodeLength, Description: txCodeDescription}
	}
	offer := s.preAuthorizedOffer(t, ids, grant)
	links, err := offerLinks(p, offer)
	if err != nil {
		return Offer{}, err
	}
	return Offer{CredentialOffer: offer, Links: links, TxCodeValue: txCode}, nil
}

func (s *Service) preAuthorizedOffer(t Target, ids []string, grant oid4vci.PreAuthorizedCodeGrant) oid4vci.CredentialOffer {
	return oid4vci.CredentialOffer{
		CredentialIssuer:           s.Identifier(t),
		CredentialConfigurationIDs: ids,
		Grants:                     map[string]any{oid4vci.GrantPreAuthorizedCode: grant},
	}
}

// sessionOptions are what a session holds besides its documents: the
// binding of an authorization code, or the transaction code of an offer.
type sessionOptions struct {
	binding *CodeBinding
	txCode  string
}

// createSession asks the source req for the configurations ids and stores
// the documents as a session under a fresh code, valid for ttl, and returns
// the code. binding is set for an authorization code: then a source that is
// away does not stop the login. The wallet gets its code, the documents have
// no claims yet, and the credential request asks the source again (V2).
func (s *Service) createSession(ctx context.Context, t Target, p Profile, ids []string, reference string, ttl time.Duration,
	opts sessionOptions, req SourceRequest) (string, error) {
	now := s.now()
	// Every configuration is checked before any source hears of the subject.
	for _, id := range ids {
		if !s.configs[id].offeredOn(p) {
			return "", fmt.Errorf("%w: %q is not offered on profile %s", ErrUnknownConfiguration, id, p.Name)
		}
	}
	sessionID, err := randomToken()
	if err != nil {
		return "", err
	}
	var docs []Document
	away := false
	for _, id := range ids {
		c := s.configs[id]
		// A source that was away for one is not asked for the next.
		if !away {
			found, err := s.firstDocuments(ctx, p, c, req, reference, now)
			away = errors.Is(err, ErrSourceUnavailable) && opts.binding != nil
			if err != nil && !away {
				return "", err
			}
			if !away {
				// Of several documents of one type, a later answer would not
				// tell which is which: those are not issued again.
				if len(found) == 1 && p.Kind == KindEUDI && !c.SourceAnswersOnce {
					if found[0].Request, err = sealRequest(s.providers[t.Provider], sessionID, id, req); err != nil {
						return "", err
					}
				}
				docs = append(docs, found...)
				continue
			}
		}
		waiting, err := newDocument(c)
		if err != nil {
			return "", err
		}
		if waiting.Request, err = sealRequest(s.providers[t.Provider], sessionID, id, req); err != nil {
			return "", err
		}
		docs = append(docs, waiting)
	}
	code, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := s.sessions.CreateSession(ctx, Session{
		ID: sessionID, Provider: t.Provider, Profile: p.Name, CodeHash: hash(code),
		ExpiresAt: s.timers(now).Add(ttl), RealExpiresAt: now.Add(ttl), Reference: reference, Lineage: sessionID, Documents: docs, Binding: opts.binding,
		TxCodeHash: txCodeHash(code, opts.txCode),
	}); err != nil {
		return "", err
	}
	flow := FlowPreAuthorizedCode
	if opts.binding != nil {
		flow = FlowAuthorizationCode
	}
	s.record(ctx, Event{Kind: EventSessionStarted, Provider: t.Provider, Profile: p.Name, Session: sessionLabel(sessionID),
		Flow: flow, Configurations: ids})
	return code, nil
}

// firstDocuments asks the source for the documents of c for a first
// issuance.
func (s *Service) firstDocuments(ctx context.Context, p Profile, c CredentialConfiguration, req SourceRequest, reference string, now time.Time) ([]Document, error) {
	fetched, err := s.source.Fetch(ctx, c.ID, req)
	if err != nil {
		return nil, err
	}
	if len(fetched) == 0 {
		return nil, ErrNoData
	}
	if fetched, err = s.sourceDocuments(p, c, fetched); err != nil {
		return nil, err
	}
	var docs []Document
	for _, f := range fetched {
		d, err := newDocument(c)
		if err != nil {
			return nil, err
		}
		d.Claims = f.Attributes
		d.NotBefore, d.Expires, d.WithoutStatus = validity(now, s.validityOf(c), reference)
		docs = append(docs, d)
	}
	return docs, nil
}

// newDocument is a document of c without claims, under a fresh credential
// identifier.
func newDocument(c CredentialConfiguration) (Document, error) {
	id, err := randomToken()
	return Document{CredentialID: id, ConfigurationID: c.ID, Format: c.format(), AttestationType: c.attestationType()}, err
}

// sourceDocuments keeps the documents of c's type and format, each
// checked against c: a source may answer with the same data in more than
// one format (the test PID). An answer without such a document is refused
// with the reason its first document does not fit.
func (s *Service) sourceDocuments(p Profile, c CredentialConfiguration, fetched []SourceDocument) ([]SourceDocument, error) {
	out, err := s.matchingDocuments(p, c, fetched)
	if err != nil {
		return nil, err
	}
	for _, f := range out {
		if err := s.checkSourceDocument(p, c, f); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// matchingDocuments are the documents of c's type and format, unchecked;
// none is refused as sourceDocuments refuses it.
func (s *Service) matchingDocuments(p Profile, c CredentialConfiguration, fetched []SourceDocument) ([]SourceDocument, error) {
	var out []SourceDocument
	for _, f := range fetched {
		if f.AttestationType == c.attestationType() && documentFormat(f) == c.format() {
			out = append(out, f)
		}
	}
	if len(out) == 0 && len(fetched) > 0 {
		return nil, s.checkSourceDocument(p, c, fetched[0])
	}
	return out, nil
}

// documentFormat is the format of a source document: SD-JWT VC when it
// names none.
func documentFormat(d SourceDocument) string {
	if d.Format == "" {
		return sdjwtvc.Type
	}
	return d.Format
}

// checkSourceDocument holds a document against its configuration, so that
// what can be offered can also be issued: the type and format must match,
// no attribute may use a name SD-JWT VC reserves, every attribute must be
// described by a claim (the NL Wallet refuses undescribed attributes) and
// every mandatory claim must be present. For KindNL every number must be a
// whole number: the NL Wallet knows no others. An mdoc document is held
// to checkMDocDocument instead, against its provider's Document Signer.
func (s *Service) checkSourceDocument(p Profile, c CredentialConfiguration, d SourceDocument) error {
	if d.AttestationType != c.attestationType() {
		return fmt.Errorf("%w: type %q, want %q", ErrBadSourceData, d.AttestationType, c.attestationType())
	}
	if documentFormat(d) != c.format() {
		return fmt.Errorf("%w: format %q", ErrBadSourceData, d.Format)
	}
	if len(d.Attributes) == 0 {
		return fmt.Errorf("%w: no attributes", ErrBadSourceData)
	}
	if c.isMDoc() {
		return checkMDocDocument(c, d.Attributes, s.providers[c.Provider].DocumentSignerChain[0])
	}
	for name := range d.Attributes {
		if sdjwtvc.Reserved(name) {
			return fmt.Errorf("%w: attribute name %q is reserved", ErrBadSourceData, name)
		}
		if c.PIDMetadata != nil && slices.Contains(pidMetadataClaims, name) {
			return fmt.Errorf("%w: attribute %q is PID metadata, which the issuer sets", ErrBadSourceData, name)
		}
	}
	if p.Kind == KindNL {
		if err := wholeNumbers(d.Attributes); err != nil {
			return fmt.Errorf("%w: %v", ErrBadSourceData, err)
		}
	}
	described := map[string]bool{}
	for _, cl := range c.Claims {
		described[pathKey(cl.Path)] = true
	}
	for _, leaf := range leafPaths(nil, d.Attributes) {
		if !described[pathKey(leaf)] {
			return fmt.Errorf("%w: attribute %v has no claim metadata", ErrBadSourceData, leaf)
		}
	}
	for _, cl := range c.Claims {
		if c.PIDMetadata != nil && len(cl.Path) == 1 && slices.Contains(pidMetadataClaims, cl.Path[0]) {
			continue
		}
		if cl.Mandatory && !hasPath(d.Attributes, cl.Path) {
			return fmt.Errorf("%w: mandatory attribute %v is missing", ErrBadSourceData, cl.Path)
		}
	}
	return nil
}

// wholeNumbers refuses any number with a fraction or beyond int64, at any
// depth. The error does not repeat the value: it may reach logs.
func wholeNumbers(v any) error {
	switch t := v.(type) {
	case json.Number:
		if _, err := strconv.ParseInt(t.String(), 10, 64); err != nil {
			return errors.New("a number is not a whole number")
		}
	case float64:
		if t != math.Trunc(t) || math.Abs(t) > 1<<53 {
			return errors.New("a number is not a whole number")
		}
	case map[string]any:
		for _, e := range t {
			if err := wholeNumbers(e); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range t {
			if err := wholeNumbers(e); err != nil {
				return err
			}
		}
	}
	return nil
}

func leafPaths(prefix []string, obj map[string]any) [][]string {
	var out [][]string
	for k, v := range obj {
		p := append(append([]string{}, prefix...), k)
		if nested, ok := v.(map[string]any); ok {
			out = append(out, leafPaths(p, nested)...)
			continue
		}
		out = append(out, p)
	}
	return out
}

func hasPath(obj map[string]any, path []string) bool {
	var cur any = obj
	for _, k := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		if cur, ok = m[k]; !ok {
			return false
		}
	}
	return true
}

func pathKey(path []string) string {
	b, _ := json.Marshal(path)
	return string(b)
}

func offerLinks(p Profile, offer oid4vci.CredentialOffer) (map[string]string, error) {
	raw, err := json.Marshal(offer)
	if err != nil {
		return nil, err
	}
	query := url.Values{"credential_offer": {string(raw)}}.Encode()
	links := map[string]string{"openid-credential-offer": "openid-credential-offer://?" + query, "haip-vci": "haip-vci://?" + query}
	if p.Kind == KindNL && p.UniversalLinkBase != "" {
		links["universal_link"] = strings.TrimRight(p.UniversalLinkBase, "/") + "/credential-offer?" + query
	}
	return links, nil
}

func uniq(ids []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
