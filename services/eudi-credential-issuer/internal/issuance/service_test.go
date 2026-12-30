package issuance_test

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/memstore"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

const (
	publicURL = "https://issuer.test"
	vct       = "https://source.test/types/income"
	client    = "https://wallet.test"
)

// fakeSource returns one document of the asked configuration for every
// subject. With mdoc elements it also returns the PID as an mdoc, as the
// test PID stub answers for both formats.
type fakeSource struct {
	calls int
	mdoc  map[string]any
	// mdocType is the doctype and namespace of the mdoc; the PID's when
	// empty.
	mdocType string
	// extraMDoc, when set, is the elements of a second mdoc of that type.
	extraMDoc map[string]any
}

func (s *fakeSource) Fetch(_ context.Context, configurationID string, _ map[string]any, _ map[string]string) ([]issuance.SourceDocument, error) {
	s.calls++
	typ := vct
	if configurationID == "death" {
		typ = vct + "/death"
	}
	docs := []issuance.SourceDocument{{AttestationType: typ, Format: "dc+sd-jwt",
		Attributes: map[string]any{"year": "2025", "address": map[string]any{"city": "Utrecht"}}}}
	if s.mdoc != nil {
		docType := cmp.Or(s.mdocType, pidDocType)
		docs = append(docs, issuance.SourceDocument{AttestationType: docType, Format: issuance.FormatMDoc,
			Attributes: map[string]any{docType: maps.Clone(s.mdoc)}})
		if s.extraMDoc != nil {
			docs = append(docs, issuance.SourceDocument{AttestationType: docType, Format: issuance.FormatMDoc,
				Attributes: map[string]any{docType: maps.Clone(s.extraMDoc)}})
		}
	}
	return docs, nil
}

func (s *fakeSource) FetchLogin(ctx context.Context, configurationID, _ string, parameters map[string]string) ([]issuance.SourceDocument, error) {
	return s.Fetch(ctx, configurationID, nil, parameters)
}

func (s *fakeSource) FetchDisclosed(ctx context.Context, configurationID string, _ issuance.DisclosedAttestation, parameters map[string]string) ([]issuance.SourceDocument, error) {
	return s.Fetch(ctx, configurationID, nil, parameters)
}

// countingStore counts status list allocations.
type countingStore struct {
	*memstore.Store
	mu          sync.Mutex
	allocations int
}

func (s *countingStore) Allocate(ctx context.Context, list string, size int, reference string) (int, error) {
	s.mu.Lock()
	s.allocations++
	s.mu.Unlock()
	return s.Store.Allocate(ctx, list, size, reference)
}

func (s *countingStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allocations
}

type env struct {
	svc      *issuance.Service
	store    *countingStore
	source   *fakeSource
	provider testwallet.Provider
}

// validConfig returns a configuration New accepts: providers "tax" (an
// income statement) and "civil" (a death certificate), an nl and an eudi
// profile, and the wallet provider both profiles trust.
func validConfig(t *testing.T) (issuance.Config, testwallet.Provider) {
	t.Helper()
	provider := testwallet.NewProvider(t, "provider")
	anchors := []x5c.Anchors{provider.Anchors("provider")}
	claims := []issuance.Claim{{Path: []string{"year"}, Mandatory: true}, {Path: []string{"address", "city"}}}
	return issuance.Config{
		PublicURL: publicURL,
		Providers: []issuance.Provider{testProvider(t, "tax", vct), testProvider(t, "civil", vct+"/death")},
		Profiles: []issuance.Profile{
			{Name: "nl", Kind: issuance.KindNL, WalletProviders: anchors, KeyAttestationProviders: anchors,
				KeyStorage: []string{"iso_18045_high"}, UserAuthentication: []string{"iso_18045_high"}},
			{Name: "eudi", Kind: issuance.KindEUDI, WalletProviders: anchors, KeyAttestationProviders: anchors,
				KeyStorage: []string{"iso_18045_high"}, UserAuthentication: []string{"iso_18045_high"}},
		},
		Configurations: []issuance.CredentialConfiguration{
			{ID: "income", Provider: "tax", VCT: vct, Scope: "income", ValidDays: 365, StatusList: "income",
				Display: []issuance.Display{{Name: "Income", Locale: "en"}}, Claims: claims},
			{ID: "death", Provider: "civil", VCT: vct + "/death", Scope: "death", ValidDays: 365, StatusList: "death",
				Display: []issuance.Display{{Name: "Death certificate", Locale: "en"}}, Claims: claims},
		},
	}, provider
}

// testProvider returns a provider with its own access, issuer and status
// certificates and a registration certificate for vcts.
func testProvider(t *testing.T, name string, vcts ...string) issuance.Provider {
	t.Helper()
	subject := pkix.Name{CommonName: name, Organization: []string{name}}
	root := testpki.NewRoot(t, name+" issuer root")
	issuer := root.Issue(t, testpki.Options{Subject: subject, EKU: []asn1.ObjectIdentifier{{1, 0, 18013, 5, 1, 2}}})
	status := root.Issue(t, testpki.Options{Subject: subject})
	access := testpki.NewRoot(t, name+" access root").Issue(t, testpki.Options{Subject: testpki.OrganizationSubject(name, name, orgID(name))})
	return issuance.Provider{Name: name, AccessKey: access.Key, AccessChain: access.Chain,
		RegistrationCertificate: testwallet.RegistrationCertificate(t, registrar(t), orgID(name), vcts...),
		IssuerKey:               issuer.Key, IssuerChain: issuer.Chain, StatusKey: status.Key, StatusChain: status.Chain,
		RequestEncryptionKey: testpki.NewKey(t)}
}

// orgID is the organizationIdentifier of a test provider.
func orgID(name string) string { return "NTRNL-" + name }

func registrar(t *testing.T) testpki.Cert {
	t.Helper()
	return testpki.NewRoot(t, "registrar root").Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "registrar"}})
}

// tax is the target of the tax provider under a profile.
func tax(profile string) issuance.Target { return issuance.Target{Provider: "tax", Profile: profile} }

func newEnv(t *testing.T) env {
	t.Helper()
	cfg, provider := validConfig(t)
	store := &countingStore{Store: memstore.New()}
	src := &fakeSource{}
	svc, err := issuance.New(cfg, src, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return env{svc: svc, store: store, source: src, provider: provider}
}

func code(t *testing.T, e env, profile, reference string, ids ...string) (issuance.Offer, string) {
	t.Helper()
	if len(ids) == 0 {
		ids = []string{"income"}
	}
	offer, err := e.svc.CreateOffer(context.Background(), issuance.OfferRequest{
		Profile: profile, ConfigurationIDs: ids, Subject: map[string]any{"bsn": "1"}, Reference: reference,
	})
	if err != nil {
		t.Fatal(err)
	}
	grant := offer.CredentialOffer.Grants[oid4vci.GrantPreAuthorizedCode].(oid4vci.PreAuthorizedCodeGrant)
	return offer, grant.PreAuthorizedCode
}

// token redeems c on profile and returns the access token and the DPoP
// key it is bound to.
func token(t *testing.T, e env, profile, c string) (oid4vci.TokenResponse, *ecdsa.PrivateKey, error) {
	t.Helper()
	return tokenAt(t, e, tax(profile), tax(profile), c)
}

// tokenAt redeems code c at target, with a client attestation challenge
// from challengeFrom.
func tokenAt(t *testing.T, e env, target, challengeFrom issuance.Target, c string) (oid4vci.TokenResponse, *ecdsa.PrivateKey, error) {
	t.Helper()
	ctx := context.Background()
	wiaKey, dpopKey := testpki.NewKey(t), testpki.NewKey(t)
	challenge, err := e.svc.Challenge(ctx, challengeFrom)
	if err != nil {
		t.Fatal(err)
	}
	id := e.svc.Identifier(target)
	resp, err := e.svc.Token(ctx, issuance.TokenRequest{
		Target: target, GrantType: oid4vci.GrantPreAuthorizedCode, PreAuthorizedCode: c,
		ClientAttestation:    e.provider.WIA(t, client, wiaKey, time.Now().Add(time.Hour)),
		ClientAttestationPoP: testwallet.PoP(t, wiaKey, client, id, challenge),
		DPoP:                 []string{testwallet.DPoP(t, dpopKey, "POST", id+"/token", "")},
	})
	return resp, dpopKey, err
}

func credential(t *testing.T, e env, tok oid4vci.TokenResponse, dpopKey *ecdsa.PrivateKey, proofs *oid4vci.Proofs) (oid4vci.CredentialResponse, error) {
	t.Helper()
	return credentialAt(t, e, tax("nl"), tok, dpopKey, proofs)
}

func credentialAt(t *testing.T, e env, target issuance.Target, tok oid4vci.TokenResponse, dpopKey *ecdsa.PrivateKey, proofs *oid4vci.Proofs) (oid4vci.CredentialResponse, error) {
	t.Helper()
	id := e.svc.Identifier(target)
	res, err := e.svc.Credential(context.Background(), issuance.CredentialCall{
		Target:        target,
		Authorization: "DPoP " + tok.AccessToken,
		DPoP:          []string{testwallet.DPoP(t, dpopKey, "POST", id+"/credential", tok.AccessToken)},
		Request:       oid4vci.CredentialRequest{CredentialIdentifier: tok.AuthorizationDetails[0].CredentialIdentifiers[0], Proofs: proofs},
	})
	return res.Response, err
}

// attestedKey is an attestation proof of one new key for the nl profile.
func attestedKey(t *testing.T, e env) *oid4vci.Proofs {
	t.Helper()
	return attestedKeys(t, e, tax("nl"), 1)
}

func refusedWith(t *testing.T, err error, code string) {
	t.Helper()
	var pe *issuance.Error
	if !errors.As(err, &pe) || pe.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

// Configurations a wallet would refuse are refused at startup.
func TestNewRefusesConfigurations(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	selfSigned := testpki.NewSelfSignedLeaf(t, "self")
	for name, mutate := range map[string]func(*issuance.Config){
		"public URL with a path": func(c *issuance.Config) { c.PublicURL = publicURL + "/issuer" },
		// H-1: OpenID4VCI 1.0 sections 8, 9, 11 and 12 require TLS.
		"H-1: public URL without https": func(c *issuance.Config) { c.PublicURL = "http://issuer.test" },
		"H-1: another scheme":           func(c *issuance.Config) { c.PublicURL = "ftp://issuer.test" },
		"no scope (HAIP 4.1)":           func(c *issuance.Config) { c.Configurations[0].Scope = "" },
		"no display":                    func(c *issuance.Config) { c.Configurations[0].Display = nil },
		"empty claim path":              func(c *issuance.Config) { c.Configurations[0].Claims[1].Path = nil },
		// M-1 to M-3: OpenID4VCI 1.0 section 12.2.4 and Appendix B.
		"M-1: two displays with one locale": func(c *issuance.Config) {
			c.Configurations[0].Display = []issuance.Display{{Name: "Income", Locale: "en"}, {Name: "Inkomen", Locale: "en"}}
		},
		"M-1: two claim displays with one locale": func(c *issuance.Config) {
			claims := slices.Clone(c.Configurations[0].Claims)
			claims[0].Display = []issuance.Display{{Name: "Year", Locale: "nl"}, {Name: "Jaar", Locale: "nl"}}
			c.Configurations[0].Claims = claims
		},
		"M-2: a display without a name": func(c *issuance.Config) {
			c.Configurations[0].Display = []issuance.Display{{Locale: "en"}}
		},
		"M-2: a claim display without a name": func(c *issuance.Config) {
			claims := slices.Clone(c.Configurations[0].Claims)
			claims[0].Display = []issuance.Display{{Locale: "en"}}
			c.Configurations[0].Claims = claims
		},
		"B-3: an aki that is not base64url": func(c *issuance.Config) {
			c.Profiles[0].PIDTrustedAuthorities = []string{"not base64url!"}
		},
		"M-3: a repeated claim path": func(c *issuance.Config) {
			c.Configurations[0].Claims = append(slices.Clone(c.Configurations[0].Claims), c.Configurations[0].Claims[0])
		},
		"mandatory object claim": func(c *issuance.Config) {
			c.Configurations[0].Claims = append(c.Configurations[0].Claims, issuance.Claim{Path: []string{"address"}, Mandatory: true})
		},
		"duplicate scope": func(c *issuance.Config) {
			d := c.Configurations[0]
			d.ID = "other"
			c.Configurations = append(c.Configurations, d)
		},
		"nl without registration cert": func(c *issuance.Config) { c.Providers[0].RegistrationCertificate = nil },
		"registration cert with newline": func(c *issuance.Config) {
			c.Providers[0].RegistrationCertificate = append(c.Providers[0].RegistrationCertificate, '\n')
		},
		"registration cert not a JWT": func(c *issuance.Config) { c.Providers[0].RegistrationCertificate = []byte("a.b") },
		"registration cert of another organization": func(c *issuance.Config) {
			c.Providers[0].RegistrationCertificate = testwallet.RegistrationCertificate(t, registrar(t), orgID("civil"), vct)
		},
		"registration cert without the provider's vct": func(c *issuance.Config) {
			c.Providers[0].RegistrationCertificate = testwallet.RegistrationCertificate(t, registrar(t), orgID("tax"), vct+"/other")
		},
		"access cert without organizationIdentifier": func(c *issuance.Config) {
			access := testpki.NewRoot(t, "plain access root").Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "tax"}})
			c.Providers[0].AccessKey, c.Providers[0].AccessChain = access.Key, access.Chain
		},
		"D2 access cert without organization name": func(c *issuance.Config) {
			access := testpki.NewRoot(t, "nameless access root").Issue(t, testpki.Options{Subject: testpki.OrganizationSubject("tax", " ", orgID("tax"))})
			c.Providers[0].AccessKey, c.Providers[0].AccessChain = access.Key, access.Chain
		},
		"P-5 provider without configurations": func(c *issuance.Config) {
			c.Providers = append(c.Providers, testProvider(t, "idle"))
		},
		"provider name with upper case":           func(c *issuance.Config) { c.Providers[1].Name = "Civil" },
		"status list name with a slash":           func(c *issuance.Config) { c.Configurations[0].StatusList = "a/b" },
		"eudi without key levels":                 func(c *issuance.Config) { c.Profiles[1].KeyStorage = nil },
		"nl without key levels":                   func(c *issuance.Config) { c.Profiles[0].KeyStorage = nil },
		"nl without key attestation roots":        func(c *issuance.Config) { c.Profiles[0].KeyAttestationProviders = nil },
		"P-5 provider without issuer key":         func(c *issuance.Config) { c.Providers[0].IssuerKey = nil },
		"P-5 provider without access chain":       func(c *issuance.Config) { c.Providers[1].AccessChain = nil },
		"P-5 configuration of no provider":        func(c *issuance.Config) { c.Configurations[1].Provider = "nobody" },
		"P-5 duplicate provider names":            func(c *issuance.Config) { c.Providers[1].Name = "tax" },
		"P-5 provider named status":               func(c *issuance.Config) { c.Providers[1].Name = "status" },
		"duplicate profile names":                 func(c *issuance.Config) { c.Profiles[1].Name = "nl" },
		"negative batch size":                     func(c *issuance.Config) { c.BatchSize = -1 },
		"negative status list size":               func(c *issuance.Config) { c.StatusListSize = -1 },
		"P-384 issuer key":                        func(c *issuance.Config) { c.Providers[0].IssuerKey = p384 },
		"provider without request encryption key": func(c *issuance.Config) { c.Providers[1].RequestEncryptionKey = nil },
		"P-384 request encryption key":            func(c *issuance.Config) { c.Providers[0].RequestEncryptionKey = p384 },
		"self-signed non-CA access cert": func(c *issuance.Config) {
			c.Providers[0].AccessKey, c.Providers[0].AccessChain = selfSigned.Key, selfSigned.Chain
		},
		"status subject differs": func(c *issuance.Config) {
			c.Providers[0].StatusChain = c.Providers[0].AccessChain
			c.Providers[0].StatusKey = c.Providers[0].AccessKey
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := validConfig(t)
			mutate(&cfg)
			store := memstore.New()
			_, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
			if err == nil {
				t.Fatal("expected refusal")
			}
			t.Log(err)
		})
	}
}

func TestOfferAsksEachConfigurationOnce(t *testing.T) {
	e := newEnv(t)
	offer, c := code(t, e, "nl", "", "income", "income")
	if e.source.calls != 1 || len(offer.CredentialOffer.CredentialConfigurationIDs) != 1 {
		t.Fatalf("source calls %d, ids %v", e.source.calls, offer.CredentialOffer.CredentialConfigurationIDs)
	}
	tok, _, err := token(t, e, "nl", c)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(tok.AuthorizationDetails[0].CredentialIdentifiers); n != 1 {
		t.Fatalf("want one credential identifier, got %d", n)
	}
}

func TestRepeatedRequestAllocatesNothing(t *testing.T) {
	e := newEnv(t)
	_, c := code(t, e, "nl", "")
	tok, dpopKey, err := token(t, e, "nl", c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := credential(t, e, tok, dpopKey, attestedKey(t, e)); err != nil {
		t.Fatal(err)
	}
	before := e.store.count()
	for range 3 {
		_, err := credential(t, e, tok, dpopKey, attestedKey(t, e))
		refusedWith(t, err, oid4vci.ErrInvalidCredentialRequest)
	}
	if e.store.count() != before {
		t.Fatalf("repeated requests allocated %d status entries", e.store.count()-before)
	}
}

func TestConcurrentRequestsAllocateOnce(t *testing.T) {
	e := newEnv(t)
	_, c := code(t, e, "nl", "")
	tok, dpopKey, err := token(t, e, "nl", c)
	if err != nil {
		t.Fatal(err)
	}
	proofs := make([]*oid4vci.Proofs, 8)
	for i := range proofs {
		proofs[i] = attestedKey(t, e)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	issued := 0
	for _, p := range proofs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := credential(t, e, tok, dpopKey, p); err == nil {
				mu.Lock()
				issued++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if issued != 1 || e.store.count() != 1 {
		t.Fatalf("%d requests issued, %d status entries allocated; want 1 and 1", issued, e.store.count())
	}
}

func TestRevokedReferenceIssuesNothing(t *testing.T) {
	ctx := context.Background()
	t.Run("before the code is redeemed", func(t *testing.T) {
		e := newEnv(t)
		_, c := code(t, e, "nl", "case-1")
		if _, err := e.svc.RevokeReference(ctx, "case-1"); err != nil {
			t.Fatal(err)
		}
		_, _, err := token(t, e, "nl", c)
		refusedWith(t, err, oid4vci.ErrInvalidGrant)
	})
	t.Run("after the token, before the credential", func(t *testing.T) {
		e := newEnv(t)
		_, c := code(t, e, "nl", "case-2")
		tok, dpopKey, err := token(t, e, "nl", c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.RevokeReference(ctx, "case-2"); err != nil {
			t.Fatal(err)
		}
		_, err = credential(t, e, tok, dpopKey, attestedKey(t, e))
		refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
	})
}

func TestProofWithoutNonceIsInvalidProof(t *testing.T) {
	e := newEnv(t)
	_, c := code(t, e, "nl", "")
	tok, dpopKey, err := token(t, e, "nl", c)
	if err != nil {
		t.Fatal(err)
	}
	key := testpki.NewKey(t)
	ka := e.provider.KeyAttestation(t, []*ecdsa.PrivateKey{key}, "", time.Now().Add(time.Hour))
	proofs := &oid4vci.Proofs{JWT: []string{testwallet.JWTProof(t, key, publicURL+"/tax/nl", "", ka)}}
	_, err = credential(t, e, tok, dpopKey, proofs)
	refusedWith(t, err, oid4vci.ErrInvalidProof)
	if !strings.Contains(err.Error(), "c_nonce") {
		t.Fatalf("refused for another reason: %v", err)
	}
}

func TestChallengeRefusalCarriesFreshChallenge(t *testing.T) {
	e := newEnv(t)
	_, c := code(t, e, "nl", "")
	wiaKey, dpopKey := testpki.NewKey(t), testpki.NewKey(t)
	_, err := e.svc.Token(context.Background(), issuance.TokenRequest{
		Target: tax("nl"), GrantType: oid4vci.GrantPreAuthorizedCode, PreAuthorizedCode: c,
		ClientAttestation:    e.provider.WIA(t, client, wiaKey, time.Now().Add(time.Hour)),
		ClientAttestationPoP: testwallet.PoP(t, wiaKey, client, publicURL+"/tax/nl", "made-up"),
		DPoP:                 []string{testwallet.DPoP(t, dpopKey, "POST", publicURL+"/tax/nl/token", "")},
	})
	var pe *issuance.Error
	if !errors.As(err, &pe) || pe.Code != oid4vci.ErrUseAttestationChallenge || pe.Challenge == "" || strings.Contains(pe.Description, "made-up") {
		t.Fatalf("want a fresh challenge, got %+v", pe)
	}
}

// lossyStore hands every reservation to another request before the issuing
// request completes, as when a request outlives its reservation.
type lossyStore struct{ *countingStore }

func (s lossyStore) CompleteIssue(context.Context, string, string, string) (bool, error) {
	return false, nil
}

func TestARequestThatLostItsReservationReturnsNothing(t *testing.T) {
	cfg, provider := validConfig(t)
	store := lossyStore{&countingStore{Store: memstore.New()}}
	svc, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	e := env{svc: svc, store: store.countingStore, provider: provider}
	_, c := code(t, e, "nl", "")
	tok, dpopKey, err := token(t, e, "nl", c)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := credential(t, e, tok, dpopKey, attestedKey(t, e))
	refusedWith(t, err, oid4vci.ErrInvalidCredentialRequest)
	if len(resp.Credentials) != 0 {
		t.Fatal("a request that lost its reservation must not return credentials")
	}
}

// P-3: one offer holds credentials of one provider.
func TestOfferWithTwoProvidersIsRefused(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.CreateOffer(context.Background(), issuance.OfferRequest{
		Profile: "nl", ConfigurationIDs: []string{"income", "death"}, Subject: map[string]any{"bsn": "1"},
	})
	if !errors.Is(err, issuance.ErrMixedProviders) {
		t.Fatalf("want ErrMixedProviders, got %v", err)
	}
	if e.source.calls != 0 {
		t.Fatal("the source must not be asked for a refused offer")
	}
}

// P-4: what one provider hands out works only at that provider.
func TestProvidersAreIsolated(t *testing.T) {
	civil := issuance.Target{Provider: "civil", Profile: "nl"}
	t.Run("a code of one provider does not redeem at another", func(t *testing.T) {
		e := newEnv(t)
		_, c := code(t, e, "nl", "", "death")
		_, _, err := tokenAt(t, e, tax("nl"), tax("nl"), c)
		refusedWith(t, err, oid4vci.ErrInvalidGrant)
		if _, _, err := tokenAt(t, e, civil, civil, c); err != nil {
			t.Fatalf("the refusal must not burn the code: %v", err)
		}
	})
	t.Run("a token of one provider is no token at another", func(t *testing.T) {
		e := newEnv(t)
		_, c := code(t, e, "nl", "", "death")
		tok, dpopKey, err := tokenAt(t, e, civil, civil, c)
		if err != nil {
			t.Fatal(err)
		}
		_, err = credentialAt(t, e, tax("nl"), tok, dpopKey, attestedKey(t, e))
		refusedWith(t, err, oid4vci.ErrInvalidToken)
	})
	t.Run("a c_nonce of one provider is unknown at another", func(t *testing.T) {
		e := newEnv(t)
		_, c := code(t, e, "nl", "")
		tok, dpopKey, err := token(t, e, "nl", c)
		if err != nil {
			t.Fatal(err)
		}
		_, err = credential(t, e, tok, dpopKey, attestedKeys(t, e, civil, 1))
		refusedWith(t, err, oid4vci.ErrInvalidNonce)
	})
	t.Run("a c_nonce of one profile is unknown at another", func(t *testing.T) {
		e := newEnv(t)
		_, c := code(t, e, "nl", "")
		tok, dpopKey, err := token(t, e, "nl", c)
		if err != nil {
			t.Fatal(err)
		}
		_, err = credential(t, e, tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		refusedWith(t, err, oid4vci.ErrInvalidNonce)
	})
	t.Run("an attestation challenge of one provider is unknown at another", func(t *testing.T) {
		e := newEnv(t)
		_, c := code(t, e, "nl", "")
		_, _, err := tokenAt(t, e, tax("nl"), civil, c)
		refusedWith(t, err, oid4vci.ErrUseAttestationChallenge)
	})
	t.Run("a configuration moved to another provider is no longer offered", func(t *testing.T) {
		e := newEnv(t)
		_, c := code(t, e, "nl", "")
		tok, dpopKey, err := token(t, e, "nl", c)
		if err != nil {
			t.Fatal(err)
		}
		// The issuer restarts with income at civil and death at tax.
		cfg, _ := validConfig(t)
		cfg.Providers = []issuance.Provider{testProvider(t, "tax", vct+"/death"), testProvider(t, "civil", vct)}
		cfg.Configurations[0].Provider, cfg.Configurations[1].Provider = "civil", "tax"
		if e.svc, err = issuance.New(cfg, e.source, e.store, e.store, e.store, time.Now); err != nil {
			t.Fatal(err)
		}
		_, err = credential(t, e, tok, dpopKey, attestedKey(t, e))
		refusedWith(t, err, oid4vci.ErrUnknownCredentialID)
	})
}

// P-6: revoking a reference revokes its credentials at every provider.
func TestRevocationByReferenceSpansProviders(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	civil := issuance.Target{Provider: "civil", Profile: "nl"}
	for target, id := range map[issuance.Target]string{tax("nl"): "income", civil: "death"} {
		_, c := code(t, e, "nl", "case-77", id)
		tok, dpopKey, err := tokenAt(t, e, target, target, c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := credentialAt(t, e, target, tok, dpopKey, attestedKeys(t, e, target, 1)); err != nil {
			t.Fatal(err)
		}
	}
	n, err := e.svc.RevokeReference(ctx, "case-77")
	if err != nil || n != 2 {
		t.Fatalf("revoked %d, %v; want 2", n, err)
	}
	for _, list := range []string{"tax/income", "civil/death"} {
		if revoked, err := e.store.Revoked(ctx, list); err != nil || len(revoked) != 1 {
			t.Fatalf("%s: revoked %v, %v", list, revoked, err)
		}
	}
}

// disclosureConfig is validConfig with a disclosure offer of the tax
// provider.
func disclosureConfig(t *testing.T) issuance.Config {
	t.Helper()
	cfg, _ := validConfig(t)
	cfg.Providers[0].VerifierRegistrationCertificate = testwallet.VerifierRegistrationCertificate(t, registrar(t), orgID("tax"), issuance.PIDType, []string{"bsn"})
	cfg.DisclosureOffers = []issuance.DisclosureOffer{{Key: "income-2025", Provider: "tax", ConfigurationIDs: []string{"income"}}}
	cfg.PIDAnchors = []x5c.Anchors{x5c.NewAnchors("test-pid", testpki.NewRoot(t, "pid root").Cert)}
	cfg.FetchPIDStatus = func(context.Context, string) (string, error) { return "", errors.New("unused") }
	return cfg
}

func TestNewRefusesDisclosureConfigurations(t *testing.T) {
	store := memstore.New()
	if _, err := issuance.New(disclosureConfig(t), &fakeSource{}, store, store, store, time.Now); err != nil {
		t.Fatalf("the base configuration: %v", err)
	}
	for name, tc := range map[string]struct {
		mutate func(*issuance.Config)
		want   string
	}{
		"offer key with a slash": {func(c *issuance.Config) { c.DisclosureOffers[0].Key = "income/2025" }, "disclosure offer key"},
		"offer key ..":           {func(c *issuance.Config) { c.DisclosureOffers[0].Key = ".." }, "disclosure offer key"},
		"duplicate offer key": {func(c *issuance.Config) {
			c.DisclosureOffers = append(c.DisclosureOffers, c.DisclosureOffers[0])
		}, "disclosure offer key"},
		"offer of an unknown provider":      {func(c *issuance.Config) { c.DisclosureOffers[0].Provider = "nobody" }, "has no verifier registration certificate"},
		"provider without verifier WRPRC":   {func(c *issuance.Config) { c.Providers[0].VerifierRegistrationCertificate = nil }, "has no verifier registration certificate"},
		"offer without configurations":      {func(c *issuance.Config) { c.DisclosureOffers[0].ConfigurationIDs = nil }, "each once"},
		"offer with a configuration twice":  {func(c *issuance.Config) { c.DisclosureOffers[0].ConfigurationIDs = []string{"income", "income"} }, "each once"},
		"configuration of another provider": {func(c *issuance.Config) { c.DisclosureOffers[0].ConfigurationIDs = []string{"death"} }, "is not one of provider"},
		"no PID anchors":                    {func(c *issuance.Config) { c.PIDAnchors = nil }, "need PID trust anchors"},
		"no status fetcher":                 {func(c *issuance.Config) { c.FetchPIDStatus = nil }, "need PID trust anchors"},
		"duplicate anchor names": {func(c *issuance.Config) {
			c.PIDAnchors = append(c.PIDAnchors, c.PIDAnchors[0])
		}, "must have a unique name"},
		"verifier WRPRC of another organization": {func(c *issuance.Config) {
			c.Providers[0].VerifierRegistrationCertificate = testwallet.VerifierRegistrationCertificate(t, registrar(t), orgID("civil"), issuance.PIDType, []string{"bsn"})
		}, "is not the access certificate organizationIdentifier"},
		"verifier WRPRC without the bsn": {func(c *issuance.Config) {
			c.Providers[0].VerifierRegistrationCertificate = testwallet.VerifierRegistrationCertificate(t, registrar(t), orgID("tax"), issuance.PIDType, []string{"given_name"})
		}, "does not authorize the bsn"},
		"verifier WRPRC for another type": {func(c *issuance.Config) {
			c.Providers[0].VerifierRegistrationCertificate = testwallet.VerifierRegistrationCertificate(t, registrar(t), orgID("tax"), "urn:eudi:pid:1", []string{"bsn"})
		}, "does not authorize the bsn"},
		"verifier WRPRC restricting the bsn to values": {func(c *issuance.Config) {
			c.Providers[0].VerifierRegistrationCertificate = []byte(testwallet.Sign(t, registrar(t).Key, "rc-wrp+jwt", nil, false, map[string]any{
				"sub": orgID("tax"), "credentials": []map[string]any{{"format": "dc+sd-jwt", "meta": map[string]any{"vct_values": []string{issuance.PIDType}},
					"claim": []map[string]any{{"path": []any{"bsn"}, "values": []string{"999991772"}}}}},
			}))
		}, "does not authorize the bsn"},
		"negative disclosure lifetime": {func(c *issuance.Config) { c.DisclosureTTL = -time.Minute }, "must not be negative"},
	} {
		cfg := disclosureConfig(t)
		tc.mutate(&cfg)
		if _, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a refusal with %q", name, err, tc.want)
		}
	}
}

// companyConfig is disclosureConfig with an offer for an organisation next to
// the one for a citizen.
func companyConfig(t *testing.T) issuance.Config {
	t.Helper()
	cfg := disclosureConfig(t)
	cfg.Providers[0].RegistrationCertificate = testwallet.RegistrationCertificate(t, registrar(t), orgID("tax"), vct, vct+"/vat")
	cfg.Providers[0].VerifierRegistrationCertificate = testwallet.VerifierRegistrationCertificateFor(t, registrar(t), orgID("tax"),
		map[string][][]string{issuance.PIDType: {{"bsn"}}, issuance.EBWOIDType: {{"id"}, {"name"}}})
	cfg.Configurations = append(cfg.Configurations, issuance.CredentialConfiguration{
		ID: "vat", Provider: "tax", VCT: vct + "/vat", Scope: "vat", ValidDays: 365, StatusList: "vat", Subject: issuance.SubjectOrganisation, Unbound: true,
		Display: []issuance.Display{{Name: "VAT", Locale: "en"}}, Claims: []issuance.Claim{{Path: []string{"vat_id"}, Mandatory: true}}})
	cfg.DisclosureOffers = append(cfg.DisclosureOffers,
		issuance.DisclosureOffer{Key: "vat", Provider: "tax", ConfigurationIDs: []string{"vat"}})
	cfg.EBWOIDAnchors = []x5c.Anchors{x5c.NewAnchors("test-kvk", testpki.NewRoot(t, "kvk root").Cert)}
	return cfg
}

func TestNewRefusesOrganisationOffers(t *testing.T) {
	store := memstore.New()
	verifier := func(asks map[string][][]string) func(*issuance.Config) {
		return func(c *issuance.Config) {
			c.Providers[0].VerifierRegistrationCertificate = testwallet.VerifierRegistrationCertificateFor(t, registrar(t), orgID("tax"), asks)
		}
	}
	onlyCompany := func(c *issuance.Config) {
		c.DisclosureOffers, c.PIDAnchors = c.DisclosureOffers[1:], nil
		verifier(map[string][][]string{issuance.EBWOIDType: {{"id"}, {"name"}}})(c)
	}
	for name, tc := range map[string]struct {
		mutate func(*issuance.Config)
		want   string
	}{
		"next to an offer for a citizen":        {func(*issuance.Config) {}, ""},
		"alone, without anything about the PID": {onlyCompany, ""},
		"without EBWOID anchors":                {func(c *issuance.Config) { c.EBWOIDAnchors = nil }, "needs EBWOID trust anchors"},
		"with a root that signs PIDs too":       {func(c *issuance.Config) { c.EBWOIDAnchors = c.PIDAnchors[:1] }, "both for PIDs and for EBWOIDs"},
		"with an anchor name twice":             {func(c *issuance.Config) { c.EBWOIDAnchors = append(c.EBWOIDAnchors, c.EBWOIDAnchors[0]) }, "must have a unique name"},
		"for an unknown subject":                {func(c *issuance.Config) { c.Configurations[2].Subject = "company" }, "unknown subject"},
		"as a login offer": {func(c *issuance.Config) {
			c.LoginOffers, c.DisclosureOffers = c.DisclosureOffers[1:], c.DisclosureOffers[:1]
		}, "cannot log in"},
		"with a WRPRC for the PID only":            {verifier(map[string][][]string{issuance.PIDType: {{"bsn"}}}), "does not authorize the id"},
		"with a WRPRC without the company's name":  {verifier(map[string][][]string{issuance.PIDType: {{"bsn"}}, issuance.EBWOIDType: {{"id"}}}), "does not authorize the name"},
		"and a citizen's with a WRPRC without BSN": {verifier(map[string][][]string{issuance.EBWOIDType: {{"id"}, {"name"}}}), "does not authorize the bsn"},
		"with a PID that is not bound to a key": {func(c *issuance.Config) {
			c.Configurations[2].PIDMetadata = &issuance.PIDMetadata{IssuingAuthority: "GBO", IssuingCountry: "NL"}
		}, "must be bound to a key"},
		"with what a citizen gets in the same offer": {func(c *issuance.Config) {
			c.DisclosureOffers[1].ConfigurationIDs = append(c.DisclosureOffers[0].ConfigurationIDs, "vat")
		}, "about a person and about an organisation"},
		"next to a citizen's without a key": {func(c *issuance.Config) { c.Configurations[0].Unbound = true }, "only an attestation about an organisation"},
	} {
		cfg := companyConfig(t)
		tc.mutate(&cfg)
		_, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("an organisation offer %s: %v, want %q", name, err, tc.want)
		}
	}
}

// A session made under a configuration with the offer, answered by a
// replica without it, is a server error, not an empty offer.
func TestDisclosureSessionOfAnotherConfiguration(t *testing.T) {
	store := memstore.New()
	cfg := disclosureConfig(t)
	with, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	request, err := with.DisclosureRequest(context.Background(), tax("nl"), "income-2025")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.ParseSigned(request, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		ResponseURI string `json:"response_uri"`
	}
	if err := tok.UnsafeClaimsWithoutVerification(&claims); err != nil {
		t.Fatal(err)
	}
	session := claims.ResponseURI[strings.LastIndex(claims.ResponseURI, "/")+1:]
	cfg.DisclosureOffers = nil
	without, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var pe *issuance.Error
	if _, err := without.DisclosureResponse(context.Background(), tax("nl"), session, issuance.DisclosureForm{}); err == nil || errors.As(err, &pe) {
		t.Fatalf("want a server error, got %v", err)
	}
}

// I1: offer keys are the sources' offer ids: unique per provider, with
// underscores.
func TestDisclosureOfferKeysPerProvider(t *testing.T) {
	cfg := disclosureConfig(t)
	cfg.Providers[1].VerifierRegistrationCertificate = testwallet.VerifierRegistrationCertificate(t, registrar(t), orgID("civil"), issuance.PIDType, []string{"bsn"})
	cfg.DisclosureOffers = []issuance.DisclosureOffer{
		{Key: "inkomen_2025", Provider: "tax", ConfigurationIDs: []string{"income"}},
		{Key: "inkomen_2025", Provider: "civil", ConfigurationIDs: []string{"death"}},
		{Key: "inkomen.2024", Provider: "tax", ConfigurationIDs: []string{"income"}},
	}
	store := memstore.New()
	svc, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range []string{"tax", "civil"} {
		if _, err := svc.DisclosureRequest(context.Background(), issuance.Target{Provider: provider, Profile: "nl"}, "inkomen_2025"); err != nil {
			t.Errorf("%s: %v", provider, err)
		}
	}
	cfg.DisclosureOffers = append(cfg.DisclosureOffers, cfg.DisclosureOffers[0])
	if _, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now); err == nil {
		t.Error("a key twice at one provider must be refused")
	}
}

// F1: links per profile; a universal link base with a trailing slash gives
// no double slash, and an nl profile without a base has no link.
func TestDisclosureOfferLinks(t *testing.T) {
	cfg := disclosureConfig(t)
	cfg.Profiles[0].UniversalLinkBase = "https://app.example.test/deeplink/"
	store := memstore.New()
	svc, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	links := svc.DisclosureOfferLinks()
	if len(links) != 1 || !strings.HasPrefix(links[0].Profiles["nl"].Link, "https://app.example.test/deeplink/disclosure_based_issuance?") ||
		!strings.HasPrefix(links[0].Profiles["eudi"].Link, "openid4vp://?") {
		t.Fatalf("%+v", links)
	}
	cfg.Profiles[0].UniversalLinkBase = ""
	if svc, err = issuance.New(cfg, &fakeSource{}, store, store, store, time.Now); err != nil {
		t.Fatal(err)
	}
	if p := svc.DisclosureOfferLinks()[0].Profiles; len(p) != 1 || p["eudi"].Link == "" {
		t.Fatalf("an nl profile without a universal link base has no link: %+v", p)
	}
}

// What a profile needs of its wallet providers: named sets, each with the
// anchors of its own key attestations.
func TestNewRefusesUnpairedWalletProviders(t *testing.T) {
	store := memstore.New()
	other := testwallet.NewProvider(t, "other provider").Anchors("other")
	eudi := func(c *issuance.Config) *issuance.Profile { return &c.Profiles[1] }
	for name, tc := range map[string]struct {
		mutate func(*issuance.Config)
		want   string
	}{
		"two providers, each with its key attestations": {func(c *issuance.Config) {
			eudi(c).WalletProviders = append(slices.Clone(eudi(c).WalletProviders), other)
			eudi(c).KeyAttestationProviders = append(slices.Clone(eudi(c).KeyAttestationProviders), other)
		}, ""},
		"a wallet provider without key attestation anchors": {func(c *issuance.Config) {
			eudi(c).WalletProviders = append(slices.Clone(eudi(c).WalletProviders), other)
		}, `wallet provider "other" has no key attestation anchors`},
		"key attestation anchors of no wallet provider": {func(c *issuance.Config) {
			eudi(c).KeyAttestationProviders = append(slices.Clone(eudi(c).KeyAttestationProviders), other)
		}, `key attestation anchor set "other"`},
		"the same key attestation anchors twice": {func(c *issuance.Config) {
			eudi(c).KeyAttestationProviders = append(slices.Clone(eudi(c).KeyAttestationProviders), eudi(c).KeyAttestationProviders[0])
		}, "must be there once"},
		"a wallet provider without a name": {func(c *issuance.Config) {
			eudi(c).WalletProviders = []x5c.Anchors{{Roots: other.Roots}}
		}, "needs a name"},
		"an NL Wallet provider that is not trusted": {func(c *issuance.Config) {
			eudi(c).NLWalletProviders = []string{"other"}
		}, `NL wallet provider "other" is not one of`},
		"the same wallet provider twice": {func(c *issuance.Config) {
			eudi(c).WalletProviders = append(slices.Clone(eudi(c).WalletProviders), eudi(c).WalletProviders[0])
		}, "occurs twice"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := validConfig(t)
			tc.mutate(&cfg)
			_, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("%v, want %q", err, tc.want)
			}
		})
	}
}

// H-2, H-3: https always; http only on the local machine, for development.
func TestNewAcceptsPublicURLs(t *testing.T) {
	for _, u := range []string{"https://issuer.test", "https://issuer.test:8443", "http://localhost:9429", "http://127.0.0.1:9429", "http://[::1]:9429", "http://localhost"} {
		cfg, _ := validConfig(t)
		cfg.PublicURL = u
		store := memstore.New()
		if _, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now); err != nil {
			t.Errorf("public URL %s: %v", u, err)
		}
	}
}
