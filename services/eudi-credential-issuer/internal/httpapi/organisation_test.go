package httpapi_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/sdjwtvc"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

const (
	vatOffer        = "btw_nummer"
	vatConfig       = "tax-vat"
	vatVCT          = "https://issuer.example.test/types/tax/vat/v1.0"
	companyEUID     = "NLNHR.00000001"
	companyName     = "Voorbeeld Een B.V."
	ebwoidStatusURI = "https://kvk.example.test/status/ebwoid"
	ebwoidIndex     = 3
)

// companyFixture is the fixture with an offer for an organisation next to the
// one for a citizen, and a register that issues EBWOIDs.
type companyFixture struct {
	*fixture
	register, status testpki.Cert
	// revoked and statusDown drive the register's status list.
	revoked    []int
	statusDown bool
	// kvkRoot signs the EBWOIDs; copies are the credentials per event of an
	// issued credential.
	kvkRoot testpki.Cert
	copies  issuedCopies
}

// issuedCopies is an issuance.Events that keeps how many credentials each
// answer held.
type issuedCopies struct {
	mu     sync.Mutex
	counts []int
}

func (i *issuedCopies) Record(_ context.Context, e issuance.Event) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if e.Kind == issuance.EventCredentialIssued {
		i.counts = append(i.counts, e.Credentials)
	}
}

func newCompanyFixture(t *testing.T) *companyFixture {
	t.Helper()
	return newCompanyFixtureWith(t, func(*issuance.Config) {})
}

func newCompanyFixtureWith(t *testing.T, adjust func(*issuance.Config)) *companyFixture {
	t.Helper()
	c := &companyFixture{}
	root := testpki.NewRoot(t, "kvk root")
	name := pkix.Name{CommonName: "test kvk", Organization: []string{"Test KVK"}}
	c.kvkRoot = root
	c.register = root.Issue(t, testpki.Options{Subject: name, EKU: []asn1.ObjectIdentifier{mdlIssuerEKU}})
	c.status = root.Issue(t, testpki.Options{Subject: name, EKU: []asn1.ObjectIdentifier{statusListEKU}})
	c.fixture = newFixtureWith(t, func(f *fixture, cfg *issuance.Config) {
		registrar := testpki.NewRoot(t, "registrar root").Issue(t, testpki.Options{})
		cfg.Providers[0].RegistrationCertificate = testwallet.RegistrationCertificate(t, registrar, "NTRNL-tax", incomeVCT, vatVCT)
		cfg.Providers[0].VerifierRegistrationCertificate = testwallet.VerifierRegistrationCertificateFor(t, registrar, "NTRNL-tax",
			map[string][][]string{issuance.PIDType: {{"bsn"}}, issuance.EBWOIDType: {{"id"}, {"name"}}})
		cfg.Configurations = append(cfg.Configurations, issuance.CredentialConfiguration{
			ID: vatConfig, Provider: "tax", VCT: vatVCT, Scope: "vat", ValidDays: 365, StatusList: "vat", Unbound: true,
			Display: []issuance.Display{{Name: "VAT number", Locale: "en"}},
			Claims:  []issuance.Claim{{Path: []string{"vat_id"}, Mandatory: true}, {Path: []string{"euid"}, Mandatory: true}},
		})
		cfg.DisclosureOffers = append(cfg.DisclosureOffers, issuance.DisclosureOffer{
			Subject: issuance.SubjectOrganisation, Key: vatOffer, Provider: "tax", ConfigurationIDs: []string{vatConfig}})
		cfg.Events = &c.copies
		cfg.EBWOIDAnchors = []x5c.Anchors{x5c.NewAnchors("test-kvk", root.Cert)}
		pidStatus := cfg.FetchPIDStatus
		cfg.FetchPIDStatus = func(ctx context.Context, uri string) (string, error) {
			if uri != ebwoidStatusURI {
				return pidStatus(ctx, uri)
			}
			if c.statusDown {
				return "", context.DeadlineExceeded
			}
			return statuslist.Sign(statuslist.Token{URI: uri, IssuedAt: time.Now(), Expires: time.Now().Add(time.Hour), Size: 16, Revoked: c.revoked},
				c.status.Key, x5c.Header(c.status.Chain))
		}
		adjust(cfg)
	})
	c.setSource(http.StatusOK, []map[string]any{{"format": "dc+sd-jwt", "attestation_type": vatVCT,
		"attributes": map[string]any{"vat_id": "NL900000001B01", "euid": companyEUID}}})
	return c
}

// ebwoid is an EBWOID as the register issues it; change adjusts it.
func (c *companyFixture) ebwoid(t *testing.T, issuer testpki.Cert, holder *ecdsa.PrivateKey, change func(*sdjwtvc.Credential)) string {
	t.Helper()
	s, err := sdjwtvc.NewSigner(issuer.Key, x5c.Header(issuer.Chain))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	cred := sdjwtvc.Credential{
		VCT: issuance.EBWOIDType, IssuedAt: now, NotBefore: now.Add(-time.Hour), Expires: now.AddDate(1, 0, 0),
		HolderKey: &jose.JSONWebKey{Key: &holder.PublicKey}, Status: &sdjwtvc.StatusReference{Index: ebwoidIndex, URI: ebwoidStatusURI},
		Claims: map[string]any{"id": companyEUID, "name": companyName},
	}
	if change != nil {
		change(&cred)
	}
	out, err := s.Issue(cred)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// present answers r with the EBWOID, disclosing keep.
func (c *companyFixture) present(t *testing.T, r vpRequest, issuer testpki.Cert, change func(*sdjwtvc.Credential), keep ...string) url.Values {
	t.Helper()
	holder := testpki.NewKey(t)
	pres := testwallet.Present(t, testwallet.Select(t, c.ebwoid(t, issuer, holder, change), keep...), holder, r.str("client_id"), r.str("nonce"), c.clock.Now())
	return c.encryptResponse(t, r, map[string]any{"vp_token": map[string]any{"ebwoid": []string{pres}}, "state": r.str("state")})
}

// request fetches the request object of the VAT offer.
func (c *companyFixture) request(t *testing.T) vpRequest {
	t.Helper()
	status, r := c.fetchRequest(t, "tax", "eudi", vatOffer)
	if status != http.StatusOK {
		t.Fatalf("request: %d", status)
	}
	return r
}

func TestACompanyIsAskedForItsEBWOIDOnly(t *testing.T) {
	r := newCompanyFixture(t).request(t)
	raw, _ := json.Marshal(r.claims["dcql_query"])
	var query struct {
		Credentials []struct {
			Meta struct {
				VCTValues []string `json:"vct_values"`
			} `json:"meta"`
			Claims []struct {
				Path []string `json:"path"`
			} `json:"claims"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal(raw, &query); err != nil || len(query.Credentials) != 1 {
		t.Fatalf("query %s: %v", raw, err)
	}
	asked := query.Credentials[0]
	if len(asked.Meta.VCTValues) != 1 || asked.Meta.VCTValues[0] != "uri:eu.ebw.oid.1" || len(asked.Claims) != 2 ||
		asked.Claims[0].Path[0] != "id" || asked.Claims[1].Path[0] != "name" {
		t.Errorf("query %s", raw)
	}
}

// The whole issuance: the source gets the EBWOID, and the wallet one
// attestation without a key, after authenticating with its WIA and DPoP.
func TestACompanyGetsAnAttestationThatIsNotBoundToAKey(t *testing.T) {
	c := newCompanyFixture(t)
	r := c.request(t)
	status, body := c.respond(t, r, c.present(t, r, c.register, nil, "id", "name"))
	if status != http.StatusOK {
		t.Fatalf("disclosure: %d %v", status, body)
	}
	var sent []struct {
		ID           string `json:"id"`
		Attestations []struct {
			AttestationType  string         `json:"attestation_type"`
			Attributes       map[string]any `json:"attributes"`
			RevocationStatus string         `json:"revocation_status"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(c.lastSourceBody(), &sent); err != nil || len(sent) != 1 || len(sent[0].Attestations) != 1 {
		t.Fatalf("source got %s", c.lastSourceBody())
	}
	if a := sent[0].Attestations[0]; sent[0].ID != "ebwoid" || a.AttestationType != "uri:eu.ebw.oid.1" || a.RevocationStatus != "Valid" ||
		len(a.Attributes) != 2 || a.Attributes["id"] != companyEUID || a.Attributes["name"] != companyName {
		t.Errorf("source got %s", c.lastSourceBody())
	}

	offer := c.disclosedOfferFor(t, body)
	grant := offer.Grants[oid4vci.GrantPreAuthorizedCode].(map[string]any)
	code := grant["pre-authorized_code"].(string)
	w := c.wallet("eudi")
	if status, _ := w.tokenRequest(code, map[string]string{"OAuth-Client-Attestation": ""}); status == http.StatusOK {
		t.Fatal("a wallet without a WIA got a token")
	}
	tok := w.token(code)
	if tok.RefreshToken != "" {
		t.Error("the wallet got a refresh token: the EBWOID may be revoked before it is used")
	}
	id := tok.AuthorizationDetails[0].CredentialIdentifiers[0]
	if status, body := w.credentialRequest(tok.AccessToken, w.dpopKey, oid4vci.CredentialRequest{CredentialIdentifier: id,
		Proofs: w.attestation(testpki.NewKey(t))}); status != http.StatusBadRequest || body["error"] != oid4vci.ErrInvalidCredentialRequest {
		t.Fatalf("a request with a key: %d %v", status, body)
	}
	if status, _ := w.credentialRequest(tok.AccessToken, testpki.NewKey(t), oid4vci.CredentialRequest{CredentialIdentifier: id}); status == http.StatusOK {
		t.Fatal("a request with another DPoP key was served")
	}
	status, body = w.credentialRequest(tok.AccessToken, w.dpopKey, oid4vci.CredentialRequest{CredentialIdentifier: id})
	if status != http.StatusOK {
		t.Fatalf("credential: %d %v", status, body)
	}
	credentials := body["credentials"].([]any)
	if len(credentials) != 1 {
		t.Fatalf("%d credentials, want 1", len(credentials))
	}
	c.copies.mu.Lock()
	if !slices.Equal(c.copies.counts, []int{1}) {
		t.Errorf("the timeline counts %v credentials, want 1", c.copies.counts)
	}
	c.copies.mu.Unlock()
	parsed, err := sdjwtvc.Parse(credentials[0].(map[string]any)["credential"].(string),
		[]x5c.Anchors{x5c.NewAnchors("tax", c.issuerRoot.Cert)}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, bound := parsed.Claims["cnf"]; bound || parsed.Claims["vct"] != vatVCT || parsed.Claims["vat_id"] != "NL900000001B01" || parsed.Claims["status"] == nil {
		t.Errorf("credential %v", parsed.Claims)
	}
	if status, _ := w.credentialRequest(tok.AccessToken, w.dpopKey, oid4vci.CredentialRequest{CredentialIdentifier: id}); status == http.StatusOK {
		t.Error("the attestation was issued twice")
	}
}

// The list of PID issuers changes while the issuer runs. One that is on it
// cannot say which company someone acts for.
func TestAnEBWOIDIssuerThatBecomesAPIDIssuerIsRefused(t *testing.T) {
	trust := &currentPIDTrust{}
	c := newCompanyFixtureWith(t, func(cfg *issuance.Config) {
		trust.set(cfg.PIDAnchors, nil)
		cfg.PIDAnchors, cfg.PIDTrust = nil, trust
	})
	r := c.request(t)
	response := c.present(t, r, c.register, nil, "id", "name")
	trust.set([]x5c.Anchors{x5c.NewAnchors("pid-list", c.kvkRoot.Cert)}, nil)
	if status, body := c.respond(t, r, response); status == http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	c.sourceMu.Lock()
	defer c.sourceMu.Unlock()
	if len(c.sourceCalls) != 0 {
		t.Errorf("the source was asked %d times", len(c.sourceCalls))
	}
}

// Only an EBWOID opens a company's attestation, not a subject that a caller of
// the internal API names; also not next to an attestation about a citizen.
func TestACallerCannotNameTheCompany(t *testing.T) {
	c := newCompanyFixture(t)
	for _, ids := range [][]string{{vatConfig}, {incomeConfig, vatConfig}} {
		status, body := c.offer(map[string]any{"profile": "eudi", "credential_configuration_ids": ids, "subject": map[string]any{"kvkNummer": "00000001"}})
		if status != http.StatusBadRequest || body["error"] != "unknown_configuration" {
			t.Errorf("%v: %d %v", ids, status, body)
		}
	}
	c.sourceMu.Lock()
	defer c.sourceMu.Unlock()
	if len(c.sourceCalls) != 0 {
		t.Errorf("the source was asked %d times", len(c.sourceCalls))
	}
}

// disclosedOfferFor is the offer behind the page the wallet was sent to.
func (c *companyFixture) disclosedOfferFor(t *testing.T, body map[string]any) oid4vci.CredentialOffer {
	t.Helper()
	offer := c.disclosedOffer(t, "eudi", body)
	if len(offer.CredentialConfigurationIDs) != 1 || offer.CredentialConfigurationIDs[0] != vatConfig {
		t.Fatalf("offer %+v", offer)
	}
	return offer
}

// Whatever does not establish a Dutch company is refused before the source is
// asked.
func TestADisclosureThatEstablishesNoCompanyIsRefused(t *testing.T) {
	claims := func(changes map[string]any) func(*sdjwtvc.Credential) {
		return func(c *sdjwtvc.Credential) {
			for name, value := range changes {
				c.Claims[name] = value
			}
		}
	}
	for name, tc := range map[string]struct {
		setup  func(t *testing.T, c *companyFixture)
		answer func(t *testing.T, c *companyFixture, r vpRequest) url.Values
		status int
	}{
		"an EBWOID from an unknown issuer": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			other := testpki.NewRoot(t, "other").Issue(t, testpki.Options{EKU: []asn1.ObjectIdentifier{mdlIssuerEKU}})
			return c.present(t, r, other, nil, "id", "name")
		}},
		"an EBWOID from the PID issuer": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			return c.present(t, r, c.pidIssuer, func(cred *sdjwtvc.Credential) {
				cred.Status = &sdjwtvc.StatusReference{Index: pidIndex, URI: pidStatusURI}
			}, "id", "name")
		}},
		"a revoked EBWOID": {setup: func(_ *testing.T, c *companyFixture) { c.revoked = []int{ebwoidIndex} }},
		"an EBWOID whose status cannot be read": {
			setup: func(_ *testing.T, c *companyFixture) { c.statusDown = true }, status: http.StatusInternalServerError},
		"an EBWOID without a status": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			return c.present(t, r, c.register, func(cred *sdjwtvc.Credential) { cred.Status = nil }, "id", "name")
		}},
		"an expired EBWOID": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			return c.present(t, r, c.register, func(cred *sdjwtvc.Credential) { cred.Expires = time.Now().Add(-time.Hour) }, "id", "name")
		}},
		"a PID": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			return c.presentation(t, r, c.pidIssuer, "bsn")
		}},
		"a PID type from the register": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			return c.present(t, r, c.register, func(cred *sdjwtvc.Credential) { cred.VCT = issuance.PIDType }, "id", "name")
		}},
		"a company of another country": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			return c.present(t, r, c.register, claims(map[string]any{"id": "SEBOLREG.123456789"}), "id", "name")
		}},
		"a malformed KvK number": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			return c.present(t, r, c.register, claims(map[string]any{"id": "NLNHR.0000001"}), "id", "name")
		}},
		"an EBWOID without its name": {answer: func(t *testing.T, c *companyFixture, r vpRequest) url.Values {
			return c.present(t, r, c.register, nil, "id")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCompanyFixture(t)
			if tc.setup != nil {
				tc.setup(t, c)
			}
			r := c.request(t)
			form := c.present(t, r, c.register, nil, "id", "name")
			if tc.answer != nil {
				form = tc.answer(t, c, r)
			}
			want := tc.status
			if want == 0 {
				want = http.StatusBadRequest
			}
			status, body := c.respond(t, r, form)
			if status != want || body["redirect_uri"] != nil {
				t.Errorf("%d %v, want %d without an offer", status, body, want)
			}
			if n := c.sourceCallCount(); n != 0 {
				t.Errorf("the source was asked %d times", n)
			}
		})
	}
}

// The other way round, an EBWOID establishes no citizen.
func TestAnEBWOIDDoesNotOpenACitizensOffer(t *testing.T) {
	c := newCompanyFixture(t)
	_, r := c.fetchRequest(t, "tax", "eudi", incomeOffer)
	holder := testpki.NewKey(t)
	withBSN := func(cred *sdjwtvc.Credential) {
		cred.VCT = issuance.PIDType
		cred.Claims = map[string]any{"bsn": pidBSN}
	}
	pres := testwallet.Present(t, c.ebwoid(t, c.register, holder, withBSN), holder, r.str("client_id"), r.str("nonce"), c.clock.Now())
	status, body := c.respond(t, r, c.encryptResponse(t, r, map[string]any{"vp_token": map[string]any{"pid": []string{pres}}, "state": r.str("state")}))
	if status != http.StatusBadRequest || c.sourceCallCount() != 0 {
		t.Errorf("a PID signed by the register: %d %v, source asked %d times", status, body, c.sourceCallCount())
	}
}

func TestACompanyThatDeclinesStopsTheIssuance(t *testing.T) {
	c := newCompanyFixture(t)
	r := c.request(t)
	status, body := c.respond(t, r, url.Values{"error": {"access_denied"}, "state": {r.str("state")}})
	if status != http.StatusOK || len(body) != 0 || c.sourceCallCount() != 0 {
		t.Errorf("%d %v, source asked %d times", status, body, c.sourceCallCount())
	}
	if status, _ := c.respond(t, r, c.present(t, r, c.register, nil, "id", "name")); status != http.StatusBadRequest {
		t.Errorf("the session answered again after declining: %d", status)
	}
}

func TestACompanyWithoutAVATNumberSeesTheNoDataPage(t *testing.T) {
	c := newCompanyFixture(t)
	c.setSource(http.StatusNotFound, nil)
	r := c.request(t)
	status, body := c.respond(t, r, c.present(t, r, c.register, nil, "id", "name"))
	page, _ := body["redirect_uri"].(string)
	if status != http.StatusOK || page != c.id("eudi")+"/vp/"+vatOffer+"/no-data" {
		t.Fatalf("%d %v", status, body)
	}
	if status, html, _ := get(t, page, ""); status != http.StatusOK || !strings.Contains(html, "VAT number") || strings.Contains(html, companyName) {
		t.Errorf("page %d %s", status, html)
	}
}

// Nothing is offered, and a new attempt works once the source is back.
func TestACompanyCanTryAgainAfterTheSourceWasUnreachable(t *testing.T) {
	c := newCompanyFixture(t)
	c.setSource(http.StatusBadGateway, nil)
	r := c.request(t)
	if status, body := c.respond(t, r, c.present(t, r, c.register, nil, "id", "name")); status != http.StatusInternalServerError || body["redirect_uri"] != nil {
		t.Fatalf("%d %v, want 500 without an offer", status, body)
	}
	c.setSource(http.StatusOK, nil)
	r = c.request(t)
	if status, body := c.respond(t, r, c.present(t, r, c.register, nil, "id", "name")); status != http.StatusOK {
		t.Errorf("a new attempt: %d %v", status, body)
	}
}

// The NL Wallet belongs to a citizen and takes no credential without a key,
// so its profile does not have the offer or the credential; nor can a
// citizen log in for it.
func TestAnOrganisationOfferIsOnTheEUDIProfileOnly(t *testing.T) {
	c := newCompanyFixture(t)
	if status, _ := c.fetchRequest(t, "tax", "nl", vatOffer); status != http.StatusNotFound {
		t.Errorf("the nl profile has the offer: %d", status)
	}
	_, raw, _ := get(t, c.public.URL+"/disclosure-offers", "")
	var offers []issuance.DisclosureOfferLinks
	if err := json.Unmarshal([]byte(raw), &offers); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range offers {
		if o.Key == vatOffer {
			found = true
			if link := o.Profiles["eudi"]; len(o.Profiles) != 1 || link.Link == "" || link.LoginLink != "" {
				t.Errorf("links %+v", o)
			}
		} else if o.Profiles["eudi"].LoginLink == "" {
			t.Errorf("the citizen's offer lost its login: %+v", o)
		}
	}
	if !found {
		t.Error("the offer is not listed")
	}
	for profile, listed := range map[string]bool{"nl": false, "eudi": true} {
		_, raw, _ := get(t, c.public.URL+"/.well-known/openid-credential-issuer/tax/"+profile, "")
		var md struct {
			Configurations map[string]map[string]any `json:"credential_configurations_supported"`
		}
		if err := json.Unmarshal([]byte(raw), &md); err != nil {
			t.Fatal(err)
		}
		vat, ok := md.Configurations[vatConfig]
		if ok != listed {
			t.Errorf("%s: VAT configuration listed %v, want %v", profile, ok, listed)
		}
		for _, member := range []string{"cryptographic_binding_methods_supported", "proof_types_supported"} {
			if _, has := vat[member]; has {
				t.Errorf("%s: the unbound configuration has %s", profile, member)
			}
			if _, has := md.Configurations[incomeConfig][member]; !has {
				t.Errorf("%s: the income configuration lost %s", profile, member)
			}
		}
	}
	w := c.acfWallet()
	form := w.parForm()
	if status, body := w.par(form, nil); status != http.StatusCreated {
		t.Fatalf("a login for the citizen's offer: %d %v", status, body)
	}
	form.Set("issuer_state", vatOffer)
	if status, body := w.par(form, nil); status != http.StatusBadRequest {
		t.Errorf("a login for the offer: %d %v", status, body)
	}
	form.Del("issuer_state")
	form.Set("scope", "vat")
	if status, body := w.par(form, nil); status != http.StatusBadRequest {
		t.Errorf("a login for the credential: %d %v", status, body)
	}
}
