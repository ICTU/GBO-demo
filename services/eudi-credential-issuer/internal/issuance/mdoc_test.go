package issuance_test

// The PID as an ISO mdoc next to the SD-JWT VC, #743: cases B1 to B9 and
// B11, and the test PID as the demo runs it. The timeline (B10) and the
// adapter (B12) are tested elsewhere.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/memstore"
	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

const (
	pidDocType = "eu.europa.ec.eudi.pid.1"
	mdocConfig = "pid-mdoc"
)

// pidElements are the data elements the source gives the mdoc.
func pidElements() map[string]any {
	return map[string]any{
		"family_name": "Jansen", "given_name": "Jan", "birth_date": "1980-05-01",
		"place_of_birth": map[string]any{"locality": "Leeuwarden"}, "nationality": []any{"NL"},
		"personal_administrative_number": "999999990",
	}
}

// mdocEnv is a walletEnv whose tax provider also issues the PID as an
// mdoc, with the anchors of its Document Signer and status certificates.
type mdocEnv struct {
	walletEnv
	source   *fakeSource
	iaca     testpki.Cert
	signer   *x509.Certificate
	settings *fakeSettings
}

// mdocPID is the mdoc configuration of the PID: claims for the elements of
// pidElements and for the PID metadata.
func mdocPID() issuance.CredentialConfiguration {
	c := issuance.CredentialConfiguration{ID: mdocConfig, Provider: "tax", Format: issuance.FormatMDoc, DocType: pidDocType,
		Scope: mdocConfig, ValidDays: 365, StatusList: mdocConfig,
		Display:     []issuance.Display{{Name: "PID", Locale: "en"}},
		PIDMetadata: &issuance.PIDMetadata{IssuingAuthority: "GBO Demo", IssuingCountry: "NL"}}
	for _, name := range []string{"family_name", "given_name", "birth_date", "place_of_birth", "nationality",
		"issuing_authority", "issuing_country", "expiry_date"} {
		c.Claims = append(c.Claims, issuance.Claim{Path: []string{pidDocType, name}, Mandatory: true})
	}
	c.Claims = append(c.Claims, issuance.Claim{Path: []string{pidDocType, "personal_administrative_number"}})
	return c
}

// newMDocEnv is newWalletEnv with the mdoc configuration, a Document
// Signer whose certificate signer changes, and a source that gives the
// mdoc elements.
func newMDocEnv(t *testing.T, signer func(*x509.Certificate), edit ...func(*issuance.Config)) mdocEnv {
	t.Helper()
	m, err := buildMDocEnv(t, signer, edit...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// newMDocConfigError is the error New returns for the configuration of
// newMDocEnv changed by edit.
func newMDocConfigError(t *testing.T, edit func(*issuance.Config)) error {
	t.Helper()
	_, err := buildMDocEnv(t, nil, edit)
	return err
}

func buildMDocEnv(t *testing.T, signer func(*x509.Certificate), edit ...func(*issuance.Config)) (out mdocEnv, err error) {
	t.Helper()
	iaca, ds := documentSigner(t, signer)
	settings := newFakeSettings()
	src := &fakeSource{mdoc: pidElements()}
	w, err := walletEnvWith(t, src, func(cfg *issuance.Config) {
		withMDoc(t, iaca, ds)(cfg)
		cfg.Settings = settings
		for _, f := range edit {
			f(cfg)
		}
	})
	return mdocEnv{walletEnv: w, source: src, iaca: iaca, signer: ds.Cert, settings: settings}, err
}

// documentSigner is an IACA and a Document Signer under it, valid two
// years unless signer changes it.
func documentSigner(t *testing.T, signer func(*x509.Certificate)) (iaca, ds testpki.Cert) {
	t.Helper()
	iaca = testpki.NewRootSubject(t, pkix.Name{CommonName: "PID IACA", Country: []string{"NL"}})
	ds = iaca.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID DS", Country: []string{"NL"}},
		EKU: []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}, Template: func(c *x509.Certificate) {
			c.NotAfter = time.Now().AddDate(2, 0, 0)
			if signer != nil {
				signer(c)
			}
		}})
	return iaca, ds
}

// withSigner gives the tax provider a fresh IACA, a Document Signer under a
// CA under it whose extended key usage is caEKU, and a status certificate
// under that CA, and returns the CA.
func withSigner(t *testing.T, cfg *issuance.Config, caEKU []asn1.ObjectIdentifier) testpki.Cert {
	t.Helper()
	iaca := testpki.NewRootSubject(t, pkix.Name{CommonName: "PID IACA", Country: []string{"NL"}})
	ca := iaca.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "PID CA", Country: []string{"NL"}}, EKU: caEKU})
	ds := ca.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID DS", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}})
	p := &cfg.Providers[0]
	status := ca.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
	p.DocumentSignerKey, p.DocumentSignerChain = ds.Key, ds.Chain
	p.StatusKey, p.StatusChain = status.Key, status.Chain[:1]
	return ca
}

// withMDoc gives the tax provider the Document Signer ds, a status
// certificate under the IACA too, as relying parties check the mdocs'
// status list against it, and the mdoc configuration of the PID.
func withMDoc(t *testing.T, iaca, ds testpki.Cert) func(*issuance.Config) {
	return func(cfg *issuance.Config) {
		p := &cfg.Providers[0]
		p.DocumentSignerKey, p.DocumentSignerChain = ds.Key, ds.Chain
		status := iaca.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
		p.StatusKey, p.StatusChain = status.Key, status.Chain
		cfg.Configurations = append(cfg.Configurations, mdocPID())
		registerMDoc(t, cfg, pidDocType)
	}
}

// registerMDoc gives the tax provider a registration certificate for its
// vct and for mdocs of docTypes.
func registerMDoc(t *testing.T, cfg *issuance.Config, docTypes ...string) {
	t.Helper()
	cfg.Providers[0].RegistrationCertificate = testwallet.MDocRegistrationCertificate(t, registrar(t), orgID("tax"), []string{vct}, docTypes)
}

// offerBoth makes one offer of the PID in both formats on the target's
// profile.
func offerBoth(t *testing.T, w walletEnv, target issuance.Target, reference string) string {
	t.Helper()
	offer, err := w.svc.CreateOffer(context.Background(), issuance.OfferRequest{Profile: target.Profile,
		ConfigurationIDs: []string{"income", mdocConfig}, Subject: map[string]any{"bsn": "1"}, Reference: reference})
	if err != nil {
		t.Fatal(err)
	}
	return offer.CredentialOffer.Grants[oid4vci.GrantPreAuthorizedCode].(oid4vci.PreAuthorizedCodeGrant).PreAuthorizedCode
}

// identifierOf is the credential identifier of configuration in tok.
func identifierOf(t *testing.T, tok oid4vci.TokenResponse, configuration string) string {
	t.Helper()
	for _, d := range tok.AuthorizationDetails {
		if d.CredentialConfigurationID == configuration {
			return d.CredentialIdentifiers[0]
		}
	}
	t.Fatalf("no %s in %+v", configuration, tok.AuthorizationDetails)
	return ""
}

// bothFormats is the outcome of one offer of the PID in both formats: the
// SD-JWT VCs, and the mdocs or the refusal of them.
type bothFormats struct {
	sdjwt, mdoc oid4vci.CredentialResponse
	mdocErr     error
}

// issueBoth redeems one offer of both formats with wia, and asks for the
// SD-JWT VC with sdjwtSet and for the mdoc with mdocSet.
func issueBoth(t *testing.T, m mdocEnv, reference string, wia *statuslist.Maintained, sdjwtSet, mdocSet attested) bothFormats {
	t.Helper()
	target := tax("eudi")
	dpopKey := testpki.NewKey(t)
	tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, offerBoth(t, m.walletEnv, target, reference), wia, dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	var out bothFormats
	if out.sdjwt, err = credentialOf(t, m.walletEnv, target, tok, dpopKey, identifierOf(t, tok, "income"), sdjwtSet); err != nil {
		t.Fatal(err)
	}
	out.mdoc, out.mdocErr = credentialOf(t, m.walletEnv, target, tok, dpopKey, identifierOf(t, tok, mdocConfig), mdocSet)
	return out
}

// verifyMDoc verifies an issued mdoc against the IACA.
func verifyMDoc(t *testing.T, m mdocEnv, credential string) mdoc.Verified {
	t.Helper()
	return verifyMDocOf(t, m, credential, pidDocType)
}

func verifyMDocOf(t *testing.T, m mdocEnv, credential, docType string) mdoc.Verified {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(credential)
	if err != nil {
		t.Fatal(err)
	}
	v, err := mdoc.Verify(raw, docType, []x5c.Anchors{x5c.NewAnchors("iaca", m.iaca.Cert)}, time.Now(), mdoc.DocumentSignerEKU)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func keys(t *testing.T, n int, ka *statuslist.Maintained) attested {
	return attested{keys: newKeys(t, n), ka: ka}
}

func TestMDocMetadata(t *testing.T) {
	m := newMDocEnv(t, nil)
	t.Run("B1 the eudi profile publishes the mdoc configuration", func(t *testing.T) {
		md := metadataOf(t, m.env, tax("eudi"))
		c, ok := md["credential_configurations_supported"].(map[string]any)[mdocConfig].(map[string]any)
		if !ok {
			t.Fatalf("no %s in %v", mdocConfig, md["credential_configurations_supported"])
		}
		if c["format"] != "mso_mdoc" || c["doctype"] != pidDocType {
			t.Errorf("format %v, doctype %v", c["format"], c["doctype"])
		}
		if fmt.Sprint(c["cryptographic_binding_methods_supported"]) != "[cose_key]" {
			t.Errorf("binding %v", c["cryptographic_binding_methods_supported"])
		}
		if fmt.Sprint(c["credential_signing_alg_values_supported"]) != "[-7 -9]" {
			t.Errorf("algorithms %v", c["credential_signing_alg_values_supported"])
		}
		if _, ok := c["vct"]; ok {
			t.Error("an mdoc configuration has no vct")
		}
	})
	// The NL Wallet has a PID of its own.
	t.Run("B1 the nl profile neither publishes nor offers it", func(t *testing.T) {
		md := metadataOf(t, m.env, tax("nl"))
		if _, ok := md["credential_configurations_supported"].(map[string]any)[mdocConfig]; ok {
			t.Error("the profile publishes the mdoc")
		}
		_, err := m.svc.CreateOffer(context.Background(), issuance.OfferRequest{Profile: "nl",
			ConfigurationIDs: []string{"income", mdocConfig}, Subject: map[string]any{"bsn": "1"}})
		if !errors.Is(err, issuance.ErrUnknownConfiguration) {
			t.Errorf("got %v, want ErrUnknownConfiguration", err)
		}
	})
}

func TestMDocIssuance(t *testing.T) {
	t.Run("B2 one offer gives an SD-JWT VC and an mdoc per key, each mdoc bound to its key with its own entry", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		mdocKeys := keys(t, 2, nil)
		got := issueBoth(t, m, "ref", nil, keys(t, 2, nil), mdocKeys)
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		if len(got.sdjwt.Credentials) != 2 || len(got.mdoc.Credentials) != 2 {
			t.Fatalf("%d SD-JWT VCs and %d mdocs, want 2 and 2", len(got.sdjwt.Credentials), len(got.mdoc.Credentials))
		}
		seen := map[int]bool{}
		for i, c := range got.mdoc.Credentials {
			v := verifyMDoc(t, m, c.Credential)
			if !v.DeviceKey.Equal(&mdocKeys.keys[i].PublicKey) {
				t.Errorf("mdoc %d is not bound to key %d", i, i)
			}
			if v.Status == nil || v.Status.URI != m.svc.StatusListURI("tax", mdocConfig) || seen[v.Status.Index] {
				t.Errorf("mdoc %d status %+v", i, v.Status)
			} else {
				seen[v.Status.Index] = true
			}
		}
	})
	t.Run("B3 the mdoc holds the PID data elements and the PID metadata", func(t *testing.T) {
		m := newMDocEnv(t, nil, func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.Claims = append(c.Claims, issuance.Claim{Path: []string{pidDocType, "issuance_date"}},
				issuance.Claim{Path: []string{pidDocType, "sex"}}, issuance.Claim{Path: []string{"eu.europa.ec.eudi.pid.NL.1", "bsn"}})
		})
		m.source.mdoc["issuance_date"] = "2026-07-01"
		m.source.mdoc["sex"] = json.Number("9")
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		v := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential)
		ns := v.Items[pidDocType]
		y, mo, d := v.ValidUntil.UTC().Date()
		for name, want := range map[string]any{
			"family_name": "Jansen", "given_name": "Jan", "personal_administrative_number": "999999990",
			"birth_date":        mdoc.FullDate{Year: 1980, Month: time.May, Day: 1},
			"issuance_date":     mdoc.FullDate{Year: 2026, Month: time.July, Day: 1},
			"sex":               uint64(9),
			"issuing_authority": "GBO Demo", "issuing_country": "NL",
			"expiry_date": mdoc.FullDate{Year: y, Month: mo, Day: d},
		} {
			if ns[name] != want {
				t.Errorf("%s = %#v, want %#v", name, ns[name], want)
			}
		}
		if place, ok := ns["place_of_birth"].(map[any]any); !ok || place["locality"] != "Leeuwarden" {
			t.Errorf("place_of_birth %#v", ns["place_of_birth"])
		}
		if nat, ok := ns["nationality"].([]any); !ok || len(nat) != 1 || nat[0] != "NL" {
			t.Errorf("nationality %#v", ns["nationality"])
		}
		if len(v.Items) != 1 {
			t.Errorf("namespaces %v", slices.Collect(maps.Keys(v.Items)))
		}
	})
	t.Run("the protected header names the Document Signer certificate by x5u, served there", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		want := m.svc.X5UURI("tax", mdocConfig)
		if x5u := protectedX5U(t, got.mdoc.Credentials[0].Credential); x5u != want {
			t.Errorf("x5u %q, want %q", x5u, want)
		}
		der, err := m.svc.DocumentSignerCertificate("tax", mdocConfig)
		if err != nil || !slices.Equal(der, m.signer.Raw) {
			t.Errorf("served %d bytes, %v", len(der), err)
		}
		if _, err := m.svc.DocumentSignerCertificate("tax", "income"); !errors.Is(err, issuance.ErrUnknownConfiguration) {
			t.Errorf("an SD-JWT configuration has no x5u: %v", err)
		}
		if got := m.svc.X5UURI("tax", "pid#1 v/2"); got != publicURL+"/x5u/tax/pid%231%20v%2F2" {
			t.Errorf("x5u of an identifier with reserved characters: %s", got)
		}
	})
	t.Run("B8 a holder key that is not P-256 is an invalid proof", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), attested{keys: []*ecdsa.PrivateKey{testpki.NewKey(t), p384}})
		refusedWith(t, got.mdocErr, oid4vci.ErrInvalidProof)
		if n := m.store.count(); n != 1 {
			t.Errorf("%d status entries allocated, want only the SD-JWT VC's", n)
		}
	})
}

// The MSO's signed time cannot link the copies of a batch.
func TestMDocSigned(t *testing.T) {
	t.Run("B9 signed is the start of the UTC day, and valid from then", func(t *testing.T) {
		m := newMDocEnv(t, func(c *x509.Certificate) { c.NotBefore = time.Now().AddDate(0, 0, -2) })
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		v := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential)
		day := time.Now().UTC().Truncate(24 * time.Hour)
		if !v.Signed.Equal(day) || !v.ValidFrom.Equal(day) {
			t.Errorf("signed %v, valid from %v, want %v", v.Signed, v.ValidFrom, day)
		}
	})
	t.Run("B9 signed is not before the Document Signer certificate starts", func(t *testing.T) {
		start := time.Now().Add(-time.Minute).Truncate(time.Second)
		m := newMDocEnv(t, func(c *x509.Certificate) { c.NotBefore = start })
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		v := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential)
		want := time.Now().UTC().Truncate(24 * time.Hour)
		if start.After(want) {
			want = start.UTC()
		}
		if !v.Signed.Equal(want) || v.ValidFrom.Before(want) {
			t.Errorf("signed %v, valid from %v, want %v", v.Signed, v.ValidFrom, want)
		}
		// The timeline shows the validity the copy has.
		if ev := lastOf(t, m.events, issuance.EventCredentialIssued); ev.NotBefore == nil || !ev.NotBefore.Equal(v.ValidFrom) {
			t.Errorf("event not before %v, copy valid from %v", ev.NotBefore, v.ValidFrom)
		}
	})
}

// protectedX5U reads x5u (label 35) from the protected header of an
// mdoc's issuerAuth.
func protectedX5U(t *testing.T, credential string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(credential)
	if err != nil {
		t.Fatal(err)
	}
	var is struct {
		IssuerAuth []cbor.RawMessage `cbor:"issuerAuth"`
	}
	if err := cbor.Unmarshal(raw, &is); err != nil || len(is.IssuerAuth) != 4 {
		t.Fatalf("issuerAuth: %v", err)
	}
	var protected []byte
	if err := cbor.Unmarshal(is.IssuerAuth[0], &protected); err != nil {
		t.Fatal(err)
	}
	var h map[int]any
	if err := cbor.Unmarshal(protected, &h); err != nil {
		t.Fatal(err)
	}
	s, _ := h[35].(string)
	return s
}

func TestMDocValidity(t *testing.T) {
	t.Run("B4 the mdoc configuration has its own validity and batch size", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		m.settings.setValidity(mdocConfig, issuance.Validity{Kind: issuance.ValidityDays, Days: 30})
		m.settings.setPolicy(mdocConfig, onceOnly(3, 1))
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 3, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		if len(got.mdoc.Credentials) != 3 {
			t.Errorf("%d mdocs, want the 3 of its policy", len(got.mdoc.Credentials))
		}
		v := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential)
		if days := v.ValidUntil.Sub(v.ValidFrom).Hours() / 24; days > 30 || days < 29 {
			t.Errorf("valid %.1f days, want 30", days)
		}
	})
	t.Run("B7 the mdoc ends with its Document Signer certificate", func(t *testing.T) {
		end := time.Now().AddDate(0, 0, 20).Truncate(time.Second)
		m := newMDocEnv(t, func(c *x509.Certificate) { c.NotAfter = end })
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		if v := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential); !v.ValidUntil.Equal(end) {
			t.Errorf("valid until %v, want %v", v.ValidUntil, end)
		}
		if ev := lastOf(t, m.events, issuance.EventCredentialIssued); ev.ExpiresCappedBy != issuance.ExpiresCappedByDocumentSigner {
			t.Errorf("capped by %q", ev.ExpiresCappedBy)
		}
	})
	t.Run("B7 the mdoc ends with an intermediate certificate of its chain that ends first", func(t *testing.T) {
		root := testpki.NewRootSubject(t, pkix.Name{CommonName: "PID root", Country: []string{"NL"}})
		end := time.Now().AddDate(0, 0, 30).Truncate(time.Second)
		var intermediate testpki.Cert
		m := newMDocEnv(t, nil, func(cfg *issuance.Config) {
			intermediate = root.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "PID IACA", Country: []string{"NL"}},
				Template: func(c *x509.Certificate) { c.NotAfter = end }})
			ds := intermediate.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID DS", Country: []string{"NL"}},
				EKU: []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}, Template: func(c *x509.Certificate) { c.NotAfter = time.Now().AddDate(2, 0, 0) }})
			p := &cfg.Providers[0]
			// Issued by the CA that issued the Document Signer, which the
			// JWT carries and the CWT leaves to the relying party's anchor.
			status := intermediate.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
			p.DocumentSignerKey, p.DocumentSignerChain = ds.Key, ds.Chain
			p.StatusKey, p.StatusChain = status.Key, status.Chain
		})
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		raw, err := base64.RawURLEncoding.DecodeString(got.mdoc.Credentials[0].Credential)
		if err != nil {
			t.Fatal(err)
		}
		v, err := mdoc.Verify(raw, pidDocType, []x5c.Anchors{x5c.NewAnchors("root", root.Cert)}, time.Now(), mdoc.DocumentSignerEKU)
		if err != nil {
			t.Fatal(err)
		}
		if !v.ValidUntil.Equal(end) {
			t.Errorf("valid until %v, want the intermediate's end %v", v.ValidUntil, end)
		}
		tok, err := m.svc.StatusListCWT(context.Background(), "tax", mdocConfig)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := statuslist.VerifyCWT(tok, v.Status.URI, []x5c.Anchors{x5c.NewAnchors("iaca", intermediate.Cert)}, time.Now()); err != nil {
			t.Errorf("the CWT is not trusted through the CA of the Document Signer: %v", err)
		}
		if chain := cwtX5Chain(t, tok); len(chain) != 1 {
			t.Errorf("the CWT carries %d certificates, want the status certificate only, issued by the anchor", len(chain))
		}
		jwt, err := m.svc.StatusList(context.Background(), "tax", mdocConfig)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := statuslist.Verify(jwt, v.Status.URI, []x5c.Anchors{x5c.NewAnchors("root", root.Cert)}, time.Now()); err != nil {
			t.Errorf("the JWT is not trusted through the root: %v", err)
		}
	})
	t.Run("a Document Signer certificate that has not started issues no mdoc", func(t *testing.T) {
		m := newMDocEnv(t, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) })
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		refusedWith(t, got.mdocErr, oid4vci.ErrCredentialRequestDenied)
		if n := m.store.count(); n != 1 {
			t.Errorf("%d status entries allocated, want only the SD-JWT VC's", n)
		}
	})
	t.Run("B7 a Document Signer certificate that has ended issues no mdoc", func(t *testing.T) {
		m := newMDocEnv(t, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		})
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		refusedWith(t, got.mdocErr, oid4vci.ErrCredentialRequestDenied)
	})
}

func TestMDocStatus(t *testing.T) {
	t.Run("B5 revoking the reference revokes the copies of both formats", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 2, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		if n, err := m.svc.RevokeReference(context.Background(), "ref"); err != nil || n != 3 {
			t.Fatalf("revoked %d, %v; want 3", n, err)
		}
		for _, list := range []string{"income", mdocConfig} {
			revoked, err := m.mem.Revoked(context.Background(), "tax/"+list)
			if err != nil || len(revoked) == 0 {
				t.Errorf("list %s: revoked %v, %v", list, revoked, err)
			}
		}
	})
	t.Run("B11 the list is served as a CWT, trusted through the IACA, that shows a revoked mdoc", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 2, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		first := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential).Status
		second := verifyMDoc(t, m, got.mdoc.Credentials[1].Credential).Status
		if err := m.svc.Revoke(context.Background(), "tax", mdocConfig, first.Index); err != nil {
			t.Fatal(err)
		}
		tok, err := m.svc.StatusListCWT(context.Background(), "tax", mdocConfig)
		if err != nil {
			t.Fatal(err)
		}
		list, err := statuslist.VerifyCWT(tok, first.URI, []x5c.Anchors{x5c.NewAnchors("iaca", m.iaca.Cert)}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		a, errA := list.Status(first.Index)
		b, errB := list.Status(second.Index)
		if errA != nil || errB != nil || a != 1 || b != 0 {
			t.Errorf("status %d: %d %v, %d: %d %v; want 1 and 0", first.Index, a, errA, second.Index, b, errB)
		}
	})
}

func TestMDocWalletStatus(t *testing.T) {
	t.Run("B6 a revoked key storage issues no mdoc", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		m.status.set(kaRef2, true)
		got := issueBoth(t, m, "ref", nil, keys(t, 1, maintained(kaRef, farAway)), keys(t, 1, maintained(kaRef2, farAway)))
		refusedWith(t, got.mdocErr, oid4vci.ErrInvalidProof)
	})
	t.Run("B6 the mdoc ends before the key storage status does, and is checked again", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		until := time.Now().AddDate(0, 0, 10)
		got := issueBoth(t, m, "ref", maintained(wiaRef, farAway), keys(t, 1, nil), keys(t, 1, maintained(kaRef, until)))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		v := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential)
		if want := until.Truncate(time.Second).Add(-time.Second); !v.ValidUntil.Equal(want) {
			t.Errorf("valid until %v, want %v", v.ValidUntil, want)
		}
		if ev := lastOf(t, m.events, issuance.EventCredentialIssued); ev.ExpiresCappedBy != "ka" {
			t.Errorf("capped by %q", ev.ExpiresCappedBy)
		}
		var lists []string
		for _, c := range due(t, m.walletEnv) {
			lists = append(lists, c.List)
		}
		if !slices.Contains(lists, "tax/"+mdocConfig) {
			t.Errorf("checked again: %v", lists)
		}
	})
}

// The NL Wallet refuses a credential without a status reference, so its
// mdoc has one also when the validity is short.
func TestMDocShortLived(t *testing.T) {
	for wallet, nl := range map[string]bool{"the NL Wallet gets a status reference": true, "an EUDI wallet gets none": false} {
		t.Run(wallet, func(t *testing.T) {
			m := newMDocEnv(t, nil, func(cfg *issuance.Config) {
				if p := &cfg.Profiles[1]; nl {
					p.NLWalletProviders = []string{p.WalletProviders[0].Name}
				}
			})
			m.settings.setValidity(mdocConfig, issuance.Validity{Kind: issuance.ValidityShort})
			got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
			if got.mdocErr != nil {
				t.Fatal(got.mdocErr)
			}
			if status := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential).Status; (status != nil) != nl {
				t.Errorf("status reference %+v, want one: %t", status, nl)
			}
		})
	}
}

// A provider without mdocs serves its CWT with its whole status chain,
// whatever Document Signer it has.
func TestMDocStatusWithoutMDocs(t *testing.T) {
	m := newMDocEnv(t, nil, func(cfg *issuance.Config) {
		cfg.Configurations = cfg.Configurations[:len(cfg.Configurations)-1]
		ds := testpki.NewRootSubject(t, pkix.Name{CommonName: "other IACA", Country: []string{"NL"}}).Issue(t,
			testpki.Options{Subject: pkix.Name{CommonName: "PID DS", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}})
		cfg.Providers[0].DocumentSignerKey, cfg.Providers[0].DocumentSignerChain = ds.Key, ds.Chain
	})
	tok, err := m.svc.StatusListCWT(context.Background(), "tax", "income")
	if err != nil {
		t.Fatal(err)
	}
	if chain := cwtX5Chain(t, tok); len(chain) != 1 {
		t.Errorf("%d certificates, want the status chain", len(chain))
	}
}

// The issuing jurisdiction is a subdivision of the issuing country (Table
// 5), also when the Document Signer names no province.
func TestMDocIssuingJurisdiction(t *testing.T) {
	for _, c := range []struct {
		value string
		ok    bool
	}{{"NL-NH", true}, {"BE-VAN", false}, {"NL-", false}, {"NL", false}} {
		t.Run(c.value, func(t *testing.T) {
			m := newMDocEnv(t, nil, func(cfg *issuance.Config) {
				cfg.Configurations[len(cfg.Configurations)-1].Claims = append(cfg.Configurations[len(cfg.Configurations)-1].Claims,
					issuance.Claim{Path: []string{pidDocType, "issuing_jurisdiction"}})
			})
			m.source.mdoc["issuing_jurisdiction"] = c.value
			_, err := m.svc.CreateOffer(context.Background(), issuance.OfferRequest{Profile: "eudi",
				ConfigurationIDs: []string{mdocConfig}, Subject: map[string]any{"bsn": "1"}})
			if c.ok != (err == nil) || (!c.ok && !errors.Is(err, issuance.ErrBadSourceData)) {
				t.Errorf("got %v, want accepted %v", err, c.ok)
			}
		})
	}
}

// A redeemed or deferred credential is issued only where it is still
// offered: after a restart in which the profile no longer offers mdocs,
// the mdoc of an earlier offer is refused.
func TestMDocProfileChangedSinceOffer(t *testing.T) {
	m := newMDocEnv(t, nil)
	target := tax("eudi")
	dpopKey := testpki.NewKey(t)
	tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, offerBoth(t, m.walletEnv, target, "ref"), nil, dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	m.svc = m.restart(t, func(cfg *issuance.Config) {
		cfg.Profiles = slices.Clone(cfg.Profiles)
		for i := range cfg.Profiles {
			if cfg.Profiles[i].Name == "eudi" {
				cfg.Profiles[i].Kind = issuance.KindNL
			}
		}
	})
	_, err = credentialOf(t, m.walletEnv, target, tok, dpopKey, identifierOf(t, tok, mdocConfig), keys(t, 1, nil))
	refusedWith(t, err, oid4vci.ErrUnknownCredentialID)
}

// legacyStore drops the format and type of the documents it stores, as in
// sessions from before they were kept.
type legacyStore struct{ *countingStore }

func (s legacyStore) CreateSession(ctx context.Context, sess issuance.Session) error {
	sess.Documents = slices.Clone(sess.Documents)
	for i := range sess.Documents {
		sess.Documents[i].Format, sess.Documents[i].AttestationType = "", ""
	}
	return s.countingStore.CreateSession(ctx, sess)
}

// A document from a session of before the format was kept was checked as
// an SD-JWT VC, and is issued as one only.
func TestMDocLegacySession(t *testing.T) {
	var cfg issuance.Config
	m := newMDocEnv(t, nil, func(c *issuance.Config) { cfg = *c })
	store := legacyStore{&countingStore{Store: memstore.New()}}
	svc, err := issuance.New(cfg, m.source, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	m.svc = svc
	got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
	refusedWith(t, got.mdocErr, oid4vci.ErrUnknownCredentialID)
}

// A provider whose status certificate and Document Signer share their CA,
// but that has no mdoc configuration, serves its CWT with the whole chain.
func TestMDocStatusChainWithoutMDocs(t *testing.T) {
	m := newMDocEnv(t, nil, func(cfg *issuance.Config) {
		withSigner(t, cfg, nil)
		ca := cfg.Providers[0].DocumentSignerChain[1]
		cfg.Providers[0].StatusChain = append(cfg.Providers[0].StatusChain[:1:1], ca)
		cfg.Configurations = cfg.Configurations[:len(cfg.Configurations)-1]
	})
	tok, err := m.svc.StatusListCWT(context.Background(), "tax", "income")
	if err != nil {
		t.Fatal(err)
	}
	if chain := cwtX5Chain(t, tok); len(chain) != 2 {
		t.Errorf("%d certificates, want the status certificate and its CA", len(chain))
	}
}

// An offer's claims were checked against its configuration's format and
// type: after a restart that gives the identifier another doctype, they
// are not signed unchecked.
func TestMDocConfigurationChangedSinceOffer(t *testing.T) {
	m := newMDocEnv(t, nil)
	target := tax("eudi")
	dpopKey := testpki.NewKey(t)
	tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, offerBoth(t, m.walletEnv, target, "ref"), nil, dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	m.svc = m.restart(t, notPID(t))
	_, err = credentialOf(t, m.walletEnv, target, tok, dpopKey, identifierOf(t, tok, mdocConfig), keys(t, 1, nil))
	refusedWith(t, err, oid4vci.ErrUnknownCredentialID)
}

// A refresh token gives the credential it was issued for and no other: after
// a restart that gives the identifier another doctype, the source is not
// asked and the earlier copies stay valid.
func TestMDocConfigurationChangedSinceTheIssuance(t *testing.T) {
	m := newMDocEnv(t, nil)
	target := tax("eudi")
	dpopKey := testpki.NewKey(t)
	tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, offerBoth(t, m.walletEnv, target, "ref"), nil, dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := credentialOf(t, m.walletEnv, target, tok, dpopKey, identifierOf(t, tok, mdocConfig), keys(t, 1, nil)); err != nil {
		t.Fatal(err)
	}
	m.svc = m.restart(t, notPID(t))
	m.source.mdocType, m.source.mdoc = membershipDocType, map[string]any{"member_number": "1"}
	again := refresh(t, m.env, target, tok.RefreshToken, dpopKey)
	calls := m.source.calls
	_, err = credentialOf(t, m.walletEnv, target, again, dpopKey, identifierOf(t, again, mdocConfig), keys(t, 1, nil))
	refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
	if m.source.calls != calls {
		t.Error("the source was asked for a credential of another type")
	}
	if n, err := m.store.RevokeReference(context.Background(), "ref"); err != nil || n != 1 {
		t.Errorf("%d copies were still valid (%v), want the one the wallet has", n, err)
	}
}

// The preview is refused as the credential is.
func TestMDocPreviewAfterConfigurationChange(t *testing.T) {
	m := newMDocEnv(t, nil, notPID(t))
	m.source.mdocType, m.source.mdoc = membershipDocType, map[string]any{"member_number": "1"}
	_, c := code(t, m.env, "nl", "ref", mdocConfig)
	tok, err := tokenWith(t, m.walletEnv, tax("nl"), oid4vci.GrantPreAuthorizedCode, c, nil, testpki.NewKey(t))
	if err != nil {
		t.Fatal(err)
	}
	m.svc = m.restart(t, func(cfg *issuance.Config) {
		cfg.Configurations = slices.DeleteFunc(cfg.Configurations, func(c issuance.CredentialConfiguration) bool { return c.ID == mdocConfig })
		cfg.Configurations[0].ID, cfg.Configurations[0].Scope = mdocConfig, mdocConfig
	})
	_, err = m.svc.CredentialPreview(context.Background(), tax("nl"), "Bearer "+tok.AccessToken)
	refusedWith(t, err, oid4vci.ErrUnknownCredentialID)
}

// The nl profile offers every mdoc but the PID, with the preview the NL
// Wallet wants: a credential that differs from it is refused by the wallet.
// An offer on a profile that does not offer one of its configurations is
// refused before any source hears of the subject.
func TestMDocOfferOnNL(t *testing.T) {
	t.Run("the PID as an mdoc is not offered", func(t *testing.T) {
		m := newMDocEnv(t, nil)
		_, err := m.svc.CreateOffer(context.Background(), issuance.OfferRequest{Profile: "nl",
			ConfigurationIDs: []string{"income", mdocConfig}, Subject: map[string]any{"bsn": "1"}})
		if !errors.Is(err, issuance.ErrUnknownConfiguration) || m.source.calls != 0 {
			t.Errorf("got %v after %d source calls, want ErrUnknownConfiguration before any", err, m.source.calls)
		}
	})
	t.Run("another mdoc is not offered to a person without data", func(t *testing.T) {
		m := newMDocEnv(t, nil, notPID(t))
		m.source.noData = true
		_, err := m.svc.CreateOffer(context.Background(), issuance.OfferRequest{Profile: "nl",
			ConfigurationIDs: []string{mdocConfig}, Subject: map[string]any{"bsn": "1"}})
		if !errors.Is(err, issuance.ErrNoData) {
			t.Errorf("got %v, want ErrNoData", err)
		}
	})
	t.Run("another mdoc is issued with the values of its preview", func(t *testing.T) {
		m := newMDocEnv(t, func(c *x509.Certificate) { c.NotAfter = time.Now().AddDate(0, 6, 0) }, notPID(t), func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.FullDates = []string{"joined"}
			for _, name := range []string{"joined", "points", "active", "sections"} {
				c.Claims = append(c.Claims, issuance.Claim{Path: []string{membershipDocType, name}})
			}
		})
		m.source.mdocType, m.source.mdoc = membershipDocType, map[string]any{"member_number": "2026-04-01", "joined": "2026-04-01",
			"points": json.Number("48200"), "active": true, "sections": []any{"chess", "go"}}
		md, _ := metadataOf(t, m.env, tax("nl"))["credential_configurations_supported"].(map[string]any)[mdocConfig].(map[string]any)
		if md["format"] != "mso_mdoc" || md["doctype"] != membershipDocType || fmt.Sprint(md["credential_signing_alg_values_supported"]) != "[-7 -9]" {
			t.Errorf("metadata %v", md)
		}
		dpopKey := testpki.NewKey(t)
		_, c := code(t, m.env, "nl", "ref", mdocConfig)
		tok, err := tokenWith(t, m.walletEnv, tax("nl"), oid4vci.GrantPreAuthorizedCode, c, nil, dpopKey)
		if err != nil {
			t.Fatal(err)
		}
		preview, err := m.svc.CredentialPreview(context.Background(), tax("nl"), "Bearer "+tok.AccessToken)
		if err != nil || len(preview.CredentialPreviews) != 1 {
			t.Fatalf("preview %+v, %v", preview, err)
		}
		resp, err := credentialOf(t, m.walletEnv, tax("nl"), tok, dpopKey, identifierOf(t, tok, mdocConfig), keys(t, 1, nil))
		if err != nil {
			t.Fatal(err)
		}
		issued := verifyMDocOf(t, m, resp.Credentials[0].Credential, membershipDocType)
		if issued.Status == nil {
			t.Error("the mdoc has no status reference, which the NL Wallet requires")
		}
		got := preview.CredentialPreviews[0]
		if got.Format != issuance.FormatMDoc || got.ConfigID != mdocConfig {
			t.Errorf("preview of %s in %s", got.ConfigID, got.Format)
		}
		// The NL Wallet's Attribute: a type and a value, a date apart from
		// text, a namespace as an object.
		text := func(s string) map[string]any { return map[string]any{"type": "text", "value": s} }
		want := map[string]any{"vct": membershipDocType, "nbf": issued.ValidFrom.Unix(), "exp": issued.ValidUntil.Unix(),
			membershipDocType: map[string]any{"type": "object", "value": map[string]any{
				"member_number": text("2026-04-01"),
				"joined":        map[string]any{"type": "date", "value": "2026-04-01"},
				"points":        map[string]any{"type": "number", "value": 48200},
				"active":        map[string]any{"type": "bool", "value": true},
				"sections":      map[string]any{"type": "array", "value": []any{text("chess"), text("go")}},
			}}}
		if normalize(t, got.Payload) != normalize(t, want) {
			t.Errorf("preview %s\nwant %s", normalize(t, got.Payload), normalize(t, want))
		}
		items := issued.Items[membershipDocType]
		if got, want := fmt.Sprint(items), "map[active:true joined:2026-04-01 member_number:2026-04-01 points:48200 sections:[chess go]]"; got != want {
			t.Errorf("issued %s, want %s", got, want)
		}
	})
}

func TestMDocSourceDocuments(t *testing.T) {
	for _, c := range []struct {
		name     string
		elements func(map[string]any) map[string]any
	}{
		{"no mdoc in the answer", func(map[string]any) map[string]any { return nil }},
		{"a data element without a claim", func(e map[string]any) map[string]any { e["height"] = json.Number("180"); return e }},
		{"a mandatory data element missing", func(e map[string]any) map[string]any { delete(e, "family_name"); return e }},
		{"PID metadata from the source", func(e map[string]any) map[string]any { e["issuing_country"] = "BE"; return e }},
		{"a birth date that is not a date", func(e map[string]any) map[string]any { e["birth_date"] = "1 May 1980"; return e }},
		{"a fraction", func(e map[string]any) map[string]any { e["family_name"] = 1.5; return e }},
		{"a birth date in year 0", func(e map[string]any) map[string]any { e["birth_date"] = "0000-01-01"; return e }},
		{"a name that is not text", func(e map[string]any) map[string]any { e["family_name"] = true; return e }},
		{"a name of more than 150 characters", func(e map[string]any) map[string]any { e["family_name"] = strings.Repeat("a", 151); return e }},
		{"a nationality that is not a country code", func(e map[string]any) map[string]any { e["nationality"] = []any{"Nederlandse"}; return e }},
		{"a resident country that is not a country code", func(e map[string]any) map[string]any { e["resident_country"] = "nl"; return e }},
		{"a place of birth with a country that is not a code", func(e map[string]any) map[string]any {
			e["place_of_birth"] = map[string]any{"country": "Netherlands"}
			return e
		}},
		{"a negative sex", func(e map[string]any) map[string]any { e["sex"] = json.Number("-1"); return e }},
		{"a sex as text", func(e map[string]any) map[string]any { e["sex"] = "1"; return e }},
		{"a sex that is no code", func(e map[string]any) map[string]any { e["sex"] = json.Number("7"); return e }},
		{"an empty place of birth", func(e map[string]any) map[string]any { e["place_of_birth"] = map[string]any{}; return e }},
		{"a place of birth with another key", func(e map[string]any) map[string]any {
			e["place_of_birth"] = map[string]any{"locality": "Leeuwarden", "street": "Kerkstraat"}
			return e
		}},
		{"a nationality that is not an array", func(e map[string]any) map[string]any { e["nationality"] = "NL"; return e }},
		{"an empty nationality", func(e map[string]any) map[string]any { e["nationality"] = []any{}; return e }},
		{"a nationality that is not text", func(e map[string]any) map[string]any { e["nationality"] = []any{json.Number("528")}; return e }},
		{"an issuance date that is not a date", func(e map[string]any) map[string]any { e["issuance_date"] = "1 July 2026"; return e }},
		{"an issuing jurisdiction that is not the Document Signer's", func(e map[string]any) map[string]any {
			e["issuing_jurisdiction"] = "NL-ZH"
			return e
		}},
	} {
		t.Run(c.name+" is refused", func(t *testing.T) {
			m := newMDocEnv(t, func(c *x509.Certificate) { c.Subject.Province = []string{"NL-NH"} }, func(cfg *issuance.Config) {
				c := &cfg.Configurations[len(cfg.Configurations)-1]
				for _, name := range []string{"issuing_jurisdiction", "issuance_date", "resident_country", "sex"} {
					c.Claims = append(c.Claims, issuance.Claim{Path: []string{pidDocType, name}})
				}
			})
			m.source.mdoc = c.elements(pidElements())
			_, err := m.svc.CreateOffer(context.Background(), issuance.OfferRequest{Profile: "eudi",
				ConfigurationIDs: []string{mdocConfig}, Subject: map[string]any{"bsn": "1"}})
			if !errors.Is(err, issuance.ErrBadSourceData) {
				t.Errorf("got %v, want ErrBadSourceData", err)
			}
		})
	}
}

// A source answer without any data element is refused, also when no
// element is mandatory and the issuer adds none.
func TestMDocEmptyDocument(t *testing.T) {
	m := newMDocEnv(t, nil, notPID(t))
	m.source.mdocType, m.source.mdoc = membershipDocType, map[string]any{}
	_, err := m.svc.CreateOffer(context.Background(), issuance.OfferRequest{Profile: "eudi",
		ConfigurationIDs: []string{mdocConfig}, Subject: map[string]any{"bsn": "1"}})
	if !errors.Is(err, issuance.ErrBadSourceData) || !strings.Contains(err.Error(), "no data elements") {
		t.Errorf("got %v, want ErrBadSourceData for no data elements", err)
	}
}

// membershipDocType is a doctype that is not the PID's.
const membershipDocType = "org.example.membership.1"

// notPID makes the mdoc configuration one of membershipDocType, with one
// optional element and no PID metadata.
func notPID(t *testing.T) func(*issuance.Config) {
	return func(cfg *issuance.Config) {
		c := &cfg.Configurations[len(cfg.Configurations)-1]
		c.DocType, c.PIDMetadata = membershipDocType, nil
		c.Claims = []issuance.Claim{{Path: []string{membershipDocType, "member_number"}}}
		registerMDoc(t, cfg, membershipDocType)
	}
}

// A disclosure offer with an mdoc is not offered where the mdoc is not:
// the wallet is not asked for its PID for an offer it cannot redeem.
func TestMDocDisclosureOffer(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*issuance.Config)
		nl   bool
	}{
		{"with the PID as an mdoc", func(*issuance.Config) {}, false},
		{"with another mdoc", notPID(t), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := disclosureConfig(t)
			iaca, ds := documentSigner(t, nil)
			withMDoc(t, iaca, ds)(&cfg)
			tc.edit(&cfg)
			cfg.DisclosureOffers[0].ConfigurationIDs = []string{"income", mdocConfig}
			cfg.Profiles[0].UniversalLinkBase = "https://wallet.test/deeplink"
			store := memstore.New()
			svc, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			links := svc.DisclosureOfferLinks()
			if _, ok := links[0].Profiles["nl"]; ok != tc.nl || links[0].Profiles["eudi"].Link == "" {
				t.Errorf("profiles %v, want eudi and nl = %t", slices.Collect(maps.Keys(links[0].Profiles)), tc.nl)
			}
			_, err = svc.DisclosureRequest(context.Background(), tax("nl"), "income-2025")
			if tc.nl && err != nil || !tc.nl && !errors.Is(err, issuance.ErrUnknownOffer) {
				t.Errorf("nl: %v, want ErrUnknownOffer = %t, else a request", err, !tc.nl)
			}
		})
	}
}

// The registration certificate names each type with its format: a wallet
// refuses an offer of a type that is not listed.
func TestMDocRegistrationCertificate(t *testing.T) {
	for name, edit := range map[string]func(*issuance.Config){
		"without the doctype":  func(cfg *issuance.Config) { registerMDoc(t, cfg) },
		"with another doctype": func(cfg *issuance.Config) { registerMDoc(t, cfg, membershipDocType) },
		"with the doctype as a vct": func(cfg *issuance.Config) {
			cfg.Providers[0].RegistrationCertificate = testwallet.RegistrationCertificate(t, registrar(t), orgID("tax"), vct, pidDocType)
		},
	} {
		t.Run(name+" is refused at startup", func(t *testing.T) {
			if err := newMDocConfigError(t, edit); err == nil || !strings.Contains(err.Error(), "does not list doctype") {
				t.Errorf("got %v, want a refusal for the doctype", err)
			}
		})
	}
}

// An attestation that is no PID names its dates in FullDates: the source
// gives text, the mdoc holds a full-date.
func TestMDocFullDates(t *testing.T) {
	withDate := func(cfg *issuance.Config) {
		c := &cfg.Configurations[len(cfg.Configurations)-1]
		c.Claims = append(c.Claims, issuance.Claim{Path: []string{membershipDocType, "joined"}})
		c.FullDates = []string{"joined"}
	}
	env := func(t *testing.T, joined string) mdocEnv {
		m := newMDocEnv(t, nil, notPID(t), withDate)
		m.source.mdocType, m.source.mdoc = membershipDocType, map[string]any{"member_number": "2026-04-01", "joined": joined}
		return m
	}
	t.Run("a named date is a full-date, any other text stays text", func(t *testing.T) {
		m := env(t, "2026-04-01")
		got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
		if got.mdocErr != nil {
			t.Fatal(got.mdocErr)
		}
		items := verifyMDocOf(t, m, got.mdoc.Credentials[0].Credential, membershipDocType).Items[membershipDocType]
		if want := (mdoc.FullDate{Year: 2026, Month: time.April, Day: 1}); items["joined"] != want || items["member_number"] != "2026-04-01" {
			t.Errorf("items %#v", items)
		}
	})
	t.Run("text that is no date is refused", func(t *testing.T) {
		_, err := env(t, "1 April 2026").svc.CreateOffer(context.Background(), issuance.OfferRequest{Profile: "eudi",
			ConfigurationIDs: []string{mdocConfig}, Subject: map[string]any{"bsn": "1"}})
		if !errors.Is(err, issuance.ErrBadSourceData) {
			t.Errorf("got %v, want ErrBadSourceData", err)
		}
	})
}

func TestMDocConfiguration(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*issuance.Config)
	}{
		{"a full_date that is no claim", func(cfg *issuance.Config) {
			cfg.Configurations[len(cfg.Configurations)-1].FullDates = []string{"joined"}
		}},
		{"an SD-JWT VC with a full_date", func(cfg *issuance.Config) {
			cfg.Configurations[0].FullDates = []string{cfg.Configurations[0].Claims[0].Path[0]}
		}},
		{"an mdoc without a Document Signer", func(cfg *issuance.Config) { cfg.Providers[0].DocumentSignerKey = nil }},
		{"a Document Signer key of another certificate", func(cfg *issuance.Config) { cfg.Providers[0].DocumentSignerKey = testpki.NewKey(t) }},
		{"an mdoc claim that is not a namespace and an element", func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.Claims = append(c.Claims, issuance.Claim{Path: []string{"height"}})
		}},
		{"an mdoc with a vct", func(cfg *issuance.Config) { cfg.Configurations[len(cfg.Configurations)-1].VCT = vct + "/pid" }},
		{"an mdoc without a claim for expiry_date", func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.Claims = slices.DeleteFunc(slices.Clone(c.Claims), func(cl issuance.Claim) bool { return cl.Path[1] == "expiry_date" })
		}},
		{"an unknown format", func(cfg *issuance.Config) { cfg.Configurations[0].Format = "jwt_vc_json" }},
		{"an mdoc on a public URL without https", func(cfg *issuance.Config) { cfg.PublicURL = "http://localhost:8080" }},
		{"a Document Signer of another country than the PID's", func(cfg *issuance.Config) {
			cfg.Configurations[len(cfg.Configurations)-1].PIDMetadata = &issuance.PIDMetadata{IssuingAuthority: "GBO Demo", IssuingCountry: "BE"}
		}},
		{"a status certificate without the status list signer extended key usage", func(cfg *issuance.Config) {
			ca := withSigner(t, cfg, nil)
			p := &cfg.Providers[0]
			status := ca.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject})
			p.StatusKey, p.StatusChain = status.Key, status.Chain[:1]
		}},
		{"a status certificate whose next certificate did not issue it", func(cfg *issuance.Config) {
			ca := withSigner(t, cfg, nil)
			p := &cfg.Providers[0]
			stray := testpki.NewRoot(t, "other").Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
			sub := ca.IssueCA(t, "status CA")
			p.StatusKey, p.StatusChain = stray.Key, []*x509.Certificate{stray.Cert, sub.Cert}
		}},
		{"a Document Signer under a CA restricted to status list signing", func(cfg *issuance.Config) {
			withSigner(t, cfg, []asn1.ObjectIdentifier{statuslist.SignerEKU})
		}},
		{"a data element in the PID namespace that the annex does not name", func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.Claims = append(c.Claims, issuance.Claim{Path: []string{pidDocType, "bsn"}})
		}},
		{"a PID data element in a namespace that is not a domestic PID namespace", func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.Claims = append(c.Claims, issuance.Claim{Path: []string{"nl.bsn", "bsn"}})
		}},
		{"a PID whose given_name is not mandatory", func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			for i := range c.Claims {
				if c.Claims[i].Path[1] == "given_name" {
					c.Claims[i].Mandatory = false
				}
			}
		}},
		{"a PID portrait, which the source cannot send", func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.Claims = append(c.Claims, issuance.Claim{Path: []string{pidDocType, "portrait"}})
		}},
		{"an mdoc configuration named ..", func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.ID, c.Scope = "..", "dots"
		}},
		{"pid_metadata on another doctype than the PID's", func(cfg *issuance.Config) {
			c := &cfg.Configurations[len(cfg.Configurations)-1]
			c.DocType = "eu.europa.ec.eudi.pid.2"
			for i := range c.Claims {
				c.Claims[i].Path = []string{c.DocType, c.Claims[i].Path[1]}
			}
		}},
		{"a PID doctype without pid_metadata", func(cfg *issuance.Config) { cfg.Configurations[len(cfg.Configurations)-1].PIDMetadata = nil }},
		{"a Document Signer chain whose next certificate did not issue it", func(cfg *issuance.Config) {
			p := &cfg.Providers[0]
			other := testpki.NewRoot(t, "other").IssueCA(t, "other CA")
			p.DocumentSignerChain = append(p.DocumentSignerChain[:1:1], other.Cert)
		}},
		{"a provider named x5u", func(cfg *issuance.Config) { cfg.Providers[1].Name = "x5u"; cfg.Configurations[1].Provider = "x5u" }},
	} {
		t.Run(c.name+" is refused at startup", func(t *testing.T) {
			if err := newMDocConfigError(t, c.edit); err == nil {
				t.Error("accepted")
			}
		})
	}
	// The status list is trusted through the CA that issued the Document
	// Signer certificate (EAA-6.2.10.1-06.2).
	for _, c := range []struct {
		name string
		edit func(*issuance.Config)
	}{
		{"a status certificate under another root than the Document Signer's", func(cfg *issuance.Config) {
			p := &cfg.Providers[0]
			status := testpki.NewRoot(t, "other").Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
			p.StatusKey, p.StatusChain = status.Key, status.Chain
		}},
		{"a status certificate under another root of the same name, as after a key rollover", func(cfg *issuance.Config) {
			p := &cfg.Providers[0]
			rolled := testpki.NewRootSubject(t, pkix.Name{CommonName: "PID IACA", Country: []string{"NL"}})
			status := rolled.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
			p.StatusKey, p.StatusChain = status.Key, status.Chain
		}},
		{"a status certificate and Document Signer without an authority key identifier", func(cfg *issuance.Config) {
			p := &cfg.Providers[0]
			// Without its subject key identifier the IACA's certificates name
			// no authority key identifier.
			iaca := testpki.NewRootSubject(t, pkix.Name{CommonName: "PID IACA", Country: []string{"NL"}})
			bare := *iaca.Cert
			bare.SubjectKeyId = nil
			iaca.Cert = &bare
			ds := iaca.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID DS", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}})
			status := iaca.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
			p.DocumentSignerKey, p.DocumentSignerChain = ds.Key, ds.Chain
			p.StatusKey, p.StatusChain = status.Key, status.Chain
		}},
		{"a status certificate under the root above the Document Signer's CA", func(cfg *issuance.Config) {
			root := testpki.NewRoot(t, "PID root")
			intermediate := root.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "PID IACA", Country: []string{"NL"}}})
			ds := intermediate.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID DS", Country: []string{"NL"}},
				EKU: []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}})
			p := &cfg.Providers[0]
			status := root.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
			p.DocumentSignerKey, p.DocumentSignerChain = ds.Key, ds.Chain
			p.StatusKey, p.StatusChain = status.Key, status.Chain
		}},
	} {
		t.Run(c.name+" is refused at startup", func(t *testing.T) {
			if err := newMDocConfigError(t, c.edit); err == nil || !strings.Contains(err.Error(), "issued by the CA that issued the document signer") {
				t.Errorf("got %v, want a refusal for the issuer of the status certificate", err)
			}
		})
	}
	t.Run("a Document Signer CA that does not allow status list signing is refused at startup", func(t *testing.T) {
		err := newMDocConfigError(t, func(cfg *issuance.Config) { withSigner(t, cfg, []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}) })
		if err == nil || !strings.Contains(err.Error(), "without status list signing") {
			t.Errorf("got %v, want a refusal for the CA's extended key usage", err)
		}
	})
	t.Run("a Document Signer without digitalSignature is refused at startup", func(t *testing.T) {
		_, err := buildMDocEnv(t, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement })
		if err == nil || !strings.Contains(err.Error(), "document signer certificate must be an end entity with digitalSignature") {
			t.Errorf("got %v, want a refusal for the key usage", err)
		}
	})
	t.Run("a status certificate without digitalSignature is refused at startup", func(t *testing.T) {
		err := newMDocConfigError(t, func(cfg *issuance.Config) {
			ca := withSigner(t, cfg, nil)
			p := &cfg.Providers[0]
			status := ca.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU},
				Template: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement }})
			p.StatusKey, p.StatusChain = status.Key, status.Chain[:1]
		})
		if err == nil || !strings.Contains(err.Error(), "digitalSignature") {
			t.Errorf("got %v, want a refusal for the key usage", err)
		}
	})
	t.Run("a PID issuing authority of more than 150 characters is refused at startup", func(t *testing.T) {
		err := newMDocConfigError(t, func(cfg *issuance.Config) {
			cfg.Configurations[len(cfg.Configurations)-1].PIDMetadata.IssuingAuthority = strings.Repeat("a", 151)
		})
		if err == nil || !strings.Contains(err.Error(), "150") {
			t.Errorf("got %v, want a refusal for the issuing authority", err)
		}
	})
	t.Run("a Document Signer and status certificate under one CA below the IACA are accepted", func(t *testing.T) {
		if _, err := buildMDocEnv(t, nil, func(cfg *issuance.Config) { withSigner(t, cfg, nil) }); err != nil {
			t.Error(err)
		}
	})
	t.Run("a Document Signer without its extended key usage is refused at startup", func(t *testing.T) {
		_, err := buildMDocEnv(t, func(c *x509.Certificate) { c.UnknownExtKeyUsage = nil })
		if err == nil || !strings.Contains(err.Error(), "extended key usage") {
			t.Errorf("got %v, want a refusal for the extended key usage", err)
		}
	})
	t.Run("a status list may be named x5u", func(t *testing.T) {
		if _, err := buildMDocEnv(t, nil, func(cfg *issuance.Config) { cfg.Configurations[0].StatusList = "x5u" }); err != nil {
			t.Errorf("a status list named x5u: %v", err)
		}
	})
	t.Run("a Document Signer without a countryName is refused at startup, also for an mdoc that is no PID", func(t *testing.T) {
		_, err := buildMDocEnv(t, func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "PID DS"} }, notPID(t))
		if err == nil || !strings.Contains(err.Error(), "countryName") {
			t.Errorf("got %v, want a refusal for the countryName", err)
		}
	})
}

func TestMDocDeferred(t *testing.T) {
	t.Run("a deferred SD-JWT VC is issued when the source also answers with the mdoc", func(t *testing.T) {
		iaca, ds := documentSigner(t, nil)
		f := startDeferred(t, newRecordingStore(), nil, deferredOptions{edit: withMDoc(t, iaca, ds)})
		f.src.mu.Lock()
		f.src.available, f.src.mdoc = true, pidElements()
		f.src.mu.Unlock()
		res, err := f.deferredRequest(t)
		if err != nil || len(res.Response.Credentials) != 1 {
			t.Fatalf("deferred = %+v, %v", res, err)
		}
	})
	t.Run("a deferred mdoc ends with its Document Signer certificate", func(t *testing.T) {
		end := time.Now().AddDate(0, 0, 20).Truncate(time.Second)
		iaca, ds := documentSigner(t, func(c *x509.Certificate) { c.NotAfter = end })
		store := newRecordingStore()
		f := startDeferred(t, store, nil, deferredOptions{edit: func(cfg *issuance.Config) {
			withMDoc(t, iaca, ds)(cfg)
			cfg.DisclosureOffers[0].ConfigurationIDs = []string{mdocConfig}
			// With a reference the copy is valid for its days, not 24 hours.
			cfg.Providers[0].ReferencePerLogin = true
		}})
		f.src.mu.Lock()
		f.src.available, f.src.mdoc = true, pidElements()
		f.src.mu.Unlock()
		res, err := f.deferredRequest(t)
		if err != nil || len(res.Response.Credentials) != 1 {
			t.Fatalf("deferred = %+v, %v", res, err)
		}
		v := verifyMDoc(t, mdocEnv{iaca: iaca}, res.Response.Credentials[0].Credential)
		if !v.ValidUntil.Equal(end) {
			t.Errorf("valid until %v, want %v", v.ValidUntil, end)
		}
	})
}

// A deferred mdoc that cannot be issued is refused: the transaction is
// used up. A deferred credential is one document.
func TestMDocDeferredRefusals(t *testing.T) {
	t.Run("an mdoc that cannot be issued is refused, not a server error", func(t *testing.T) {
		iaca, ds := documentSigner(t, nil)
		f := startDeferred(t, newRecordingStore(), nil, deferredOptions{edit: func(cfg *issuance.Config) {
			withMDoc(t, iaca, ds)(cfg)
			cfg.DisclosureOffers[0].ConfigurationIDs = []string{mdocConfig}
		}})
		bad := pidElements()
		delete(bad, "family_name")
		f.src.mu.Lock()
		f.src.available, f.src.mdoc = true, bad
		f.src.mu.Unlock()
		_, err := f.deferredRequest(t)
		refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
	})
	t.Run("two issuable mdocs are refused, as a deferred credential is one document", func(t *testing.T) {
		iaca, ds := documentSigner(t, nil)
		f := startDeferred(t, newRecordingStore(), nil, deferredOptions{edit: func(cfg *issuance.Config) {
			withMDoc(t, iaca, ds)(cfg)
			cfg.DisclosureOffers[0].ConfigurationIDs = []string{mdocConfig}
		}})
		f.src.mu.Lock()
		f.src.available, f.src.mdoc, f.src.extraMDoc = true, pidElements(), pidElements()
		f.src.mu.Unlock()
		_, err := f.deferredRequest(t)
		refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
	})
}

// cwtX5Chain is the x5chain in the protected header of a CWT: one
// certificate as a byte string, more as an array.
func cwtX5Chain(t *testing.T, tok []byte) [][]byte {
	t.Helper()
	var msg cbor.Tag
	if err := cbor.Unmarshal(tok, &msg); err != nil {
		t.Fatal(err)
	}
	parts, ok := msg.Content.([]any)
	if !ok || len(parts) != 4 {
		t.Fatalf("not a COSE_Sign1: %T", msg.Content)
	}
	var protected map[int64]cbor.RawMessage
	if err := cbor.Unmarshal(parts[0].([]byte), &protected); err != nil {
		t.Fatal(err)
	}
	var one []byte
	if err := cbor.Unmarshal(protected[33], &one); err == nil {
		return [][]byte{one}
	}
	var many [][]byte
	if err := cbor.Unmarshal(protected[33], &many); err != nil {
		t.Fatal(err)
	}
	return many
}

// The test PID as the demo runs it: the mdoc configuration the eudi-adapter
// materializes, filled with what the test-pid-source stub gives each mock
// person. Both write the testdata these read.
func TestMDocTestPID(t *testing.T) {
	var configuration struct {
		DocType     string                `json:"doctype"`
		Claims      []issuance.Claim      `json:"claims"`
		PIDMetadata *issuance.PIDMetadata `json:"pid_metadata"`
	}
	readTestdata(t, "../../../eudi-adapter/testdata/test-pid-mdoc-configuration.json", &configuration)
	var persons map[string]map[string]map[string]any
	readTestdata(t, "../../../test-pid-source/testdata/mdoc-pid.json", &persons)
	if len(persons) == 0 || configuration.DocType != pidDocType {
		t.Fatalf("testdata: %d persons, doctype %q", len(persons), configuration.DocType)
	}
	for bsn, attributes := range persons {
		t.Run(bsn, func(t *testing.T) {
			m := newMDocEnv(t, nil, func(cfg *issuance.Config) {
				c := &cfg.Configurations[len(cfg.Configurations)-1]
				c.Claims, c.PIDMetadata = configuration.Claims, configuration.PIDMetadata
			})
			m.source.mdoc = attributes[pidDocType]
			got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil))
			if got.mdocErr != nil {
				t.Fatal(got.mdocErr)
			}
			items := verifyMDoc(t, m, got.mdoc.Credentials[0].Credential).Items[pidDocType]
			for id := range attributes[pidDocType] {
				if _, ok := items[id]; !ok {
					t.Errorf("the mdoc lacks %s", id)
				}
			}
			for _, id := range []string{"issuing_authority", "issuing_country", "expiry_date"} {
				if _, ok := items[id]; !ok {
					t.Errorf("the mdoc lacks the PID metadata %s", id)
				}
			}
		})
	}
}

// The events of an mdoc name its format, so the timeline can tell the
// copies of the two formats apart. The issuer fills it from the event's
// configuration, for the revocations of a wallet status round as well.
func TestMDocEventFormat(t *testing.T) {
	m := newMDocEnv(t, nil)
	if got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), keys(t, 1, nil)); got.mdocErr != nil {
		t.Fatal(got.mdocErr)
	}
	want := map[string]string{"income": "dc+sd-jwt", mdocConfig: "mso_mdoc"}
	seen := map[string]bool{}
	for _, ev := range m.events.ofKind(issuance.EventCredentialIssued) {
		if ev.Format != want[ev.Configuration] {
			t.Errorf("credential_issued of %s: format %q, want %q", ev.Configuration, ev.Format, want[ev.Configuration])
		}
		seen[ev.Configuration] = true
	}
	if !seen["income"] || !seen[mdocConfig] {
		t.Errorf("credential_issued events %v, want both configurations", seen)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := issueBoth(t, m, "other", nil, keys(t, 1, nil), attested{keys: []*ecdsa.PrivateKey{p384}}); got.mdocErr == nil {
		t.Fatal("a P-384 holder key must be refused")
	}
	if ev := lastOf(t, m.events, issuance.EventCredentialRefused); ev.Configuration != mdocConfig || ev.Format != "mso_mdoc" {
		t.Errorf("credential_refused %+v", ev)
	}
}

// In a session with both formats each notification names the configuration
// and format of the credentials it is about, also when the wallet notifies in
// another order than it got them.
func TestMDocNotificationFormat(t *testing.T) {
	m := newMDocEnv(t, nil)
	target := tax("eudi")
	dpopKey := testpki.NewKey(t)
	tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, offerBoth(t, m.walletEnv, target, "ref"), nil, dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, configuration := range []string{"income", mdocConfig} {
		res, err := credentialOf(t, m.walletEnv, target, tok, dpopKey, identifierOf(t, tok, configuration), keys(t, 1, nil))
		if err != nil {
			t.Fatal(err)
		}
		ids[configuration] = res.NotificationID
	}
	for _, want := range []struct{ configuration, format, event string }{
		{mdocConfig, "mso_mdoc", oid4vci.EventCredentialAccepted},
		{"income", "dc+sd-jwt", oid4vci.EventCredentialDeleted},
	} {
		notify(t, m.env, target, tok, dpopKey, ids[want.configuration], want.event)
		if ev := lastOf(t, m.events, issuance.EventNotificationReceived); ev.Configuration != want.configuration || ev.Format != want.format || ev.Notification != want.event {
			t.Errorf("notification_received %+v, want %+v", ev, want)
		}
	}
}

// A notification names the format the credentials were issued in, also after a
// restart that no longer has their configuration, or has another under its ID.
func TestMDocNotificationAfterConfigurationChange(t *testing.T) {
	isMDoc := func(c issuance.CredentialConfiguration) bool { return c.ID == mdocConfig }
	for name, edit := range map[string]func(*issuance.Config){
		"the configuration is removed": func(cfg *issuance.Config) { cfg.Configurations = slices.DeleteFunc(cfg.Configurations, isMDoc) },
		"its ID is for an SD-JWT VC": func(cfg *issuance.Config) {
			cfg.Configurations = slices.DeleteFunc(cfg.Configurations, isMDoc)
			cfg.Configurations[0].ID, cfg.Configurations[0].Scope = mdocConfig, mdocConfig
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMDocEnv(t, nil)
			target := tax("eudi")
			dpopKey := testpki.NewKey(t)
			tok, err := tokenWith(t, m.walletEnv, target, oid4vci.GrantPreAuthorizedCode, offerBoth(t, m.walletEnv, target, "ref"), nil, dpopKey)
			if err != nil {
				t.Fatal(err)
			}
			res, err := credentialOf(t, m.walletEnv, target, tok, dpopKey, identifierOf(t, tok, mdocConfig), keys(t, 1, nil))
			if err != nil {
				t.Fatal(err)
			}
			m.svc = m.restart(t, edit)
			notify(t, m.env, target, tok, dpopKey, res.NotificationID, oid4vci.EventCredentialAccepted)
			if ev := lastOf(t, m.events, issuance.EventNotificationReceived); ev.Configuration != mdocConfig || ev.Format != "mso_mdoc" {
				t.Errorf("notification_received %+v", ev)
			}
		})
	}
}

// readTestdata decodes a testdata file of another service as the source
// client decodes an answer: numbers as json.Number.
func readTestdata(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}
