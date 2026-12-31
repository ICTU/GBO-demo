package httpapi_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/http"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

// One status list URI serves the list as a JWT and, to a client that
// accepts it, as a CWT (the format of the mdocs' lists).
func TestStatusListFormats(t *testing.T) {
	f := newFixture(t)
	uri := f.public.URL + "/status/tax/income"
	t.Run("without a CWT in Accept the list is a JWT", func(t *testing.T) {
		status, _, h := get(t, uri, "")
		if status != http.StatusOK || h.Get("Content-Type") != "application/statuslist+jwt" || h.Get("Vary") != "Accept" {
			t.Errorf("status %d, content type %q, vary %q", status, h.Get("Content-Type"), h.Get("Vary"))
		}
	})
	t.Run("a client that accepts a CWT gets the list as a CWT", func(t *testing.T) {
		status, body, h := get(t, uri, "application/statuslist+jwt;q=0.5, application/statuslist+cwt")
		if status != http.StatusOK || h.Get("Content-Type") != statuslist.CWTMediaType {
			t.Fatalf("status %d, content type %q", status, h.Get("Content-Type"))
		}
		if _, err := statuslist.VerifyCWT([]byte(body), uri, []x5c.Anchors{x5c.NewAnchors("issuer", f.issuerRoot.Cert)}, time.Now()); err != nil {
			t.Error(err)
		}
	})
	t.Run("a CWT with q=0 is not accepted", func(t *testing.T) {
		if _, _, h := get(t, uri, "application/statuslist+cwt;q=0, application/statuslist+jwt"); h.Get("Content-Type") != "application/statuslist+jwt" {
			t.Errorf("content type %q", h.Get("Content-Type"))
		}
	})
	t.Run("a CWT is accepted in a second Accept field", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, uri, nil)
		req.Header.Add("Accept", "application/statuslist+jwt;q=0")
		req.Header.Add("Accept", statuslist.CWTMediaType)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.Header.Get("Content-Type") != statuslist.CWTMediaType {
			t.Errorf("content type %q", resp.Header.Get("Content-Type"))
		}
	})
	t.Run("an unknown list is not found in either format", func(t *testing.T) {
		if status, _, _ := get(t, f.public.URL+"/status/tax/nothing", statuslist.CWTMediaType); status != http.StatusNotFound {
			t.Errorf("status %d", status)
		}
	})
}

// The x5u of an mdoc names where its Document Signer certificate is.
func TestDocumentSignerCertificate(t *testing.T) {
	const ns = "org.example.membership.1"
	var ds testpki.Cert
	f := newFixtureWith(t, func(f *fixture, cfg *issuance.Config) {
		// Under the root of the tax provider's status certificate, as the
		// issuer requires; an mdoc needs an https public URL.
		ds = f.issuerRoot.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID DS", Country: []string{"NL"}},
			EKU: []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}})
		cfg.PublicURL = "https://issuer.test"
		cfg.Providers[0].DocumentSignerKey, cfg.Providers[0].DocumentSignerChain = ds.Key, ds.Chain
		cfg.Providers[0].RegistrationCertificate = testwallet.MDocRegistrationCertificate(t,
			testpki.NewRoot(t, "registrar root").Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "registrar"}}), "NTRNL-tax", []string{cfg.Configurations[0].VCT}, []string{ns})
		cfg.Configurations = append(cfg.Configurations, issuance.CredentialConfiguration{
			ID: "pid-mdoc", Provider: "tax", Format: issuance.FormatMDoc, DocType: ns, Scope: "pid-mdoc", ValidDays: 365,
			StatusList: "pid-mdoc", Display: []issuance.Display{{Name: "PID", Locale: "en"}},
			Claims: []issuance.Claim{{Path: []string{ns, "family_name"}, Mandatory: true}},
		})
	})
	t.Run("it is served as application/pkix-cert", func(t *testing.T) {
		status, body, h := get(t, f.public.URL+"/x5u/tax/pid-mdoc", "")
		if status != http.StatusOK || h.Get("Content-Type") != "application/pkix-cert" {
			t.Fatalf("status %d, content type %q", status, h.Get("Content-Type"))
		}
		if cert, err := x509.ParseCertificate([]byte(body)); err != nil || !cert.Equal(ds.Cert) {
			t.Errorf("served another certificate: %v", err)
		}
	})
	for _, path := range []string{"/x5u/tax/income", "/x5u/civil/pid-mdoc", "/x5u/tax/nothing"} {
		t.Run(path+" is not found", func(t *testing.T) {
			if status, _, _ := get(t, f.public.URL+path, ""); status != http.StatusNotFound {
				t.Errorf("status %d", status)
			}
		})
	}
}
