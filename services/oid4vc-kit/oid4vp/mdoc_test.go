package oid4vp_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

const (
	mdocType      = "eu.europa.ec.eudi.pid.1"
	mdocNS        = mdocType
	mdocStatusURI = "https://status.test/pid-mdoc"
	// mdocIdentifiersURI is the identifier list.
	mdocIdentifiersURI = "https://status.test/pid-mdoc-identifiers"
	mdocIndex          = 5
	responseURI        = "https://verifier.test/response/s1"
)

// mdocFixture is the fixture with a session asking for the family_name of
// an mdoc PID, an mdoc issuer the verifier trusts (anchor "mdoc") and its
// status list in CWT form.
type mdocFixture struct {
	*fixture
	root, ds, status testpki.Cert
	cwts             map[string][]byte
}

func newMDocFixture(t *testing.T) *mdocFixture {
	t.Helper()
	f := &mdocFixture{fixture: newFixture(t), cwts: map[string][]byte{}}
	f.root, f.ds, f.status = mdocSigners(t, "mdoc root")
	f.session.Query = mdocQuery([]string{mdocNS, "family_name"})
	f.session.ResponseURI = responseURI
	f.verifier.Anchors = append(f.verifier.Anchors, x5c.NewAnchors("mdoc", f.root.Cert))
	f.verifier.FetchStatusCWT = func(_ context.Context, uri, mediaType string) ([]byte, error) {
		want := statuslist.CWTMediaType
		if uri == mdocIdentifiersURI {
			want = statuslist.IdentifierListMediaType
		}
		if mediaType != want {
			return nil, fmt.Errorf("%s asked for as %s", uri, mediaType)
		}
		if tok, ok := f.cwts[uri]; ok {
			return tok, nil
		}
		return nil, errors.New("unreachable")
	}
	f.cwts[mdocStatusURI] = f.statusCWT(t, f.status, nil)
	return f
}

// mdocSigners returns a root with a document signer and a status list
// signer under it, in the Netherlands.
func mdocSigners(t *testing.T, cn string) (root, signer, status testpki.Cert) {
	t.Helper()
	root = testpki.NewRootSubject(t, pkix.Name{CommonName: cn, Country: []string{"NL"}})
	signer = root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID signer", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{oid4vp.CredentialSignerEKU}})
	status = root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID status", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
	return root, signer, status
}

func mdocQuery(paths ...[]string) oid4vp.Query {
	claims := make([]oid4vp.ClaimQuery, len(paths))
	for i, p := range paths {
		claims[i] = oid4vp.ClaimQuery{Path: p}
	}
	return oid4vp.Query{Credentials: []oid4vp.CredentialQuery{{
		ID: "pid", Format: mdoc.Format, Meta: oid4vp.Meta{DocTypeValue: mdocType}, Claims: claims,
	}}}
}

func (f *mdocFixture) statusCWT(t *testing.T, signer testpki.Cert, revoked []int) []byte {
	t.Helper()
	tok, err := statuslist.SignCWT(statuslist.Token{URI: mdocStatusURI, IssuedAt: f.now, Expires: f.now.Add(23 * time.Hour), Size: 64, Revoked: revoked}, signer.Key, signer.Chain)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// mdocOptions shape the mdoc the fixture issues.
type mdocOptions struct {
	signer     *testpki.Cert
	validUntil time.Time
	noStatus   bool
}

// issue issues an mdoc PID with family_name, given_name and birth_date.
func (f *mdocFixture) issue(t *testing.T, o mdocOptions) []byte {
	t.Helper()
	signer := f.ds
	if o.signer != nil {
		signer = *o.signer
	}
	if o.validUntil.IsZero() {
		o.validUntil = f.now.Add(12 * time.Hour)
	}
	d := mdoc.Document{
		DocType: mdocType,
		Items: []mdoc.Item{
			{NameSpace: mdocNS, ID: "family_name", Value: "Jansen"},
			{NameSpace: mdocNS, ID: "given_name", Value: "Frouke"},
			{NameSpace: mdocNS, ID: "birth_date", Value: mdoc.FullDate{Year: 2000, Month: time.March, Day: 24}},
		},
		Signed: f.now, ValidFrom: f.now, ValidUntil: o.validUntil, DeviceKey: &f.holder.PublicKey,
	}
	if !o.noStatus {
		d.Status = &statuslist.Reference{URI: mdocStatusURI, Index: mdocIndex}
	}
	raw, err := mdoc.Issue(d, signer.Key, signer.Chain)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// transcript is the session transcript of the fixture's session, or of one
// changed by change.
func (f *mdocFixture) transcript(t *testing.T, change func(clientID, nonce, responseURI *string, key *jose.JSONWebKey)) []byte {
	t.Helper()
	clientID, nonce, uri, key := f.session.ClientID, f.session.Nonce, f.session.ResponseURI, f.session.Key.PublicJWK()
	if change != nil {
		change(&clientID, &nonce, &uri, &key)
	}
	thumbprint, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	st, err := mdoc.OpenID4VPSessionTranscript(clientID, nonce, thumbprint, uri)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// presentation discloses keep of issued for the fixture's session.
func (f *mdocFixture) presentation(t *testing.T, issued []byte, keep ...string) testwallet.MDocPresentation {
	t.Helper()
	return testwallet.MDocPresentation{IssuerSigned: issued, DocType: mdocType, Keep: map[string][]string{mdocNS: keep},
		Key: f.holder, SessionTranscript: f.transcript(t, nil)}
}

func (f *mdocFixture) respondMDoc(t *testing.T, p testwallet.MDocPresentation) string {
	t.Helper()
	return f.respond(t, f.body(p.VPToken(t)))
}

// K1: a DeviceResponse with the asked element, signed by the device key
// over this session, gives the element, the holder key, the anchor and the
// status; ES256 and ESP256 both sign a device authentication.
func TestMDocValidResponse(t *testing.T) {
	f := newMDocFixture(t)
	for _, alg := range []int64{-7, -9} {
		p := f.presentation(t, f.issue(t, mdocOptions{}), "family_name")
		p.Alg = alg
		d, err := f.verify(f.respondMDoc(t, p))
		if err != nil {
			t.Fatalf("alg %d: %v", alg, err)
		}
		if d.Items[mdocNS]["family_name"] != "Jansen" || len(d.Items[mdocNS]) != 1 || d.Anchor != "mdoc" ||
			d.Issuer == nil || d.Status != oid4vp.StatusValid || !d.HolderKey.Equal(&f.holder.PublicKey) || d.Claims != nil {
			t.Fatalf("alg %d: %+v", alg, d)
		}
	}
}

// K2: the device signature covers the session transcript: one for another
// client_id, nonce, response_uri or response encryption key is refused.
func TestMDocSessionTranscript(t *testing.T) {
	f := newMDocFixture(t)
	other, err := oid4vp.NewResponseKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(clientID, nonce, uri *string, key *jose.JSONWebKey){
		"client_id":           func(c, _, _ *string, _ *jose.JSONWebKey) { *c = "x509_hash:other" },
		"nonce":               func(_, n, _ *string, _ *jose.JSONWebKey) { *n = "nonce-2" },
		"response_uri":        func(_, _, u *string, _ *jose.JSONWebKey) { *u = "https://verifier.test/response/s2" },
		"response encryption": func(_, _, _ *string, k *jose.JSONWebKey) { *k = other.PublicJWK() },
	} {
		p := f.presentation(t, f.issue(t, mdocOptions{}), "family_name")
		p.SessionTranscript = f.transcript(t, change)
		f.mustRefuse(t, "another "+name, "deviceSignature does not verify", f.respondMDoc(t, p))
	}
}

// K3 and K4: only a signature by the MSO's device key counts; a device MAC
// is refused.
func TestMDocDeviceAuthentication(t *testing.T) {
	f := newMDocFixture(t)
	p := f.presentation(t, f.issue(t, mdocOptions{}), "family_name")
	p.Key = testpki.NewKey(t)
	f.mustRefuse(t, "another key", "deviceSignature does not verify", f.respondMDoc(t, p))
	p = f.presentation(t, f.issue(t, mdocOptions{}), "family_name")
	p.MAC = true
	f.mustRefuse(t, "a device MAC", "device MAC is not accepted", f.respondMDoc(t, p))
	p = f.presentation(t, f.issue(t, mdocOptions{}), "family_name")
	p.Alg = -35
	f.mustRefuse(t, "ES384", "ES256 or ESP256", f.respondMDoc(t, p))
}

// K5, K6 and K7: the document is of the doctype asked for, with every
// element asked for and no other.
func TestMDocElements(t *testing.T) {
	f := newMDocFixture(t)
	p := f.presentation(t, f.issue(t, mdocOptions{}), "family_name")
	p.ResponseDocType = "org.iso.18013.5.1.mDL"
	f.mustRefuse(t, "a document of another doctype", "docType", f.respondMDoc(t, p))

	f.session.Query = mdocQuery([]string{mdocNS, "family_name"}, []string{mdocNS, "given_name"})
	f.mustRefuse(t, "an element asked for left out", "is not disclosed", f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{}), "family_name")))

	f.session.Query = mdocQuery([]string{mdocNS, "family_name"})
	f.mustRefuse(t, "an element not asked for", "disclosed but not asked for",
		f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{}), "family_name", "given_name")))

	f.session.Query = mdocQuery([]string{mdocNS, "family_name"})
	f.session.Query.Credentials[0].Meta.DocTypeValue = "org.iso.18013.5.1.mDL"
	f.mustRefuse(t, "a PID where an mDL is asked for", "docType", f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{}), "family_name")))
}

// K8: a response with a status other than OK, errors, device-signed
// elements, or not exactly one document is refused.
func TestMDocResponseShape(t *testing.T) {
	f := newMDocFixture(t)
	for name, tc := range map[string]struct {
		change func(*testwallet.MDocPresentation)
		want   string
	}{
		"status 10":       {func(p *testwallet.MDocPresentation) { p.Status = 10 }, "status is not 0"},
		"version 2.0":     {func(p *testwallet.MDocPresentation) { p.Version = "2.0" }, "version must be"},
		"document errors": {func(p *testwallet.MDocPresentation) { p.DocumentErrors = true }, "documentErrors"},
		"element errors":  {func(p *testwallet.MDocPresentation) { p.ElementErrors = true }, "element errors"},
		"two documents":   {func(p *testwallet.MDocPresentation) { p.Documents = 2 }, "exactly one document"},
		"device-signed elements": {func(p *testwallet.MDocPresentation) {
			p.DeviceItems = map[string]map[string]any{mdocNS: {"family_name": "Jansen"}}
		}, "device-signed data elements"},
	} {
		p := f.presentation(t, f.issue(t, mdocOptions{}), "family_name")
		tc.change(&p)
		f.mustRefuse(t, name, tc.want, f.respondMDoc(t, p))
	}
	f.mustRefuse(t, "not base64url", "not base64url", f.respond(t, f.body("not base64url!")))
}

// K9: the mdoc chains to a trusted anchor and its signer is a document
// signer.
func TestMDocIssuerTrust(t *testing.T) {
	f := newMDocFixture(t)
	_, untrusted, _ := mdocSigners(t, "untrusted root")
	f.mustRefuse(t, "a signer under an untrusted root", "chain", f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{signer: &untrusted}), "family_name")))
	noEKU := f.root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID signer", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
	// The issuing code refuses such a signer, so the MSO is signed by hand.
	issued := testwallet.ResignMSO(t, f.issue(t, mdocOptions{}), noEKU.Key, noEKU.Chain, func(map[string]any) {})
	f.mustRefuse(t, "a signer without the document signer EKU", "extended key usage", f.respondMDoc(t, f.presentation(t, issued, "family_name")))
}

// K10: the status of the copy. With ReportStatus a revoked or expired copy
// is reported; without, both are refused. An unreachable list is refused
// either way, as is a list not signed under the document signer's issuer.
func TestMDocStatus(t *testing.T) {
	f := newMDocFixture(t)
	respond := func(o mdocOptions) string {
		return f.respondMDoc(t, f.presentation(t, f.issue(t, o), "family_name"))
	}
	later := f.now.Add(13 * time.Hour)

	f.cwts[mdocStatusURI] = f.statusCWT(t, f.status, []int{mdocIndex})
	if _, err := f.verify(respond(mdocOptions{})); !errors.Is(err, oid4vp.ErrRevoked) {
		t.Errorf("revoked: %v", err)
	}
	f.cwts[mdocStatusURI] = f.statusCWT(t, f.status, nil)
	if _, err := f.verifier.VerifyResponse(context.Background(), respond(mdocOptions{}), f.session, later); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}

	f.verifier.ReportStatus = true
	f.cwts[mdocStatusURI] = f.statusCWT(t, f.status, []int{mdocIndex})
	if d, err := f.verify(respond(mdocOptions{})); err != nil || d.Status != oid4vp.StatusRevoked {
		t.Errorf("revoked, reported: %+v %v", d, err)
	}
	f.cwts[mdocStatusURI] = f.statusCWT(t, f.status, nil)
	if d, err := f.verifier.VerifyResponse(context.Background(), respond(mdocOptions{}), f.session, later); err != nil || d.Status != oid4vp.StatusExpired {
		t.Errorf("expired, reported: %+v %v", d, err)
	}

	delete(f.cwts, mdocStatusURI)
	if _, err := f.verify(respond(mdocOptions{})); !errors.Is(err, oid4vp.ErrStatusUnavailable) {
		t.Errorf("unreachable: %v", err)
	}
	_, _, otherStatus := mdocSigners(t, "other root")
	f.cwts[mdocStatusURI] = f.statusCWT(t, otherStatus, nil)
	f.mustRefuse(t, "a status list under another root", "chain", respond(mdocOptions{}))
	// EAA-6.2.10.1-06.2: the top certificate of the list's chain is signed
	// by the document signer's CA; the list signer may sit under a CA of
	// its own.
	intermediate := f.root.IssueCA(t, "status CA")
	f.cwts[mdocStatusURI] = f.statusCWT(t, intermediate.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID status"}, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}}), nil)
	if d, err := f.verify(respond(mdocOptions{})); err != nil || d.Status != oid4vp.StatusValid {
		t.Errorf("a status list signer under a CA of the document signer's CA: %+v %v", d, err)
	}
}

// A document signer under an intermediate CA: the status list is signed by
// a certificate of that CA and carries only its own certificate, as the
// credential issuer sends it.
func TestMDocStatusUnderIntermediate(t *testing.T) {
	f := newMDocFixture(t)
	ca := f.root.IssueCA(t, "PID CA")
	ds := ca.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID signer", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{oid4vp.CredentialSignerEKU}})
	status := ca.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID status", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
	status.Chain = status.Chain[:1]
	f.cwts[mdocStatusURI] = f.statusCWT(t, status, nil)
	if d, err := f.verify(f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{signer: &ds}), "family_name"))); err != nil || d.Status != oid4vp.StatusValid {
		t.Errorf("status under the signer's CA: %+v %v", d, err)
	}
	f.cwts[mdocStatusURI] = f.statusCWT(t, f.status, nil)
	f.mustRefuse(t, "a status list signed under the root", "chain", f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{signer: &ds}), "family_name")))
}

// A status_list naming a certificate: the list chains to that certificate
// (EAA-6.2.10.1-06.1.1), and not to the document signer's CA.
func TestMDocStatusCertificate(t *testing.T) {
	f := newMDocFixture(t)
	other, _, status := mdocSigners(t, "status root")
	withCertificate := f.withStatus(t, map[string]any{"status_list": map[string]any{"idx": mdocIndex, "uri": mdocStatusURI, "certificate": other.Cert.Raw}})
	f.cwts[mdocStatusURI] = f.statusCWT(t, status, nil)
	if d, err := f.verify(withCertificate); err != nil || d.Status != oid4vp.StatusValid {
		t.Errorf("a list under the named certificate: %+v %v", d, err)
	}
	f.cwts[mdocStatusURI] = f.statusCWT(t, f.status, nil)
	f.mustRefuse(t, "a list under the document signer's CA", "chain", withCertificate)
}

// A verifier that only asks for mdocs needs only the CWT status fetcher.
func TestMDocOnlyVerifier(t *testing.T) {
	f := newMDocFixture(t)
	f.verifier.FetchStatus = nil
	if _, err := f.verify(f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{}), "family_name"))); err != nil {
		t.Errorf("mdoc only: %v", err)
	}
}

// Without a status reference a copy valid for at most 24 hours is short
// lived when the verifier accepts that, as for an SD-JWT VC; a longer one
// is refused.
func TestMDocShortLived(t *testing.T) {
	f := newMDocFixture(t)
	f.mustRefuse(t, "not accepted", "no status list reference", f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{noStatus: true}), "family_name")))
	f.verifier.AcceptShortLived = true
	if d, err := f.verify(f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{noStatus: true}), "family_name"))); err != nil || d.Status != oid4vp.StatusShortLived {
		t.Errorf("short lived: %+v %v", d, err)
	}
	// A document signer valid long enough for a copy of 25 hours.
	lasting := f.root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID signer", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{oid4vp.CredentialSignerEKU},
		Template: func(c *x509.Certificate) { c.NotAfter = f.now.Add(48 * time.Hour) }})
	long := mdocOptions{noStatus: true, validUntil: f.now.Add(25 * time.Hour), signer: &lasting}
	f.mustRefuse(t, "longer than 24 hours", "valid for more than 24 hours", f.respondMDoc(t, f.presentation(t, f.issue(t, long), "family_name")))
}

// withStatus issues an mdoc whose MSO has these status mechanisms.
func (f *mdocFixture) withStatus(t *testing.T, status map[string]any) string {
	t.Helper()
	issued := testwallet.ResignMSO(t, f.issue(t, mdocOptions{}), f.ds.Key, f.ds.Chain, func(m map[string]any) { m["status"] = status })
	return f.respondMDoc(t, f.presentation(t, issued, "family_name"))
}

var (
	copyID      = []byte{0xa1, 0xb2}
	statusRef   = map[string]any{"idx": mdocIndex, "uri": mdocStatusURI}
	identifiers = map[string]any{"id": copyID, "uri": mdocIdentifiersURI}
)

// A copy with only an identifier list is valid while its identifier is not on
// the list, and revoked once it is (EAA-6.2.10.1-10.1).
func TestMDocIdentifierList(t *testing.T) {
	f := newMDocFixture(t)
	f.verifier.ReportStatus = true
	response := f.withStatus(t, map[string]any{"identifier_list": identifiers})
	f.cwts[mdocIdentifiersURI] = testwallet.IdentifierList(t, mdocIdentifiersURI, f.now, f.status, []byte{0xff})
	if d, err := f.verify(response); err != nil || d.Status != oid4vp.StatusValid {
		t.Errorf("not on the list: %+v %v", d, err)
	}
	f.cwts[mdocIdentifiersURI] = testwallet.IdentifierList(t, mdocIdentifiersURI, f.now, f.status, []byte{0xff}, copyID)
	if d, err := f.verify(response); err != nil || d.Status != oid4vp.StatusRevoked {
		t.Errorf("on the list: %+v %v", d, err)
	}
	f.verifier.ReportStatus = false
	if _, err := f.verify(response); !errors.Is(err, oid4vp.ErrRevoked) {
		t.Errorf("on the list, not reported: %v", err)
	}
	delete(f.cwts, mdocIdentifiersURI)
	if _, err := f.verify(response); !errors.Is(err, oid4vp.ErrStatusUnavailable) {
		t.Errorf("unreachable: %v", err)
	}
}

// The identifier list chains to the document signer's CA, or to the
// certificate that identifier_list names (EAA-6.2.10.1-06).
func TestMDocIdentifierListTrust(t *testing.T) {
	f := newMDocFixture(t)
	other, _, otherStatus := mdocSigners(t, "other root")
	underCA := testwallet.IdentifierList(t, mdocIdentifiersURI, f.now, f.status)
	underOther := testwallet.IdentifierList(t, mdocIdentifiersURI, f.now, otherStatus)
	unnamed := f.withStatus(t, map[string]any{"identifier_list": identifiers})
	named := f.withStatus(t, map[string]any{"identifier_list": map[string]any{"id": copyID, "uri": mdocIdentifiersURI, "certificate": other.Cert.Raw}})
	for name, c := range map[string]struct {
		list     []byte
		response string
		ok       bool
	}{
		"no certificate named, under the document signer's CA":      {underCA, unnamed, true},
		"no certificate named, under another root":                  {underOther, unnamed, false},
		"another certificate named, under that certificate":         {underOther, named, true},
		"another certificate named, under the document signer's CA": {underCA, named, false},
	} {
		f.cwts[mdocIdentifiersURI] = c.list
		if c.ok {
			if _, err := f.verify(c.response); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		} else {
			f.mustRefuse(t, name, "chain", c.response)
		}
	}
}

// With a status list and an identifier list in one MSO both count: revoked by
// either is revoked, and a list that cannot be read is a refusal.
func TestMDocStatusListAndIdentifierList(t *testing.T) {
	f := newMDocFixture(t)
	f.verifier.ReportStatus = true
	response := f.withStatus(t, map[string]any{"status_list": statusRef, "identifier_list": identifiers})
	status := map[string][]byte{"valid": f.statusCWT(t, f.status, nil), "revoked": f.statusCWT(t, f.status, []int{mdocIndex})}
	ids := map[string][]byte{"valid": testwallet.IdentifierList(t, mdocIdentifiersURI, f.now, f.status),
		"revoked": testwallet.IdentifierList(t, mdocIdentifiersURI, f.now, f.status, copyID)}
	for _, c := range []struct{ status, identifiers, want string }{
		{"valid", "valid", oid4vp.StatusValid},
		{"revoked", "valid", oid4vp.StatusRevoked},
		{"valid", "revoked", oid4vp.StatusRevoked},
		{"revoked", "revoked", oid4vp.StatusRevoked},
		{"valid", "unreachable", ""},
		{"unreachable", "valid", ""},
		// The status list comes first: revoked there needs no identifier
		// list, and without it the identifier list does not decide.
		{"revoked", "unreachable", oid4vp.StatusRevoked},
		{"unreachable", "revoked", ""},
	} {
		t.Run(c.status+" on the status list, "+c.identifiers+" on the identifier list", func(t *testing.T) {
			f.cwts = map[string][]byte{}
			if tok, ok := status[c.status]; ok {
				f.cwts[mdocStatusURI] = tok
			}
			if tok, ok := ids[c.identifiers]; ok {
				f.cwts[mdocIdentifiersURI] = tok
			}
			d, err := f.verify(response)
			if c.want == "" {
				if !errors.Is(err, oid4vp.ErrStatusUnavailable) {
					t.Errorf("%+v %v, want ErrStatusUnavailable", d, err)
				}
			} else if err != nil || d.Status != c.want {
				t.Errorf("%+v %v, want %s", d, err, c.want)
			}
		})
	}
}

// A copy whose only status is a mechanism this verifier does not know has a
// status it cannot check, and is refused.
func TestMDocUnknownStatusMechanism(t *testing.T) {
	f := newMDocFixture(t)
	f.verifier.ReportStatus, f.verifier.AcceptShortLived = true, true
	f.mustRefuse(t, "unknown mechanism", "status mechanisms [future] are not supported", f.withStatus(t, map[string]any{"future": "x"}))
}

// The request object for an mdoc asks for its doctype and namespaced
// elements, and names the device signature algorithms.
func TestMDocRequestObject(t *testing.T) {
	f := newMDocFixture(t)
	r := f.request(oid4vp.RegistrationJWT)
	r.Session = f.session
	r.ResponseURI = responseURI
	signed, err := f.signer.Sign(r)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.ParseSigned(signed, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := tok.Claims(&f.wrpac.Key.PublicKey, &c); err != nil {
		t.Fatal(err)
	}
	var want any
	_ = json.Unmarshal([]byte(`{"credentials":[{"id":"pid","format":"mso_mdoc","meta":{"doctype_value":"eu.europa.ec.eudi.pid.1"},"claims":[{"path":["eu.europa.ec.eudi.pid.1","family_name"]}]}]}`), &want)
	if !reflect.DeepEqual(c["dcql_query"], want) {
		t.Errorf("dcql_query %v", c["dcql_query"])
	}
	formats, _ := json.Marshal(c["client_metadata"].(map[string]any)["vp_formats_supported"])
	if string(formats) != `{"mso_mdoc":{"deviceauth_alg_values":[-7,-9],"issuerauth_alg_values":[-7]}}` {
		t.Errorf("vp_formats_supported %s", formats)
	}

	for name, mutate := range map[string]func(r *oid4vp.Request){
		"another response_uri":    func(r *oid4vp.Request) { r.ResponseURI = "https://verifier.test/response/other" },
		"no session response_uri": func(r *oid4vp.Request) { r.Session.ResponseURI = "" },
		"vct_values":              func(r *oid4vp.Request) { r.Session.Query.Credentials[0].Meta.VCTValues = []string{pidType} },
		"no doctype_value":        func(r *oid4vp.Request) { r.Session.Query.Credentials[0].Meta.DocTypeValue = "" },
		"a path of one":           func(r *oid4vp.Request) { r.Session.Query = mdocQuery([]string{"family_name"}) },
		"another format":          func(r *oid4vp.Request) { r.Session.Query.Credentials[0].Format = "jwt_vc_json" },
	} {
		r := f.request(oid4vp.RegistrationJWT)
		r.Session, r.ResponseURI = f.session, responseURI
		r.Session.Query = mdocQuery([]string{mdocNS, "family_name"})
		mutate(&r)
		if _, err := f.signer.Sign(r); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	noCWT := f.verifier
	noCWT.FetchStatusCWT = nil
	if _, err := noCWT.VerifyResponse(context.Background(), f.respondMDoc(t, f.presentation(t, f.issue(t, mdocOptions{}), "family_name")), f.session, f.now); err == nil ||
		!strings.Contains(err.Error(), "no status fetcher for an mdoc") {
		t.Errorf("a verifier without a CWT status fetcher: %v", err)
	}
}
