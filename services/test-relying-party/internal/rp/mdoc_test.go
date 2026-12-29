package rp_test

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/test-relying-party/internal/rp"
)

// mdocPID issues an mdoc PID bound to holder, with status index idx.
func (f *fixture) mdocPID(t *testing.T, holder *ecdsa.PrivateKey, idx int) []byte {
	t.Helper()
	now := f.clock.Now()
	raw, err := mdoc.Issue(mdoc.Document{DocType: pidDocType, Items: []mdoc.Item{
		{NameSpace: pidDocType, ID: "family_name", Value: "Jansen"},
		{NameSpace: pidDocType, ID: "given_name", Value: "Frouke"},
	}, Signed: now, ValidFrom: now, ValidUntil: now.Add(12 * time.Hour), DeviceKey: &holder.PublicKey,
		Status: &statuslist.Reference{URI: mdocStatusURI, Index: idx}}, f.ds.Key, f.ds.Chain)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// presentMDoc answers r with issued, disclosing the elements keep, signed
// by holder over r's session transcript.
func presentMDoc(t *testing.T, r request, issued []byte, holder *ecdsa.PrivateKey, keep ...string) int {
	t.Helper()
	key := r.ClientMetadata.JWKS.Keys[0]
	thumbprint, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	st, err := mdoc.OpenID4VPSessionTranscript(r.ClientID, r.Nonce, thumbprint, r.ResponseURI)
	if err != nil {
		t.Fatal(err)
	}
	token := testwallet.MDocPresentation{IssuerSigned: issued, DocType: pidDocType, Keep: map[string][]string{pidDocType: keep},
		Key: holder, SessionTranscript: st}.VPToken(t)
	body, err := json.Marshal(map[string]any{"vp_token": map[string]any{"attestation": []string{token}}, "state": r.State})
	if err != nil {
		t.Fatal(err)
	}
	return post(t, r.ResponseURI, url.Values{"response": {testwallet.EncryptRequest(t, body, key, jose.A128GCM, nil)}})
}

func (f *fixture) createMDoc(t *testing.T, party string, elements ...string) rp.Created {
	t.Helper()
	paths := make([][]string, len(elements))
	for i, e := range elements {
		paths[i] = []string{pidDocType, e}
	}
	c, err := f.svc.Create(rp.PresentationRequest{RelyingParty: party, Credential: "pid-mdoc", Claims: paths})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// R2: the request object for an mdoc asks with DCQL for an mso_mdoc of
// the doctype, with the chosen [namespace, element] paths.
func TestMDocRequest(t *testing.T) {
	f := newFixture(t)
	r, status := fetch(t, f.createMDoc(t, "a", "given_name"))
	if status != http.StatusOK {
		t.Fatalf("request object: %d", status)
	}
	q := r.DCQL.Credentials[0]
	if q.Format != mdoc.Format || q.Meta.DocTypeValue != pidDocType || len(q.Meta.VCTValues) != 0 ||
		len(q.Claims) != 1 || strings.Join(q.Claims[0].Path, "|") != pidDocType+"|given_name" {
		t.Errorf("dcql_query = %+v", q)
	}
	if _, err := f.svc.Create(rp.PresentationRequest{RelyingParty: "a", Credential: "pid-mdoc", Claims: [][]string{{"given_name"}}}); err == nil {
		t.Error("an element without its namespace must be refused")
	}
}

// R3: a presented mdoc gives an event with its format and doctype, the
// element identifiers asked for, and the fingerprint of its device key,
// as the issuer names the copy; a revoked copy is presented with that
// status.
func TestMDocPresented(t *testing.T) {
	f := newFixture(t)
	key := testpki.NewKey(t)
	c := f.createMDoc(t, "b", "family_name")
	r, _ := fetch(t, c)
	if status := presentMDoc(t, r, f.mdocPID(t, key, 3), key, "family_name"); status != http.StatusOK {
		t.Fatalf("response %d: %+v", status, last(t, f))
	}
	e := last(t, f)
	if e.Kind != rp.EventPresented || e.Configuration != "pid-mdoc" || e.Format != mdoc.Format || e.DocType != pidDocType || e.VCT != "" ||
		strings.Join(e.Claims, ",") != "family_name" || e.KeyFingerprint != fingerprint(t, key) || e.Status != oid4vp.StatusValid {
		t.Errorf("event = %+v", e)
	}
	raw, _ := json.Marshal(f.svc.Events())
	if strings.Contains(string(raw), "Jansen") {
		t.Error("the events hold the family name")
	}

	f.revoked = []int{4}
	r, _ = fetch(t, f.createMDoc(t, "a", "family_name"))
	if status := presentMDoc(t, r, f.mdocPID(t, key, 4), key, "family_name"); status != http.StatusOK {
		t.Fatalf("revoked: response %d", status)
	}
	if e := last(t, f); e.Kind != rp.EventPresented || e.Status != oid4vp.StatusRevoked {
		t.Errorf("revoked: %+v", e)
	}
}

// An mdoc whose status list cannot be fetched is rejected.
func TestMDocStatusUnavailable(t *testing.T) {
	f := newFixture(t)
	key := testpki.NewKey(t)
	r, _ := fetch(t, f.createMDoc(t, "a", "family_name"))
	issued := testwallet.ResignMSO(t, f.mdocPID(t, key, 3), f.ds.Key, f.ds.Chain, func(m map[string]any) {
		m["status"] = map[string]any{"status_list": map[string]any{"idx": 3, "uri": "https://issuer.test/status/elsewhere"}}
	})
	if status := presentMDoc(t, r, issued, key, "family_name"); status == http.StatusOK {
		t.Fatalf("response %d, want a rejection", status)
	}
	if e := last(t, f); e.Kind != rp.EventRejected || e.Format != mdoc.Format {
		t.Errorf("event = %+v", e)
	}
}

// An mdoc whose only status is an identifier list is presented as valid, or
// as revoked once its identifier is on the list; without the list it is
// rejected.
func TestMDocIdentifierListStatus(t *testing.T) {
	f := newFixture(t)
	key := testpki.NewKey(t)
	id := []byte{0xa1, 0xb2}
	present := func(uri string) rp.Event {
		t.Helper()
		r, _ := fetch(t, f.createMDoc(t, "a", "family_name"))
		presentMDoc(t, r, testwallet.ResignMSO(t, f.mdocPID(t, key, 3), f.ds.Key, f.ds.Chain, func(m map[string]any) {
			m["status"] = map[string]any{"identifier_list": map[string]any{"id": id, "uri": uri}}
		}), key, "family_name")
		return last(t, f)
	}
	if e := present(mdocIdentifiersURI); e.Kind != rp.EventPresented || e.Status != oid4vp.StatusValid {
		t.Errorf("not on the list: %+v", e)
	}
	f.revokedIDs = [][]byte{id}
	if e := present(mdocIdentifiersURI); e.Kind != rp.EventPresented || e.Status != oid4vp.StatusRevoked {
		t.Errorf("on the list: %+v", e)
	}
	if e := present("https://issuer.test/identifiers/elsewhere"); e.Kind != rp.EventRejected {
		t.Errorf("unreachable: %+v", e)
	}
}
