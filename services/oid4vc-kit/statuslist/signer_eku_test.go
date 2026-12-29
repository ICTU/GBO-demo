package statuslist_test

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
	"time"

	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/x5c"
)

// The signer of a status list carries the registered extended key usage or
// the NL Wallet's placeholder, in both forms of the list. Another
// certificate under the same root may not sign one.
func TestSignerExtendedKeyUsage(t *testing.T) {
	root := testpki.NewRoot(t, "status root")
	anchors := []x5c.Anchors{x5c.NewAnchors("status", root.Cert)}
	now := time.Now()
	registered := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 45}
	placeholder := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 127}
	documentSigner := asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}
	leaf := func(ca testpki.Cert, ekus ...asn1.ObjectIdentifier) testpki.Cert {
		return ca.Issue(t, testpki.Options{EKU: ekus})
	}
	restricted := root.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "placeholder only"}, EKU: []asn1.ObjectIdentifier{placeholder}})
	for _, c := range []struct {
		name   string
		signer testpki.Cert
		want   string
	}{
		{"the registered usage", leaf(root, registered), ""},
		{"the placeholder", leaf(root, placeholder), ""},
		{"both", leaf(root, registered, placeholder), ""},
		{"a document signer under the same root", leaf(root, documentSigner), "extended key usage"},
		{"no usage", leaf(root), "extended key usage"},
		{"the registered usage under a CA that allows the placeholder only", leaf(restricted, registered), "chain does not verify"},
	} {
		tok := statuslist.Token{URI: uri, IssuedAt: now, Expires: now.Add(time.Hour), Size: 8}
		check := func(form string, err error) {
			t.Helper()
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("%s, %s: %v, want %q", c.name, form, err, c.want)
			}
		}
		jwt, err := statuslist.Sign(tok, c.signer.Key, x5c.Header(c.signer.Chain))
		if err != nil {
			t.Fatal(err)
		}
		_, err = statuslist.Verify(jwt, uri, anchors, now)
		check("JWT", err)
		cwt, err := statuslist.SignCWT(tok, c.signer.Key, c.signer.Chain)
		if err != nil {
			t.Fatal(err)
		}
		_, err = statuslist.VerifyCWT(cwt, uri, anchors, now)
		check("CWT", err)
	}
}
