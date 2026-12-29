package mdoc

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
	"time"

	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/x5c"
)

// signers are document signers and chains that Issue or Verify refuse.
type signers struct {
	self, ca, keyAgreement, noCountry, be, status testpki.Cert
	emptyEKUCA, emptyEKULeaf, tlsCA, tlsLeaf      testpki.Cert
	criticalLeaf, upper, lower, belowPathLenZero  testpki.Cert
	pidCA, pidCALeaf, renamedCA, unrelatedCA      testpki.Cert
}

func newSigners(t *testing.T, f fixture) signers {
	t.Helper()
	var s signers
	s.self = testpki.NewSelfSignedLeaf(t, "self")
	s.ca = f.root.IssueCA(t, "ca as signer")
	s.keyAgreement = f.root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "key agreement"},
		Template: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement }})
	s.noCountry = f.root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "no country"}})
	s.be = f.root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "be", Country: []string{"BE"}}})
	s.status = f.root.Issue(t, testpki.Options{Subject: nl, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
	// An EKU extension with no purpose in it.
	emptyEKU := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x00}}
	s.emptyEKUCA = f.root.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "empty eku ca", Country: []string{"NL"}},
		Template: func(c *x509.Certificate) {
			c.KeyUsage, c.ExtraExtensions = x509.KeyUsageCertSign, []pkix.Extension{emptyEKU}
		}})
	s.emptyEKULeaf = s.emptyEKUCA.Issue(t, testpki.Options{Subject: nl, EKU: signerEKU})
	s.tlsCA = f.root.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "tls ca", Country: []string{"NL"}},
		Template: func(c *x509.Certificate) {
			c.KeyUsage, c.ExtKeyUsage = x509.KeyUsageCertSign, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}})
	s.tlsLeaf = s.tlsCA.Issue(t, testpki.Options{Subject: nl})
	s.criticalLeaf = f.root.Issue(t, testpki.Options{Subject: nl, Template: func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}}}
	}})
	certSign := func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign }
	s.upper = f.root.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "upper", Country: []string{"NL"}},
		Template: func(c *x509.Certificate) { certSign(c); c.MaxPathLen, c.MaxPathLenZero = 0, true }})
	s.lower = s.upper.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "lower", Country: []string{"NL"}}, Template: certSign})
	s.belowPathLenZero = s.lower.Issue(t, testpki.Options{Subject: nl})
	s.pidCA = f.root.IssueCA(t, "pid ca")
	s.pidCALeaf = s.pidCA.Issue(t, testpki.Options{Subject: nl, EKU: signerEKU})
	// The same CA key under another subject.
	s.renamedCA = f.root.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "renamed ca", Country: []string{"NL"}}, Key: s.pidCA.Key})
	s.unrelatedCA = testpki.NewRoot(t, "unrelated").IssueCA(t, "unrelated ca")
	return s
}

func TestSignerChainAccepted(t *testing.T) {
	f := newFixture(t)

	t.Run("a chain with an intermediate, leaf first", func(t *testing.T) {
		ica := f.root.IssueCA(t, "pid issuing ca")
		leaf := ica.Issue(t, testpki.Options{Subject: nl, EKU: signerEKU})
		raw, err := Issue(f.document(), leaf.Key, leaf.Chain)
		if err != nil {
			t.Fatal(err)
		}
		if len(leaf.Chain) < 2 || !leaf.Chain[0].Equal(leaf.Cert) {
			t.Fatalf("chain %d", len(leaf.Chain))
		}
		if _, err := Verify(raw, pidType, f.anchors, f.now, DocumentSignerEKU); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a signer without an EKU extension, unless the EKU is required", func(t *testing.T) {
		plain := f.root.Issue(t, testpki.Options{Subject: nl})
		raw, err := Issue(f.document(), plain.Key, plain.Chain)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Verify(raw, pidType, f.anchors, f.now, DocumentSignerEKU)
		refused(t, err, "extended key usage")
		if _, err := f.verify(raw); err != nil {
			t.Errorf("no EKU required: %v", err)
		}
	})
	t.Run("a signer of another country without its IACA in the chain is issued", func(t *testing.T) {
		// Without the IACA in the chain Issue cannot tell; Verify can.
		be := f.root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "be", Country: []string{"BE"}}})
		if _, err := Issue(f.document(), be.Key, be.Chain); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("the anchor set that accepted the signer is named", func(t *testing.T) {
		other := testpki.NewRoot(t, "other")
		anchors := append([]x5c.Anchors{x5c.NewAnchors("other", other.Cert)}, f.anchors...)
		v, err := Verify(f.issue(t, f.document()), pidType, anchors, f.now, nil)
		if err != nil || v.Anchor != f.anchors[0].Name {
			t.Fatalf("anchor %q, %v", v.Anchor, err)
		}
	})
	t.Run("another root", func(t *testing.T) {
		other := []x5c.Anchors{x5c.NewAnchors("other", testpki.NewRoot(t, "other").Cert)}
		_, err := Verify(f.issue(t, f.document()), pidType, other, f.now, nil)
		refused(t, err, "does not verify against any trust anchor")
	})
}

func TestIssueRefusesSigner(t *testing.T) {
	f := newFixture(t)
	s := newSigners(t, f)
	for _, c := range []struct {
		name   string
		signer testpki.Cert
		chain  []*x509.Certificate // signer.Chain when nil
		want   string
	}{
		{"a self-signed signer", s.self, nil, "self-signed"},
		{"a CA as signer", s.ca, nil, "end entity"},
		{"a certificate for key agreement only", s.keyAgreement, nil, "digitalSignature"},
		{"a signer without a countryName", s.noCountry, nil, "countryName"},
		{"a signer of another country with its IACA in the chain", s.be, []*x509.Certificate{s.be.Cert, f.root.Cert}, "countryName"},
		{"a certificate for status lists only", s.status, nil, "document signer"},
		{"an intermediate with an empty EKU extension", s.emptyEKULeaf, nil, "restricts its extended key usage"},
		{"an intermediate restricted to server auth", s.tlsLeaf, nil, "restricts its extended key usage"},
		{"a chain whose CA did not sign the leaf", f.signer, []*x509.Certificate{f.signer.Cert, s.unrelatedCA.Cert}, "not signed by the next"},
		{"an intermediate reissued under another subject", s.pidCALeaf, []*x509.Certificate{s.pidCALeaf.Cert, s.renamedCA.Cert}, "names another issuer"},
		{"a leaf with an unhandled critical extension, its root in the chain", s.criticalLeaf, []*x509.Certificate{s.criticalLeaf.Cert, f.root.Cert}, "critical extension"},
		{"a leaf with an unhandled critical extension, alone", s.criticalLeaf, nil, "critical extension"},
		{"an intermediate below a CA with pathLenConstraint 0", s.belowPathLenZero, nil, "does not validate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			chain := c.chain
			if chain == nil {
				chain = c.signer.Chain
			}
			_, err := Issue(f.document(), c.signer.Key, chain)
			refused(t, err, c.want)
		})
	}
	t.Run("an intermediate that expires before validUntil", func(t *testing.T) {
		ica := f.root.IssueCA(t, "short ca")
		leaf := ica.Issue(t, testpki.Options{Subject: nl, EKU: signerEKU})
		d := f.document()
		d.ValidUntil = ica.Cert.NotAfter.Add(-time.Minute)
		if _, err := Issue(d, leaf.Key, leaf.Chain); err != nil {
			t.Fatalf("within the intermediate: %v", err)
		}
		// The same CA, with its key and subject, expiring sooner.
		expiring := f.root.IssueCAWith(t, testpki.Options{Subject: ica.Cert.Subject, Key: ica.Key,
			Template: func(c *x509.Certificate) { c.NotAfter = f.now.Add(time.Hour) }})
		d = f.document()
		d.ValidUntil = f.now.Add(2 * time.Hour)
		_, err := Issue(d, leaf.Key, []*x509.Certificate{leaf.Cert, expiring.Cert})
		refused(t, err, "not valid from signed to validUntil")
	})
}

func TestVerifyRefusesSigner(t *testing.T) {
	f := newFixture(t)
	s := newSigners(t, f)
	raw := f.issue(t, f.document())
	for _, c := range []struct {
		name    string
		signer  testpki.Cert
		anchors []x5c.Anchors // the fixture's when nil
		eku     asn1.ObjectIdentifier
		want    string
	}{
		{"a self-signed signer that is its own anchor", s.self, []x5c.Anchors{x5c.NewAnchors("self", s.self.Cert)}, nil, "self-signed"},
		{"a CA as signer", s.ca, nil, nil, "end entity"},
		{"a certificate for status lists only", s.status, nil, nil, "document signer"},
		{"an intermediate with an empty EKU extension, the EKU required", s.emptyEKULeaf, nil, DocumentSignerEKU, "does not verify against any trust anchor"},
		{"an intermediate with an empty EKU extension, no EKU required", s.emptyEKULeaf, nil, nil, "a CA in the path restricts"},
		{"an intermediate restricted to server auth, no EKU required", s.tlsLeaf, nil, nil, "restricts its extended key usage"},
		{"a signer of another country than its IACA", s.be, nil, nil, "countryName"},
		{"a signer without a countryName", s.noCountry, nil, nil, "countryName"},
		{"a signer that is in the anchor set itself", s.be, []x5c.Anchors{x5c.NewAnchors("pid and signer", f.root.Cert, s.be.Cert)}, nil, "IACA other than itself"},
	} {
		t.Run(c.name, func(t *testing.T) {
			anchors := c.anchors
			if anchors == nil {
				anchors = f.anchors
			}
			_, err := Verify(signedBy(t, raw, c.signer.Key, c.signer.Chain, nil), pidType, anchors, f.now, c.eku)
			refused(t, err, c.want)
		})
	}
}

// The document signer names its IACA's country, and its province when the
// IACA names one; disclosed issuing_country and issuing_jurisdiction are
// the signer's.
func TestSignerNamesItsIssuingAuthority(t *testing.T) {
	f := newFixture(t)
	root := testpki.NewRootSubject(t, pkix.Name{CommonName: "iaca", Country: []string{"NL"}, Province: []string{"Utrecht"}})
	anchors := []x5c.Anchors{x5c.NewAnchors("iaca", root.Cert)}
	issueBy := func(t *testing.T, d Document, signer testpki.Cert) []byte {
		raw, err := Issue(d, signer.Key, signer.Chain)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	for _, c := range []struct{ name, province, want string }{
		{"a signer in its IACA's province", "Utrecht", ""},
		{"a signer in another province than its IACA", "Zeeland", "stateOrProvinceName"},
		{"a signer without its IACA's province", "", "stateOrProvinceName"},
	} {
		t.Run(c.name, func(t *testing.T) {
			subject := pkix.Name{CommonName: "signer", Country: []string{"NL"}}
			if c.province != "" {
				subject.Province = []string{c.province}
			}
			_, err := Verify(issueBy(t, f.document(), root.Issue(t, testpki.Options{Subject: subject})), pidType, anchors, f.now, nil)
			check(t, err, c.want)
		})
	}
	t.Run("a signer without its IACA's province cannot claim a jurisdiction", func(t *testing.T) {
		root := testpki.NewRootSubject(t, pkix.Name{CommonName: "iaca", Country: []string{"NL"}, Province: []string{"NL-UT"}})
		d := f.document()
		d.Items = append(d.Items, Item{pidNS, "issuing_jurisdiction", "NL-ZE"})
		raw := issueBy(t, d, root.Issue(t, testpki.Options{Subject: nl}))
		_, err := Verify(raw, pidType, []x5c.Anchors{x5c.NewAnchors("iaca", root.Cert)}, f.now, nil)
		refused(t, err, "stateOrProvinceName")
	})
	t.Run("a disclosed issuing_country of the signer", func(t *testing.T) {
		d := f.document()
		d.Items = append(d.Items, Item{pidNS, "issuing_country", "NL"})
		if _, err := f.verify(f.issue(t, d)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a disclosed issuing_country that is not the signer's", func(t *testing.T) {
		// Issue refuses BE under an NL signer, so a BE signer issues it and
		// the fixture's signer signs the MSO again.
		d := f.document()
		d.Items = append(d.Items, Item{pidNS, "issuing_country", "BE"})
		other := testpki.NewRootSubject(t, pkix.Name{CommonName: "be iaca", Country: []string{"BE"}})
		be := other.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "be signer", Country: []string{"BE"}}})
		_, err := f.verify(f.resign(t, issueBy(t, d, be), nil))
		refused(t, err, "issuing_country")
		if strings.Contains(err.Error(), "BE") {
			t.Errorf("the refusal quotes the value: %v", err)
		}
	})
}
