package x5c_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/x5c"
)

// An anchor set without a pool accepts nothing, also when the chain's
// root is a system root. SSL_CERT_FILE makes the test root a system root;
// it is read once per process, so this test must be the first to use the
// system pool, which no other test in this package does.
func TestNilPoolAcceptsNothing(t *testing.T) {
	root := testpki.NewRoot(t, "system root")
	leaf := root.Issue(t, testpki.Options{})
	file := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", file)
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	nilPool := []x5c.Anchors{{Name: "configured"}}
	if _, _, err := x5c.VerifyChain([]*x509.Certificate{leaf.Cert}, nilPool, time.Now(), nil); err == nil {
		t.Error("VerifyChain accepted a chain under an anchor set without a pool")
	}
	if _, _, err := x5c.Verify(header(t, leaf), nilPool, time.Now(), nil); err == nil {
		t.Error("Verify accepted a chain under an anchor set without a pool")
	}
}

// An EKU that crypto/x509 knows, such as code signing, is found too.
func TestVerifyChainKnownEKU(t *testing.T) {
	codeSigning := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	root := testpki.NewRoot(t, "root")
	leaf := root.Issue(t, testpki.Options{EKU: []asn1.ObjectIdentifier{codeSigning}})
	anchors := []x5c.Anchors{x5c.NewAnchors("root", root.Cert)}
	if _, _, err := x5c.VerifyChain(leaf.Chain, anchors, time.Now(), codeSigning); err != nil {
		t.Fatalf("code signing: %v", err)
	}
	if _, _, err := x5c.VerifyChain(leaf.Chain, anchors, time.Now(), eku); err == nil {
		t.Error("accepted a leaf without the required EKU")
	}
}

// restrictedCA issues an intermediate CA under root whose EKU allows only
// caEKU, and a leaf under it with leafEKU.
func restrictedCA(t *testing.T, root testpki.Cert, caEKU x509.ExtKeyUsage, leafEKU asn1.ObjectIdentifier) testpki.Cert {
	t.Helper()
	create := func(tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	caKey, leafKey := testpki.NewKey(t), testpki.NewKey(t)
	window := func(n int64, cn string) x509.Certificate {
		return x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	}
	caTmpl := window(time.Now().UnixNano(), "server-auth only ca")
	caTmpl.IsCA, caTmpl.BasicConstraintsValid = true, true
	caTmpl.KeyUsage = x509.KeyUsageCertSign
	caTmpl.ExtKeyUsage = []x509.ExtKeyUsage{caEKU}
	ca := create(&caTmpl, root.Cert, &caKey.PublicKey, root.Key)
	leafTmpl := window(time.Now().UnixNano()+1, "leaf")
	leafTmpl.KeyUsage = x509.KeyUsageDigitalSignature
	leafTmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{leafEKU}
	leaf := create(&leafTmpl, ca, &leafKey.PublicKey, caKey)
	return testpki.Cert{Cert: leaf, Key: leafKey, Chain: []*x509.Certificate{leaf, ca}}
}

// An intermediate restricted to other usages refuses an EKU that
// crypto/x509 knows, in both verification paths.
func TestChainEKURestriction(t *testing.T) {
	codeSigning := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	root := testpki.NewRoot(t, "root")
	leaf := restrictedCA(t, root, x509.ExtKeyUsageServerAuth, codeSigning)
	anchors := []x5c.Anchors{x5c.NewAnchors("root", root.Cert)}
	if _, _, err := x5c.VerifyChain(leaf.Chain, anchors, time.Now(), codeSigning); err == nil {
		t.Error("VerifyChain accepted code signing under a server-auth-only CA")
	}
	if _, _, err := x5c.Verify(header(t, leaf), anchors, time.Now(), codeSigning); err == nil {
		t.Error("Verify accepted code signing under a server-auth-only CA")
	}
}

// Every EKU that crypto/x509 knows is matched, such as IPsec end system.
func TestVerifyChainEveryKnownEKU(t *testing.T) {
	ipsec := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 5}
	root := testpki.NewRoot(t, "root")
	leaf := root.Issue(t, testpki.Options{EKU: []asn1.ObjectIdentifier{ipsec}})
	if _, _, err := x5c.VerifyChain(leaf.Chain, []x5c.Anchors{x5c.NewAnchors("root", root.Cert)}, time.Now(), ipsec); err != nil {
		t.Fatal(err)
	}
}

// An intermediate restricted to other usages also refuses an EKU that
// crypto/x509 does not know, such as the mdoc signer's.
func TestChainCustomEKURestriction(t *testing.T) {
	mdocSigner := asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}
	root := testpki.NewRoot(t, "root")
	leaf := restrictedCA(t, root, x509.ExtKeyUsageServerAuth, mdocSigner)
	anchors := []x5c.Anchors{x5c.NewAnchors("root", root.Cert)}
	if _, _, err := x5c.VerifyChain(leaf.Chain, anchors, time.Now(), mdocSigner); err == nil {
		t.Error("VerifyChain accepted an mdoc signer under a server-auth-only CA")
	}
	if _, _, err := x5c.Verify(header(t, leaf), anchors, time.Now(), mdocSigner); err == nil {
		t.Error("Verify accepted an mdoc signer under a server-auth-only CA")
	}
	open := root.IssueCA(t, "unrestricted ca").Issue(t, testpki.Options{EKU: []asn1.ObjectIdentifier{mdocSigner}})
	if _, _, err := x5c.VerifyChain(open.Chain, anchors, time.Now(), mdocSigner); err != nil {
		t.Errorf("unrestricted intermediate: %v", err)
	}
	anyUsage := restrictedCA(t, root, x509.ExtKeyUsageAny, mdocSigner)
	if _, _, err := x5c.VerifyChain(anyUsage.Chain, anchors, time.Now(), mdocSigner); err != nil {
		t.Errorf("intermediate with anyExtendedKeyUsage: %v", err)
	}
}

// When one anchor set restricts a custom EKU and another allows it, the
// result does not depend on their order.
func TestCustomEKUAnchorOrder(t *testing.T) {
	mdocSigner := asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}
	rootA, rootB := testpki.NewRoot(t, "a"), testpki.NewRoot(t, "b")
	restricted := restrictedCA(t, rootA, x509.ExtKeyUsageServerAuth, mdocSigner)
	// The same intermediate key and subject, unrestricted, under root b.
	ca := restricted.Chain[1]
	tmpl := *ca
	tmpl.ExtKeyUsage, tmpl.UnknownExtKeyUsage = nil, nil
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, rootB.Cert, ca.PublicKey, rootB.Key)
	if err != nil {
		t.Fatal(err)
	}
	open, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{restricted.Cert, ca, open}
	a, b := x5c.NewAnchors("a", rootA.Cert), x5c.NewAnchors("b", rootB.Cert)
	for _, order := range [][]x5c.Anchors{{a, b}, {b, a}} {
		_, name, err := x5c.VerifyChain(chain, order, time.Now(), mdocSigner)
		if err != nil || name != "b" {
			t.Errorf("order %s first: %q %v", order[0].Name, name, err)
		}
	}
}

// The path that meets the EKU must also be the path that accept takes.
// A cross-signed intermediate gives two paths in one anchor set: one
// allows the EKU under a root accept refuses, the other is accepted but
// restricts the EKU.
func TestVerifyChainWithOnePathMeetsAll(t *testing.T) {
	custom := asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}
	create := func(tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	window := func(cn string) x509.Certificate {
		return x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	}
	refusedRoot, acceptedRoot := testpki.NewRoot(t, "refused root"), testpki.NewRoot(t, "accepted root")
	caKey, leafKey := testpki.NewKey(t), testpki.NewKey(t)
	ca := window("cross-signed ca")
	ca.IsCA, ca.BasicConstraintsValid, ca.KeyUsage = true, true, x509.KeyUsageCertSign
	open := create(&ca, refusedRoot.Cert, &caKey.PublicKey, refusedRoot.Key)
	restricted := ca
	restricted.SerialNumber = big.NewInt(time.Now().UnixNano() + 1)
	restricted.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	narrow := create(&restricted, acceptedRoot.Cert, &caKey.PublicKey, acceptedRoot.Key)
	leafTmpl := window("leaf")
	leafTmpl.KeyUsage = x509.KeyUsageDigitalSignature
	leafTmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{custom}
	leaf := create(&leafTmpl, open, &leafKey.PublicKey, caKey)

	anchors := []x5c.Anchors{x5c.NewAnchors("both", refusedRoot.Cert, acceptedRoot.Cert)}
	accept := func(path []*x509.Certificate) error {
		if !path[len(path)-1].Equal(acceptedRoot.Cert) {
			return errors.New("not the accepted root")
		}
		return nil
	}
	if _, _, err := x5c.VerifyChainWith([]*x509.Certificate{leaf, open, narrow}, anchors, time.Now(), custom, accept); err == nil {
		t.Error("accepted: no single path allows the EKU and is accepted")
	}
	// Each check alone is met, so the chain itself is sound.
	if _, _, err := x5c.VerifyChainWith([]*x509.Certificate{leaf, open, narrow}, anchors, time.Now(), custom, nil); err != nil {
		t.Fatalf("without accept: %v", err)
	}
}

// A JOSE signer whose key usage leaves out digitalSignature is refused;
// one without a key usage extension is not.
func TestVerifyLeafKeyUsage(t *testing.T) {
	root := testpki.NewRoot(t, "root")
	anchors := []x5c.Anchors{x5c.NewAnchors("root", root.Cert)}
	leafWith := func(usage x509.KeyUsage) testpki.Cert {
		key := testpki.NewKey(t)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: usage}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, root.Cert, &key.PublicKey, root.Key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return testpki.Cert{Cert: cert, Key: key, Chain: []*x509.Certificate{cert}}
	}
	if _, _, err := x5c.Verify(header(t, leafWith(x509.KeyUsageKeyAgreement)), anchors, time.Now(), nil); err == nil {
		t.Error("accepted a signer for key agreement only")
	}
	if _, _, err := x5c.Verify(header(t, leafWith(0)), anchors, time.Now(), nil); err != nil {
		t.Errorf("a signer without a key usage extension: %v", err)
	}
}
