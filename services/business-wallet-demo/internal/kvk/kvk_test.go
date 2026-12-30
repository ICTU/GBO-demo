package kvk_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/business-wallet-demo/internal/kvk"
	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/sdjwtvc"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

const statusURI = "https://kvk.test/register/status"

func anchors(t *testing.T, file string) []*x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []*x509.Certificate
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func provision(t *testing.T, dir, roots string, now time.Time) *kvk.Register {
	t.Helper()
	if err := kvk.Provision(dir, roots, now); err != nil {
		t.Fatal(err)
	}
	r, err := kvk.Load(dir, statusURI, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The credential issuer accepts the EBWOID with the root that Provision
// published, and no longer once the register revoked it.
func TestAnEBWOIDIsAcceptedUntilItIsRevoked(t *testing.T) {
	dir := t.TempDir()
	roots := filepath.Join(dir, "roots.pem")
	register := provision(t, filepath.Join(dir, "register"), roots, time.Now())
	holder := testpki.NewKey(t)
	credential, number, err := register.Issue("NLNHR.00000001", "Voorbeeld B.V.", jose.JSONWebKey{Key: &holder.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	other, otherNumber, err := register.Issue("NLNHR.00000002", "Ander B.V.", jose.JSONWebKey{Key: &holder.PublicKey})
	if err != nil || other == credential || otherNumber == number {
		t.Fatalf("a second EBWOID: number %d, %v", otherNumber, err)
	}
	verify := func() error {
		v := oid4vp.Verifier{Anchors: []x5c.Anchors{x5c.NewAnchors("kvk", anchors(t, roots)...)},
			FetchStatus: func(_ context.Context, uri string) (string, error) {
				if uri != statusURI {
					return "", errors.New("another status list: " + uri)
				}
				return register.StatusList()
			}}
		return present(t, v, credential, holder)
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	register.Revoke(otherNumber)
	if err := verify(); err != nil {
		t.Fatalf("after another company's was revoked: %v", err)
	}
	register.Revoke(number)
	if err := verify(); err == nil {
		t.Fatal("a revoked EBWOID was accepted")
	}
}

// present shows the credential to v, as a wallet does.
func present(t *testing.T, v oid4vp.Verifier, credential string, holder *ecdsa.PrivateKey) error {
	t.Helper()
	key, err := oid4vp.NewResponseKey()
	if err != nil {
		t.Fatal(err)
	}
	session := oid4vp.Session{ClientID: "x509_hash:issuer", Nonce: "nonce", State: "state", Key: key, Query: oid4vp.Query{Credentials: []oid4vp.CredentialQuery{{
		ID: "ebwoid", Format: sdjwtvc.Type, Meta: oid4vp.Meta{VCTValues: []string{kvk.Type}},
		Claims: []oid4vp.ClaimQuery{{Path: []string{"id"}}, {Path: []string{"name"}}},
	}}}}
	shown := testwallet.Present(t, testwallet.Select(t, credential, "id", "name"), holder, session.ClientID, session.Nonce, time.Now())
	body, err := json.Marshal(map[string]any{"state": session.State, "vp_token": map[string][]string{"ebwoid": {shown}}})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: key.PublicJWK()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	object, err := enc.Encrypt(body)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.VerifyResponse(t.Context(), compact, session, time.Now())
	return err
}

func TestProvisioningAgainKeepsTheRegisterUntilItsChainEnds(t *testing.T) {
	dir := t.TempDir()
	register, roots := filepath.Join(dir, "register"), filepath.Join(dir, "roots.pem")
	other := testpki.NewRoot(t, "another EBWOID issuer")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	provision(t, register, roots, now)
	first := anchors(t, roots)
	if len(first) != 2 || !first[0].Equal(other.Cert) {
		t.Fatalf("%d issuers, want the one that was there and the test register", len(first))
	}
	provision(t, register, roots, now.AddDate(0, 6, 0))
	if again := anchors(t, roots); len(again) != 2 || !again[1].Equal(first[1]) {
		t.Fatal("the register was made again while its chain is valid")
	}
	if err := kvk.Provision(register, roots, now.AddDate(0, 11, 0)); err != nil {
		t.Fatal(err)
	}
	if renewed := anchors(t, roots); len(renewed) != 2 || !renewed[0].Equal(other.Cert) || renewed[1].Equal(first[1]) {
		t.Fatal("a chain that ends soon must be replaced, and the other issuer kept")
	}
}

func TestOnlyTheOwnerReadsTheKeys(t *testing.T) {
	dir := t.TempDir()
	provision(t, filepath.Join(dir, "register"), filepath.Join(dir, "roots.pem"), time.Now())
	keys, _ := filepath.Glob(filepath.Join(dir, "register", "*-key.pem"))
	if len(keys) != 2 {
		t.Fatalf("keys %v", keys)
	}
	for _, k := range keys {
		if info, err := os.Stat(k); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", k, info.Mode(), err)
		}
	}
}
