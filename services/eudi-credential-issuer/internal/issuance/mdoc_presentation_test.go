package issuance_test

import (
	"context"
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

// R4: an mdoc this issuer issued, presented to the verifier the test
// relying party runs, with the status list this issuer serves in CWT form:
// valid, and after revocation presented with the status revoked. Both with
// the status certificate under the IACA and with the Document Signer and
// the status certificate under a CA under it, whose CWT carries only the
// status certificate.
func TestMDocPresentedToRelyingParty(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T) (mdocEnv, testpki.Cert){
		"under the IACA": func(t *testing.T) (mdocEnv, testpki.Cert) {
			m := newMDocEnv(t, nil)
			return m, m.iaca
		},
		"under a CA under the IACA": func(t *testing.T) (mdocEnv, testpki.Cert) {
			iaca := testpki.NewRootSubject(t, pkix.Name{CommonName: "PID IACA", Country: []string{"NL"}})
			m := newMDocEnv(t, nil, func(cfg *issuance.Config) {
				ca := iaca.IssueCAWith(t, testpki.Options{Subject: pkix.Name{CommonName: "PID CA", Country: []string{"NL"}}})
				ds := ca.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "PID DS", Country: []string{"NL"}}, EKU: []asn1.ObjectIdentifier{mdoc.DocumentSignerEKU}})
				p := &cfg.Providers[0]
				status := ca.Issue(t, testpki.Options{Subject: p.IssuerChain[0].Subject, EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
				p.DocumentSignerKey, p.DocumentSignerChain = ds.Key, ds.Chain
				p.StatusKey, p.StatusChain = status.Key, status.Chain
			})
			return m, iaca
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, root := setup(t)
			holder := keys(t, 1, nil)
			got := issueBoth(t, m, "ref", nil, keys(t, 1, nil), holder)
			if got.mdocErr != nil {
				t.Fatal(got.mdocErr)
			}
			issued, err := base64.RawURLEncoding.DecodeString(got.mdoc.Credentials[0].Credential)
			if err != nil {
				t.Fatal(err)
			}
			verifier := oid4vp.Verifier{Anchors: []x5c.Anchors{x5c.NewAnchors("iaca", root.Cert)}, ReportStatus: true,
				FetchStatusCWT: func(ctx context.Context, _, _ string) ([]byte, error) {
					return m.svc.StatusListCWT(ctx, "tax", mdocConfig)
				}}
			present := func() oid4vp.Disclosure {
				t.Helper()
				key, err := oid4vp.NewResponseKey()
				if err != nil {
					t.Fatal(err)
				}
				ses := oid4vp.Session{ClientID: "x509_hash:rp", Nonce: "nonce", State: "state", Key: key, ResponseURI: "https://rp.test/response/1",
					Query: oid4vp.Query{Credentials: []oid4vp.CredentialQuery{{ID: "pid", Format: mdoc.Format,
						Meta: oid4vp.Meta{DocTypeValue: pidDocType}, Claims: []oid4vp.ClaimQuery{{Path: []string{pidDocType, "family_name"}}}}}}}
				jwk := key.PublicJWK()
				thumbprint, err := jwk.Thumbprint(crypto.SHA256)
				if err != nil {
					t.Fatal(err)
				}
				st, err := mdoc.OpenID4VPSessionTranscript(ses.ClientID, ses.Nonce, thumbprint, ses.ResponseURI)
				if err != nil {
					t.Fatal(err)
				}
				token := testwallet.MDocPresentation{IssuerSigned: issued, DocType: pidDocType, Keep: map[string][]string{pidDocType: {"family_name"}},
					Key: holder.keys[0], SessionTranscript: st}.VPToken(t)
				body, err := json.Marshal(map[string]any{"vp_token": map[string]any{"pid": []string{token}}, "state": ses.State})
				if err != nil {
					t.Fatal(err)
				}
				d, err := verifier.VerifyResponse(context.Background(), testwallet.EncryptRequest(t, body, jwk, jose.A128GCM, nil), ses, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				return d
			}
			if d := present(); d.Status != oid4vp.StatusValid || d.Items[pidDocType]["family_name"] == nil || !d.HolderKey.Equal(&holder.keys[0].PublicKey) {
				t.Errorf("valid copy: %+v", d)
			}
			v, err := mdoc.Verify(issued, pidDocType, verifier.Anchors, time.Now(), mdoc.DocumentSignerEKU)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.svc.Revoke(context.Background(), "tax", mdocConfig, v.Status.Index); err != nil {
				t.Fatal(err)
			}
			if d := present(); d.Status != oid4vp.StatusRevoked {
				t.Errorf("revoked copy: %+v", d)
			}
		})
	}
}
