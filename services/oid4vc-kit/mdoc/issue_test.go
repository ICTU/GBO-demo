package mdoc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/x5c"
)

func TestIssuedVerifies(t *testing.T) {
	f := newFixture(t)
	d := f.document()
	v, err := Verify(f.issue(t, d), pidType, f.anchors, f.now, DocumentSignerEKU)
	if err != nil {
		t.Fatal(err)
	}
	if v.DocType != pidType || !v.DeviceKey.Equal(&f.holder.PublicKey) || !v.Signer.Equal(f.signer.Cert) {
		t.Fatalf("verified %+v", v)
	}
	if !v.Signed.Equal(d.Signed) || !v.ValidFrom.Equal(d.ValidFrom) || !v.ValidUntil.Equal(d.ValidUntil) {
		t.Errorf("validity %v %v %v", v.Signed, v.ValidFrom, v.ValidUntil)
	}
	if v.Status == nil || *v.Status != *d.Status {
		t.Errorf("status %+v", v.Status)
	}
	got := v.Items[pidNS]
	if len(got) != len(d.Items) || got["family_name"] != "Jansen" || got["age_over_18"] != true ||
		got["birth_date"] != (FullDate{1990, time.March, 4}) || got["sex"] != uint64(2) {
		t.Fatalf("items %v", got)
	}
	if n, ok := got["nationality"].([]any); !ok || len(n) != 1 || n[0] != "NL" {
		t.Errorf("nationality %v", got["nationality"])
	}
}

func TestIssuedEncoding(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())

	t.Run("the protected header holds ES256 and the SHA-256 x5t of the leaf", func(t *testing.T) {
		ph := protectedHeader(t, raw)
		if ph[1] != int64(-7) {
			t.Fatalf("protected header %v, want alg -7", ph)
		}
		sum := sha256.Sum256(f.signer.Cert.Raw)
		x5t, ok := ph[34].([]any)
		if !ok || len(x5t) != 2 || x5t[0] != int64(-16) || !bytes.Equal(x5t[1].([]byte), sum[:]) {
			t.Fatalf("x5t %v", ph[34])
		}
	})
	t.Run("the device key is an EC2 COSE_Key with x and y", func(t *testing.T) {
		var k map[int]any
		if err := decMode.Unmarshal(msoOf(t, raw).DeviceKeyInfo.DeviceKey, &k); err != nil {
			t.Fatal(err)
		}
		pub, err := f.holder.PublicKey.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		b := pub.Bytes()
		if k[1] != uint64(2) || k[-1] != uint64(1) || !bytes.Equal(k[-2].([]byte), b[1:33]) || !bytes.Equal(k[-3].([]byte), b[33:]) || len(k) != 4 {
			t.Fatalf("deviceKey %v", k)
		}
	})
}

func TestIssuedItemEncoding(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())

	t.Run("randoms of 16 bytes or more, never reused, and digestIDs unique per copy", func(t *testing.T) {
		randoms := map[string]bool{}
		for _, raw := range [][]byte{raw, f.issue(t, f.document())} {
			ids := map[uint64]bool{}
			for _, r := range decodeIssuerSigned(t, raw).NameSpaces[pidNS] {
				it := item(t, r)
				if len(it.Random) < 16 || randoms[string(it.Random)] {
					t.Fatalf("random %x: short or reused", it.Random)
				}
				randoms[string(it.Random)] = true
				if ids[it.DigestID] {
					t.Fatalf("digestID %d twice", it.DigestID)
				}
				ids[it.DigestID] = true
			}
			if bytes.Contains(msoInner(t, raw), []byte("Jansen")) {
				t.Error("the MSO holds an item value")
			}
		}
	})
	// The NL Wallet v0.7.2 encodes an item again in this order before it
	// checks the digest, and refuses the mdoc when the bytes differ.
	t.Run("the members of an item are in the order the NL Wallet encodes them", func(t *testing.T) {
		for _, r := range decodeIssuerSigned(t, raw).NameSpaces[pidNS] {
			at := -1
			for _, name := range []string{"digestID", "random", "elementIdentifier", "elementValue"} {
				i := bytes.Index(r, encode(t, name))
				if i <= at {
					t.Fatalf("%s is out of order in %x", name, r)
				}
				at = i
			}
		}
	})
	t.Run("digestIDs are random per copy, below 2^31", func(t *testing.T) {
		ids := func(raw []byte) map[string]uint64 {
			out := map[string]uint64{}
			for _, r := range decodeIssuerSigned(t, raw).NameSpaces[pidNS] {
				it := item(t, r)
				if it.DigestID >= 1<<31 {
					t.Fatalf("digestID %d", it.DigestID)
				}
				out[it.ElementIdentifier] = it.DigestID
			}
			return out
		}
		a, b := ids(raw), ids(f.issue(t, f.document()))
		same := 0
		for k := range a {
			if a[k] == b[k] {
				same++
			}
		}
		if same == len(a) {
			t.Fatalf("every element has the same digestID in two copies: %v", a)
		}
	})
	t.Run("a full-date is tag 1004, a tdate tag 0 in UTC without fractions", func(t *testing.T) {
		found := false
		for _, r := range decodeIssuerSigned(t, raw).NameSpaces[pidNS] {
			it := item(t, r)
			if it.ElementIdentifier != "birth_date" {
				continue
			}
			found = true
			tag, ok := it.ElementValue.(cbor.Tag)
			if !ok || tag.Number != tagFullDate || tag.Content != "1990-03-04" {
				t.Fatalf("birth_date %#v, want tag 1004 \"1990-03-04\"", it.ElementValue)
			}
		}
		if !found {
			t.Fatal("no birth_date")
		}
		vi := msoOf(t, raw).ValidityInfo
		for k, tag := range map[string]cbor.Tag{"signed": vi.Signed, "validFrom": vi.ValidFrom, "validUntil": vi.ValidUntil} {
			s, isString := tag.Content.(string)
			if tag.Number != tagDateTime || !isString || strings.Contains(s, ".") || !strings.HasSuffix(s, "Z") {
				t.Errorf("%s %#v, want tag 0 in UTC without fractions", k, tag)
			}
		}
	})
}

// Issue refuses a document that Verify would refuse or read otherwise.
func TestIssueRefusesDocument(t *testing.T) {
	f := newFixture(t)
	withItem := func(id string, v any) func(*Document) {
		return func(d *Document) { d.Items = append(d.Items, Item{pidNS, id, v}) }
	}
	for _, c := range []struct {
		name   string
		change func(*Document)
		want   string
	}{
		{"a full-date that is not on the calendar", withItem("expiry_date", FullDate{1990, time.February, 30}), "not a calendar date"},
		{"validFrom and validUntil in the same second", func(d *Document) { d.ValidUntil = d.ValidFrom.Add(500 * time.Millisecond) }, "in whole seconds"},
		{"signed after validFrom", func(d *Document) { d.Signed = d.ValidFrom.Add(time.Second) }, "in whole seconds"},
		{"validUntil after the certificate's notAfter", func(d *Document) { d.ValidUntil = f.signer.Cert.NotAfter.Add(time.Hour) }, "within the validity of the signing certificate"},
		{"signed before the certificate's notBefore", func(d *Document) { d.Signed = f.signer.Cert.NotBefore.Add(-time.Hour) }, "within the validity of the signing certificate"},
		{"invalid UTF-8", withItem("birth_place", "Amster\xffdam"), "not valid CBOR text"},
		{"a device key without y", func(d *Document) { d.DeviceKey = &ecdsa.PublicKey{Curve: elliptic.P256(), X: f.holder.X} }, "device key must be a P-256 key"},
		{"an issuing_country that is not the signer's", withItem("issuing_country", "BE"), "issuing_country"},
		{"a tagged invalid date", withItem("extra", cbor.Tag{Number: tagFullDate, Content: "2025-02-29"}), "cbor.Tag is not supported"},
		{"a time", withItem("extra", time.Now()), "time.Time is not supported"},
		{"a time nested in an array", withItem("extra", []any{"NL", time.Now()}), "time.Time is not supported"},
		{"an invalid FullDate", withItem("extra", FullDate{2025, time.February, 29}), "not a calendar date"},
		{"a nil []string", withItem("extra", []string(nil)), "nil array"},
		{"a nil []any", withItem("extra", []any(nil)), "nil array"},
		{"a nil map", withItem("extra", map[string]any(nil)), "nil map"},
		{"a nil array nested", withItem("extra", []any{[]any(nil)}), "nil array"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := f.document()
			c.change(&d)
			_, err := Issue(d, f.signer.Key, f.signer.Chain)
			refused(t, err, c.want)
		})
	}
}

// Issue refuses a signing key that does not fit the chain, and a chain it
// cannot read.
func TestIssueRefusesKey(t *testing.T) {
	f := newFixture(t)
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stripped := *f.signer.Cert
	stripped.Raw = nil
	for _, c := range []struct {
		name  string
		key   *ecdsa.PrivateKey
		chain []*x509.Certificate
		want  string
	}{
		{"a key that is not the leaf's", testpki.NewKey(t), f.signer.Chain, "not the key of the chain's leaf"},
		{"a key on another curve", p224, f.signer.Chain, "P-256"},
		{"a key without coordinates", &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}, f.signer.Chain, "P-256"},
		{"a private part that is another key's", &ecdsa.PrivateKey{PublicKey: f.signer.Key.PublicKey, D: testpki.NewKey(t).D}, f.signer.Chain, "private part"},
		{"a certificate without its DER", f.signer.Key, []*x509.Certificate{&stripped}, "certificate 0 of the chain"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Issue(f.document(), c.key, c.chain)
			refused(t, err, c.want)
		})
	}
	t.Run("a nil certificate is an error, not a panic", func(t *testing.T) {
		for _, chain := range [][]*x509.Certificate{{nil}, {f.signer.Cert, nil}} {
			_, err := Issue(f.document(), f.signer.Key, chain)
			refused(t, err, "nil certificate")
			if _, _, err := x5c.VerifyChain(chain, f.anchors, f.now, nil); err == nil {
				t.Error("VerifyChain accepted a nil certificate")
			}
		}
	})
}
