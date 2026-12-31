package statuslist_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/x5c"
)

// cwtFixture is a status list signer under a root, and a valid set of
// claims for a token about uri.
type cwtFixture struct {
	root, signer testpki.Cert
	anchors      []x5c.Anchors
	now          time.Time
}

func newCWTFixture(t *testing.T) cwtFixture {
	root := testpki.NewRoot(t, "status root")
	return cwtFixture{
		root:    root,
		signer:  root.Issue(t, testpki.Options{EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}}),
		anchors: []x5c.Anchors{x5c.NewAnchors("status", root.Cert)},
		now:     time.Now(),
	}
}

// token is a valid Status List Token about uri with entry 5 revoked.
func (f cwtFixture) token(t *testing.T) []byte {
	t.Helper()
	tok, err := statuslist.SignCWT(statuslist.Token{URI: uri, IssuedAt: f.now, Expires: f.now.Add(time.Hour),
		TTL: 10 * time.Minute, Size: 16, Revoked: []int{5}}, f.signer.Key, f.signer.Chain)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// claims are the claims of a valid token, as a map to change.
func (f cwtFixture) claims() map[int]any {
	var lst bytes.Buffer
	w := zlib.NewWriter(&lst)
	_, _ = w.Write([]byte{1 << 5, 0})
	_ = w.Close()
	return map[int]any{2: uri, 6: f.now.Unix(), 4: f.now.Add(time.Hour).Unix(), 65534: uint64(600),
		65533: map[string]any{"bits": 1, "lst": lst.Bytes()}}
}

// headers are the protected header of a valid token, as a map to change.
func (f cwtFixture) headers() cose.ProtectedHeader {
	return cose.ProtectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES256,
		cose.HeaderLabelType: statuslist.CWTMediaType, cose.HeaderLabelX5Chain: f.signer.Chain[0].Raw}
}

// p384Key is a P-384 key for a signer whose key does not fit ES256.
func p384Key(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// signWith signs claims under headers with key and alg, tagged. The
// header's alg stays as given, so it may differ from alg.
func signWith(t *testing.T, key *ecdsa.PrivateKey, alg cose.Algorithm, h cose.Headers, claims map[int]any) []byte {
	t.Helper()
	payload, err := cbor.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cose.NewSigner(alg, key)
	if err != nil {
		t.Fatal(err)
	}
	msg := cose.Sign1Message{Headers: h, Payload: payload}
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatal(err)
	}
	out, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sign signs claims under headers with key, tagged or not.
func sign(t *testing.T, key *ecdsa.PrivateKey, h cose.Headers, claims map[int]any, tagged bool) []byte {
	t.Helper()
	payload, err := cbor.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	if err != nil {
		t.Fatal(err)
	}
	msg := cose.Sign1Message{Headers: h, Payload: payload}
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatal(err)
	}
	if !tagged {
		out, err := (*cose.UntaggedSign1Message)(&msg).MarshalCBOR()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSignCWT(t *testing.T) {
	f := newCWTFixture(t)
	tok := f.token(t)
	if !bytes.HasPrefix(tok, []byte{0xd2}) {
		t.Errorf("not tagged as COSE_Sign1 (18): % x", tok[:1])
	}
	var msg cose.Sign1Message
	if err := msg.UnmarshalCBOR(tok); err != nil {
		t.Fatal(err)
	}
	h := msg.Headers.Protected
	if alg, err := h.Algorithm(); err != nil || alg != cose.AlgorithmES256 {
		t.Errorf("alg %v, %v", alg, err)
	}
	if h[cose.HeaderLabelType] != statuslist.CWTMediaType {
		t.Errorf("typ %v", h[cose.HeaderLabelType])
	}
	if der, ok := h[cose.HeaderLabelX5Chain].([]byte); !ok || !bytes.Equal(der, f.signer.Cert.Raw) {
		t.Error("the signer's certificate is not the protected x5chain")
	}
	if len(msg.Headers.Unprotected) != 0 {
		t.Errorf("unprotected header %v", msg.Headers.Unprotected)
	}
	var claims map[int]cbor.RawMessage
	if err := cbor.Unmarshal(msg.Payload, &claims); err != nil {
		t.Fatal(err)
	}
	var sub string
	var iat, exp int64
	var ttl uint64
	var list struct {
		Bits int    `cbor:"bits"`
		Lst  []byte `cbor:"lst"`
	}
	for key, into := range map[int]any{2: &sub, 6: &iat, 4: &exp, 65534: &ttl, 65533: &list} {
		if err := cbor.Unmarshal(claims[key], into); err != nil {
			t.Errorf("claim %d: %v", key, err)
		}
	}
	if sub != uri || iat != f.now.Unix() || exp != f.now.Add(time.Hour).Unix() || ttl != 600 || list.Bits != 1 || len(list.Lst) == 0 {
		t.Errorf("claims sub %q iat %d exp %d ttl %d bits %d", sub, iat, exp, ttl, list.Bits)
	}

}

// What SignCWT refuses, and what it leaves out.
func TestSignCWTInputs(t *testing.T) {
	f := newCWTFixture(t)
	t.Run("a token without expiry is not signed", func(t *testing.T) {
		_, err := statuslist.SignCWT(statuslist.Token{URI: uri, IssuedAt: f.now, Size: 8}, f.signer.Key, f.signer.Chain)
		if err == nil || !strings.Contains(err.Error(), "expiry") {
			t.Errorf("got %v", err)
		}
	})
	for _, c := range []struct {
		name  string
		key   *ecdsa.PrivateKey
		chain func() []*x509.Certificate
		ttl   time.Duration
		want  string
	}{
		{"a P-384 key and its certificate", nil, nil, 0, "P-256 key of the chain's leaf"},
		{"a key that is not the leaf's", f.root.Key, nil, 0, "P-256 key of the chain's leaf"},
		{"a negative ttl", f.signer.Key, nil, -time.Second, "negative ttl"},
		{"a nil intermediate", f.signer.Key, func() []*x509.Certificate { return []*x509.Certificate{f.signer.Cert, nil} }, 0, "no certificate chain"},
	} {
		t.Run(c.name+" is not signed", func(t *testing.T) {
			key, chain := c.key, f.signer.Chain
			if c.chain != nil {
				chain = c.chain()
			}
			if key == nil {
				p384 := f.root.Issue(t, testpki.Options{Key: p384Key(t), EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
				key, chain = p384.Key, p384.Chain
			}
			_, err := statuslist.SignCWT(statuslist.Token{URI: uri, IssuedAt: f.now, Expires: f.now.Add(time.Hour), TTL: c.ttl, Size: 8}, key, chain)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want a refusal with %q", err, c.want)
			}
		})
	}
	t.Run("without a ttl the claim is left out", func(t *testing.T) {
		tok, err := statuslist.SignCWT(statuslist.Token{URI: uri, IssuedAt: f.now, Expires: f.now.Add(time.Hour), Size: 8}, f.signer.Key, f.signer.Chain)
		if err != nil {
			t.Fatal(err)
		}
		var msg cose.Sign1Message
		if err := msg.UnmarshalCBOR(tok); err != nil {
			t.Fatal(err)
		}
		var claims map[int]cbor.RawMessage
		if err := cbor.Unmarshal(msg.Payload, &claims); err != nil {
			t.Fatal(err)
		}
		if _, ok := claims[65534]; ok {
			t.Errorf("ttl %x", claims[65534])
		}
	})
	t.Run("a chain with an intermediate is an array", func(t *testing.T) {
		ca := f.root.IssueCA(t, "status ca")
		leaf := ca.Issue(t, testpki.Options{EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
		tok, err := statuslist.SignCWT(statuslist.Token{URI: uri, IssuedAt: f.now, Expires: f.now.Add(time.Hour), Size: 8},
			leaf.Key, leaf.Chain)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := statuslist.VerifyCWT(tok, uri, f.anchors, f.now); err != nil {
			t.Error(err)
		}
	})
}

func TestVerifyCWT(t *testing.T) {
	f := newCWTFixture(t)
	t.Run("a valid token gives the status of each entry", func(t *testing.T) {
		list, err := statuslist.VerifyCWT(f.token(t), uri, f.anchors, f.now)
		if err != nil {
			t.Fatal(err)
		}
		if v, err := list.Status(5); err != nil || v != 1 {
			t.Errorf("entry 5: %d %v", v, err)
		}
		if v, err := list.Status(4); err != nil || v != 0 {
			t.Errorf("entry 4: %d %v", v, err)
		}
		if !list.Signer.Equal(f.signer.Cert) || list.TTL != 10*time.Minute || !list.Expires.Equal(f.now.Add(time.Hour).Truncate(time.Second)) {
			t.Errorf("signer %v ttl %v expires %v", list.Signer.Subject, list.TTL, list.Expires)
		}
	})

	other := testpki.NewRoot(t, "other root").Issue(t, testpki.Options{EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
	noEKU := f.root.Issue(t, testpki.Options{})
	p384 := f.root.Issue(t, testpki.Options{Key: p384Key(t), EKU: []asn1.ObjectIdentifier{statuslist.SignerEKU}})
	for _, c := range []struct {
		name  string
		token func(t *testing.T) []byte
		want  string
	}{
		{"an untagged COSE_Sign1", func(t *testing.T) []byte {
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, f.claims(), false)
		}, "tagged"},
		{"another typ", func(t *testing.T) []byte {
			h := f.headers()
			h[cose.HeaderLabelType] = "application/statuslist+jwt"
			return sign(t, f.signer.Key, cose.Headers{Protected: h}, f.claims(), true)
		}, "typ"},
		{"no typ", func(t *testing.T) []byte {
			h := f.headers()
			delete(h, cose.HeaderLabelType)
			return sign(t, f.signer.Key, cose.Headers{Protected: h}, f.claims(), true)
		}, "typ"},
		{"the x5chain in the unprotected header", func(t *testing.T) []byte {
			h := f.headers()
			delete(h, cose.HeaderLabelX5Chain)
			return sign(t, f.signer.Key, cose.Headers{Protected: h,
				Unprotected: cose.UnprotectedHeader{cose.HeaderLabelX5Chain: f.signer.Cert.Raw}}, f.claims(), true)
		}, "protected header"},
		{"an x5chain in the unprotected header too", func(t *testing.T) []byte {
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers(),
				Unprotected: cose.UnprotectedHeader{cose.HeaderLabelX5Chain: other.Cert.Raw}}, f.claims(), true)
		}, "must be in the protected header"},
		{"ES256 by a P-384 key", func(t *testing.T) []byte {
			h := f.headers()
			h[cose.HeaderLabelX5Chain] = p384.Cert.Raw
			return sign(t, f.signer.Key, cose.Headers{Protected: h}, f.claims(), true)
		}, "algorithm"},
		{"no x5chain", func(t *testing.T) []byte {
			h := f.headers()
			delete(h, cose.HeaderLabelX5Chain)
			return sign(t, f.signer.Key, cose.Headers{Protected: h}, f.claims(), true)
		}, "no x5chain"},
		{"a chain to another root", func(t *testing.T) []byte {
			h := f.headers()
			h[cose.HeaderLabelX5Chain] = other.Cert.Raw
			return sign(t, other.Key, cose.Headers{Protected: h}, f.claims(), true)
		}, "trust anchor"},
		{"a signer without the status list EKU", func(t *testing.T) []byte {
			h := f.headers()
			h[cose.HeaderLabelX5Chain] = noEKU.Cert.Raw
			return sign(t, noEKU.Key, cose.Headers{Protected: h}, f.claims(), true)
		}, "extended key usage"},
		{"a signature by another key", func(t *testing.T) []byte {
			return sign(t, other.Key, cose.Headers{Protected: f.headers()}, f.claims(), true)
		}, "signature does not verify"},
		{"a sub that is not the uri", func(t *testing.T) []byte {
			c := f.claims()
			c[2] = "https://status.test/other"
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "sub"},
		{"no iat", func(t *testing.T) []byte {
			c := f.claims()
			delete(c, 6)
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "iat"},
		{"no exp", func(t *testing.T) []byte {
			c := f.claims()
			delete(c, 4)
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "exp is missing"},
		{"an exp passed by more than the leeway", func(t *testing.T) []byte {
			c := f.claims()
			c[4] = f.now.Add(-statuslist.ExpiryLeeway - time.Second).Unix()
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "expired"},
		{"no status list", func(t *testing.T) []byte {
			c := f.claims()
			delete(c, 65533)
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "status list claim"},
		{"three bits per entry", func(t *testing.T) []byte {
			c := f.claims()
			c[65533].(map[string]any)["bits"] = 3
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "bits"},
		{"an lst that is not zlib", func(t *testing.T) []byte {
			c := f.claims()
			c[65533].(map[string]any)["lst"] = []byte{1, 2, 3}
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "lst"},
		{"an nbf beyond the leeway", func(t *testing.T) []byte {
			c := f.claims()
			c[5] = f.now.Add(statuslist.ExpiryLeeway + time.Minute).Unix()
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "not valid yet"},
		{"an audience", func(t *testing.T) []byte {
			c := f.claims()
			c[3] = "https://rp.test"
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "audience"},
		{"a typ under another CoAP ID", func(t *testing.T) []byte {
			h := f.headers()
			h[cose.HeaderLabelType] = uint64(280)
			return sign(t, f.signer.Key, cose.Headers{Protected: h}, f.claims(), true)
		}, "typ"},
		{"a critical header that is not understood", func(t *testing.T) []byte {
			h := f.headers()
			h[cose.HeaderLabelCritical] = []any{int64(99)}
			h[int64(99)] = "x"
			return sign(t, f.signer.Key, cose.Headers{Protected: h}, f.claims(), true)
		}, "critical header"},
		{"bits twice", func(t *testing.T) []byte {
			c := f.claims()
			lst := c[65533].(map[string]any)["lst"].([]byte)
			// {"bits": 1, "bits": 2, "lst": lst}
			raw := append([]byte{0xa3, 0x64, 'b', 'i', 't', 's', 0x01, 0x64, 'b', 'i', 't', 's', 0x02, 0x63, 'l', 's', 't', 0x40 | byte(len(lst))}, lst...)
			c[65533] = cbor.RawMessage(raw)
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "duplicate"},
		{"BITS instead of bits", func(t *testing.T) []byte {
			c := f.claims()
			c[65533] = map[string]any{"BITS": 1, "lst": c[65533].(map[string]any)["lst"]}
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "bits must be"},
		{"a fractional exp that has passed", func(t *testing.T) []byte {
			c := f.claims()
			c[4] = float64(f.now.Add(-statuslist.ExpiryLeeway).Unix()) - 0.5
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "expired"},
		{"an exp that is text", func(t *testing.T) []byte {
			c := f.claims()
			c[4] = "tomorrow"
			return sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true)
		}, "NumericDate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := statuslist.VerifyCWT(c.token(t), uri, f.anchors, f.now)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want a refusal with %q", err, c.want)
			}
		})
	}
	t.Run("an exp within the leeway", func(t *testing.T) {
		c := f.claims()
		c[4] = f.now.Add(-statuslist.ExpiryLeeway + time.Second).Unix()
		if _, err := statuslist.VerifyCWT(sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true), uri, f.anchors, f.now); err != nil {
			t.Error(err)
		}
	})
	t.Run("ES384 by a P-384 key", func(t *testing.T) {
		h := f.headers()
		h[cose.HeaderLabelAlgorithm] = cose.AlgorithmES384
		h[cose.HeaderLabelX5Chain] = p384.Cert.Raw
		tok := signWith(t, p384.Key, cose.AlgorithmES384, cose.Headers{Protected: h}, f.claims())
		if _, err := statuslist.VerifyCWT(tok, uri, f.anchors, f.now); err != nil {
			t.Error(err)
		}
	})
	t.Run("the CoAP ID as typ", func(t *testing.T) {
		h := f.headers()
		h[cose.HeaderLabelType] = uint64(279)
		if _, err := statuslist.VerifyCWT(sign(t, f.signer.Key, cose.Headers{Protected: h}, f.claims(), true), uri, f.anchors, f.now); err != nil {
			t.Error(err)
		}
	})
	t.Run("an nbf within the leeway", func(t *testing.T) {
		c := f.claims()
		c[5] = f.now.Add(statuslist.ExpiryLeeway - time.Second).Unix()
		if _, err := statuslist.VerifyCWT(sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true), uri, f.anchors, f.now); err != nil {
			t.Error(err)
		}
	})
	t.Run("a critical typ", func(t *testing.T) {
		h := f.headers()
		h[cose.HeaderLabelCritical] = []any{cose.HeaderLabelType}
		if _, err := statuslist.VerifyCWT(sign(t, f.signer.Key, cose.Headers{Protected: h}, f.claims(), true), uri, f.anchors, f.now); err != nil {
			t.Error(err)
		}
	})
	t.Run("fractional iat and exp", func(t *testing.T) {
		c := f.claims()
		c[6] = float64(f.now.Unix()) + 0.25
		c[4] = float64(f.now.Add(time.Hour).Unix()) + 0.5
		list, err := statuslist.VerifyCWT(sign(t, f.signer.Key, cose.Headers{Protected: f.headers()}, c, true), uri, f.anchors, f.now)
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Unix(f.now.Add(time.Hour).Unix(), 5e8); !list.Expires.Equal(want) {
			t.Errorf("expires %v, want %v", list.Expires, want)
		}
	})
	t.Run("no EKU required", func(t *testing.T) {
		h := f.headers()
		h[cose.HeaderLabelX5Chain] = noEKU.Cert.Raw
		tok := sign(t, noEKU.Key, cose.Headers{Protected: h}, f.claims(), true)
		if _, err := statuslist.VerifyCWTSigner(tok, uri, f.anchors, f.now, nil); err != nil {
			t.Error(err)
		}
	})
}

func TestFetchCWT(t *testing.T) {
	f := newCWTFixture(t)
	tok := f.token(t)
	jwt, err := statuslist.Sign(statuslist.Token{URI: uri, IssuedAt: f.now, Expires: f.now.Add(time.Hour), Size: 8},
		f.signer.Key, x5c.Header(f.signer.Chain))
	if err != nil {
		t.Fatal(err)
	}
	// One URI serves both formats, by the Accept header (section 8.1).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Accept") {
		case statuslist.CWTMediaType:
			w.Header().Set("Content-Type", statuslist.CWTMediaType)
			_, _ = w.Write(tok)
		case statuslist.MediaType:
			w.Header().Set("Content-Type", statuslist.MediaType)
			_, _ = w.Write([]byte(jwt))
		default:
			w.WriteHeader(http.StatusNotAcceptable)
		}
	}))
	defer srv.Close()

	got, err := statuslist.FetchCWT(context.Background(), srv.Client(), srv.URL, statuslist.CWTMediaType)
	if err != nil || !bytes.Equal(got, tok) {
		t.Errorf("CWT: %v", err)
	}
	if got, err := statuslist.Fetch(context.Background(), srv.Client(), srv.URL); err != nil || got != jwt {
		t.Errorf("JWT: %v", err)
	}

	t.Run("a JWT answer to a CWT request", func(t *testing.T) {
		jwtOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", statuslist.MediaType)
			_, _ = w.Write([]byte(jwt))
		}))
		defer jwtOnly.Close()
		if _, err := statuslist.FetchCWT(context.Background(), jwtOnly.Client(), jwtOnly.URL, statuslist.CWTMediaType); err == nil {
			t.Error("accepted a JWT as a CWT")
		}
	})
}
