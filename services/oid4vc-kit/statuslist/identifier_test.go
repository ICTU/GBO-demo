package statuslist_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
)

// The identifier list of CIR 2024/2979 Annex II as amended by CIR 2026/1731
// (EAA-6.2.10.1-08 to -10).

var (
	onList  = []byte{0x01, 0x02}
	offList = []byte{0x01, 0x03}
)

// identifierClaims are the claims of a valid identifier list with onList on
// it, as a map to change.
func (f cwtFixture) identifierClaims() map[int]any {
	return map[int]any{2: uri, 6: f.now.Unix(), 4: f.now.Add(time.Hour).Unix(), 65534: uint64(600),
		65530: map[string]any{"identifiers": map[cbor.ByteString]any{cbor.ByteString(onList): map[string]any{}}}}
}

func (f cwtFixture) identifierHeaders() cose.ProtectedHeader {
	h := f.headers()
	h[cose.HeaderLabelType] = statuslist.IdentifierListMediaType
	return h
}

func (f cwtFixture) identifierList(t *testing.T, claims map[int]any) []byte {
	t.Helper()
	return sign(t, f.signer.Key, cose.Headers{Protected: f.identifierHeaders()}, claims, true)
}

func TestIdentifierListRevoked(t *testing.T) {
	f := newCWTFixture(t)
	list, err := statuslist.VerifyIdentifierList(f.identifierList(t, f.identifierClaims()), uri, f.anchors, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !list.Revoked(onList) || list.Revoked(offList) || list.Revoked(nil) {
		t.Error("only an identifier on the list is revoked")
	}
	if !list.Signer.Equal(f.signer.Cert) || list.TTL != 10*time.Minute || !list.Expires.Equal(time.Unix(f.now.Add(time.Hour).Unix(), 0)) {
		t.Errorf("signer %v, ttl %v, expires %v", list.Signer.Subject, list.TTL, list.Expires)
	}
}

// What the structure allows: an empty list, the aggregation_uri, members for
// future use, and information about an identifier.
func TestIdentifierListOptionalMembers(t *testing.T) {
	f := newCWTFixture(t)
	for name, structure := range map[string]map[string]any{
		"nothing revoked": {"identifiers": map[cbor.ByteString]any{}},
		"aggregation_uri and a future member": {"identifiers": map[cbor.ByteString]any{cbor.ByteString(offList): map[any]any{1: "x", "y": 2}},
			"aggregation_uri": "https://issuer.test/lists", "future": []int{1}},
	} {
		t.Run(name, func(t *testing.T) {
			claims := f.identifierClaims()
			claims[65530] = structure
			list, err := statuslist.VerifyIdentifierList(f.identifierList(t, claims), uri, f.anchors, f.now)
			if err != nil || list.Revoked(onList) {
				t.Errorf("revoked %v, %v", list.Revoked(onList), err)
			}
		})
	}
}

// withIdentifier puts an identifier of another CBOR type next to onList.
func withIdentifier(id any) func(map[int]any) {
	return func(c map[int]any) {
		c[65530] = map[string]any{"identifiers": map[any]any{cbor.ByteString(onList): map[string]any{}, id: map[string]any{}}}
	}
}

// withInfo and withAggregation change what the list says about onList, and
// its aggregation_uri.
func withInfo(info any) func(map[int]any) {
	return func(c map[int]any) {
		c[65530] = map[string]any{"identifiers": map[cbor.ByteString]any{cbor.ByteString(onList): info}}
	}
}

func withAggregation(uri any) func(map[int]any) {
	return func(c map[int]any) { c[65530].(map[string]any)["aggregation_uri"] = uri }
}

func TestIdentifierListRefusals(t *testing.T) {
	f := newCWTFixture(t)
	other := testpki.NewRoot(t, "other root")
	for name, c := range map[string]struct {
		claims func(map[int]any)
		header func(cose.ProtectedHeader)
		want   string
	}{
		"typ of a status list":            {header: func(h cose.ProtectedHeader) { h[cose.HeaderLabelType] = statuslist.CWTMediaType }, want: "typ must be"},
		"typ as the status list's number": {header: func(h cose.ProtectedHeader) { h[cose.HeaderLabelType] = int64(279) }, want: "typ must be"},
		"typ 0":                           {header: func(h cose.ProtectedHeader) { h[cose.HeaderLabelType] = int64(0) }, want: "typ must be"},
		"a signer under another root":     {header: func(h cose.ProtectedHeader) { h[cose.HeaderLabelX5Chain] = other.Cert.Raw }, want: "chain"},
		"no x5chain":                      {header: func(h cose.ProtectedHeader) { delete(h, cose.HeaderLabelX5Chain) }, want: "x5chain"},
		"a status list next to it":        {claims: func(c map[int]any) { c[65533] = f.claims()[65533] }, want: "must not hold a status list"},
		"a status list that is null":      {claims: func(c map[int]any) { c[65533] = nil }, want: "must not hold a status list"},
		"no identifier list":              {claims: func(c map[int]any) { delete(c, 65530) }, want: "identifier list claim is missing"},
		"no identifiers":                  {claims: func(c map[int]any) { c[65530] = map[string]any{} }, want: "identifier list claim is missing"},
		"an identifier as text":           {claims: func(c map[int]any) { c[65530] = map[string]any{"identifiers": map[string]any{"1": map[string]any{}}} }, want: "identifier must be"},
		"an identifier that is null":      {claims: withIdentifier(nil), want: "identifier must be"},
		"an identifier as a number":       {claims: withIdentifier(1), want: "identifier must be"},
		"an identifier that is tagged":    {claims: withIdentifier(cbor.Tag{Number: 37, Content: "a"}), want: "identifier must be"},
		"information that is a number":    {claims: withInfo(1), want: "claims"},
		"information that is null":        {claims: withInfo(nil), want: "about an identifier"},
		"information with a byte key":     {claims: withInfo(map[cbor.ByteString]any{"a": 1}), want: "about an identifier"},
		"aggregation_uri as a number":     {claims: withAggregation(1), want: "aggregation_uri"},
		"aggregation_uri that is null":    {claims: withAggregation(nil), want: "aggregation_uri"},
		"sub of another list":             {claims: func(c map[int]any) { c[2] = uri + "/other" }, want: "sub"},
		"no iat":                          {claims: func(c map[int]any) { delete(c, 6) }, want: "iat"},
		"no exp":                          {claims: func(c map[int]any) { delete(c, 4) }, want: "exp is missing"},
		"expired":                         {claims: func(c map[int]any) { c[4] = f.now.Add(-time.Hour).Unix() }, want: "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			claims, h := f.identifierClaims(), f.identifierHeaders()
			if c.claims != nil {
				c.claims(claims)
			}
			if c.header != nil {
				c.header(h)
			}
			tok := sign(t, f.signer.Key, cose.Headers{Protected: h}, claims, true)
			if _, err := statuslist.VerifyIdentifierList(tok, uri, f.anchors, f.now); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
	t.Run("signed by another key", func(t *testing.T) {
		tok := sign(t, other.Key, cose.Headers{Protected: f.identifierHeaders()}, f.identifierClaims(), true)
		if _, err := statuslist.VerifyIdentifierList(tok, uri, f.anchors, f.now); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("an identifier list is no status list", func(t *testing.T) {
		if _, err := statuslist.VerifyCWT(f.identifierList(t, f.identifierClaims()), uri, f.anchors, f.now); err == nil {
			t.Error("accepted as a status list")
		}
	})
}

func TestFetchIdentifierList(t *testing.T) {
	f := newCWTFixture(t)
	tok := f.identifierList(t, f.identifierClaims())
	contentType := statuslist.IdentifierListMediaType
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != statuslist.IdentifierListMediaType {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(tok)
	}))
	defer srv.Close()
	got, err := statuslist.FetchCWT(context.Background(), srv.Client(), srv.URL, statuslist.IdentifierListMediaType)
	if err != nil || !bytes.Equal(got, tok) {
		t.Errorf("identifier list: %v", err)
	}
	contentType = statuslist.CWTMediaType
	if _, err := statuslist.FetchCWT(context.Background(), srv.Client(), srv.URL, statuslist.IdentifierListMediaType); err == nil {
		t.Error("accepted a status list as an identifier list")
	}
}
