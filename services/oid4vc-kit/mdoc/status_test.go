package mdoc

import (
	"strconv"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestStatusURI(t *testing.T) {
	for _, c := range []struct {
		uri string
		ok  bool
	}{
		{"https://issuer.test/status/pid", true},
		{"https://[::1]:8443/status?list=1#frag", true},
		{"https://user@issuer.test:8443/status", true},
		{"https://issuer.test:65535/status", true},
		{"not a uri", false},
		{"http://issuer.test/status", false},
		{"ftp://issuer.test/status", false},
		{"https://:443/status", false},
		{"https://example.test/a b", false},
		{"https://issuer.test/status?list=%xx", false},
		{"https://issuer.test/status#one#two", false},
		{"https://issuer.test/status[a]", false},
		{"https://h]h/status", false},
		{"https://a@b@c/status", false},
		{"https://[::1/status", false},
		{"https://u[x]@h/status", false},
		{"https://issuer.test:80:90/status", false},
		{"https://::1/status", false},
		{"https://issuer.test:8a/status", false},
		{"https://[::1]x/status", false},
		{"https://issuer.test:65536/status", false},
		{"https://issuer.test:0/status", false},
	} {
		if statusURI(c.uri) != c.ok {
			t.Errorf("statusURI(%q) = %v, want %v", c.uri, !c.ok, c.ok)
		}
	}
}

// The status list reference (draft-ietf-oauth-status-list section 6.3) in
// the MSO.
func TestStatusReference(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())

	t.Run("the MSO holds status_list with idx and uri", func(t *testing.T) {
		var generic map[string]any
		if err := decMode.Unmarshal(msoInner(t, raw), &generic); err != nil {
			t.Fatal(err)
		}
		status, ok := generic["status"].(map[any]any)
		if !ok {
			t.Fatalf("no status in %v", generic)
		}
		sl, ok := status["status_list"].(map[any]any)
		if !ok || sl["idx"] != uint64(42) || sl["uri"] != "https://issuer.test/status/pid" {
			t.Fatalf("status %v", status)
		}
	})
	t.Run("a document without a reference has no status", func(t *testing.T) {
		d := f.document()
		d.Status = nil
		raw := f.issue(t, d)
		if msoOf(t, raw).Status != nil {
			t.Fatal("status without a reference")
		}
		if v, err := f.verify(raw); err != nil || v.Status != nil {
			t.Fatalf("%+v %v", v.Status, err)
		}
	})
	t.Run("index 0", func(t *testing.T) {
		d := f.document()
		d.Status.Index = 0
		if v, err := f.verify(f.issue(t, d)); err != nil || v.Status == nil || v.Status.Index != 0 {
			t.Fatalf("index 0: %+v %v", v.Status, err)
		}
	})
	t.Run("a uri that is not a status uri is not issued", func(t *testing.T) {
		d := f.document()
		d.Status.URI = "not a uri"
		_, err := Issue(d, f.signer.Key, f.signer.Chain)
		refused(t, err, "needs an absolute uri")
	})
	t.Run("an index the verifier would refuse is not issued", func(t *testing.T) {
		if strconv.IntSize < 64 {
			t.Skip("an int cannot hold an index above 2^31-1")
		}
		over := int64(maxIndex) + 1
		d := f.document()
		d.Status.Index = int(over)
		_, err := Issue(d, f.signer.Key, f.signer.Chain)
		refused(t, err, "below 2^31")
	})

	const uri = "https://issuer.test/status"
	f.runMSOCases(t, raw, []msoCase{
		{name: "a uri that is not a status uri", typed: func(m *mso) { m.Status.StatusList.URI = "not a uri" }, want: "needs a uri and an index"},
		{name: "idx null", typed: func(m *mso) { m.Status.StatusList.Index = nil }, want: "status idx must be an unsigned integer"},
		{name: "idx absent", fields: statusList(t, map[string]any{"uri": uri}), want: "needs a uri and an index"},
		{name: "idx a simple value", fields: statusList(t, map[string]any{"idx": cbor.RawMessage{0xe1}, "uri": uri}), want: "unsigned integer"},
		{name: "idx a bignum", fields: statusList(t, map[string]any{"idx": cbor.RawMessage{0xc2, 0x41, 0x01}, "uri": uri}), want: "unsigned integer"},
		{name: "idx with a self-described tag", fields: statusList(t, map[string]any{"idx": cbor.RawMessage{0xd9, 0xd9, 0xf7, 0x01}, "uri": uri}), want: "self-described"},
		{name: "a uri that is tagged, not a text string", want: "text string",
			fields: statusList(t, map[string]any{"idx": uint64(1), "uri": cbor.Tag{Number: tagFullDate, Content: uri}})},
		{name: "a status_list with a certificate is refused, not ignored", want: "not supported",
			fields: statusList(t, map[string]any{"idx": uint64(1), "uri": uri, "certificate": f.signer.Cert.Raw})},
		{name: "a status without status_list", typed: func(m *mso) { m.Status = &msoStatus{} }, want: "no status_list"},
		{name: "a status that is null", fields: setField(t, "status", cbor.RawMessage{0xf6}), want: "status must be a map"},
		{name: "a status with another mechanism", want: "not supported",
			fields: setField(t, "status", map[string]any{
				"status_list":     map[string]any{"idx": uint64(1), "uri": uri},
				"identifier_list": map[string]any{"id": []byte{1}, "uri": "https://issuer.test/ids"}})},
	})
}
