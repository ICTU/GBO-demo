package mdoc

import (
	"crypto/x509"
	"slices"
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
		{"https://issuer.test:8a/status", false},
	} {
		if httpsURI(c.uri) != c.ok {
			t.Errorf("httpsURI(%q) = %v, want %v", c.uri, !c.ok, c.ok)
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
		{name: "a uri that is tagged, not a text string", want: "text string",
			fields: statusList(t, map[string]any{"idx": uint64(1), "uri": cbor.Tag{Number: tagFullDate, Content: uri}})},
		{name: "a status that is null", fields: setField(t, "status", cbor.RawMessage{0xf6}), want: "status must be a map"},
		{name: "a status mechanism under a number", fields: setField(t, "status", map[any]any{1: "x"}), want: "text string"},
		{name: "a status that names no mechanism", fields: setField(t, "status", map[string]any{}), want: "names no mechanism"},
		{name: "a status_list certificate that is not a byte string", want: "status",
			fields: statusList(t, map[string]any{"idx": uint64(1), "uri": uri, "certificate": "MIIB"})},
		{name: "a status_list certificate that is tagged", want: "must be a byte string",
			fields: statusList(t, map[string]any{"idx": uint64(1), "uri": uri, "certificate": cbor.Tag{Number: tagEncodedCBOR, Content: []byte{1}}})},
		{name: "an identifier_list that is null", want: "identifier_list must be a map", fields: identifierList(t, cbor.RawMessage{0xf6})},
		{name: "an identifier_list without id", want: "needs a uri and an id", fields: identifierList(t, map[string]any{"uri": uri})},
		{name: "an identifier_list without uri", want: "needs a uri and an id", fields: identifierList(t, map[string]any{"id": []byte{1}})},
		{name: "an identifier_list id that is tagged", want: "id must be a byte string",
			fields: identifierList(t, map[string]any{"id": cbor.Tag{Number: tagEncodedCBOR, Content: []byte{1}}, "uri": uri})},
		{name: "an identifier_list certificate that does not parse", want: "identifier_list certificate",
			fields: identifierList(t, map[string]any{"id": []byte{1}, "uri": uri, "certificate": []byte{1, 2, 3}})},
		{name: "a status_list certificate that does not parse", want: "status_list certificate",
			fields: statusList(t, map[string]any{"idx": uint64(1), "uri": uri, "certificate": []byte{1, 2, 3}})},
	})
}

func identifierList(t *testing.T, list any) func(map[string]cbor.RawMessage) {
	return setField(t, "status", map[string]any{"identifier_list": list})
}

// The status of CIR 2024/2979 Annex II as amended by CIR 2026/1731
// (EAA-6.2.10.1-06, -11, -13.1 and -17): a status list, an identifier list,
// each with an optional certificate, or both; future members are read past,
// and named.
func TestStatusMechanisms(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())
	const uri = "https://issuer.test/status"
	list := map[string]any{"idx": uint64(1), "uri": uri}
	ids := map[string]any{"id": []byte{1}, "uri": "https://issuer.test/ids"}
	for _, c := range []struct {
		name       string
		status     map[string]any
		reference  bool
		mechanisms []string
	}{
		{"a status_list with a certificate",
			map[string]any{"status_list": map[string]any{"idx": uint64(1), "uri": uri, "certificate": f.root.Cert.Raw}},
			true, []string{"status_list"}},
		{"an identifier_list only", map[string]any{"identifier_list": ids}, false, []string{"identifier_list"}},
		{"an identifier_list with a certificate",
			map[string]any{"identifier_list": map[string]any{"id": []byte{1}, "uri": "https://issuer.test/ids", "certificate": f.root.Cert.Raw}},
			false, []string{"identifier_list"}},
		{"a status_list next to an identifier_list", map[string]any{"status_list": list, "identifier_list": ids},
			true, []string{"identifier_list", "status_list"}},
		{"a status_list next to a member for future use", map[string]any{"status_list": list, "future": "x"},
			true, []string{"future", "status_list"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, err := Verify(f.withFields(t, raw, setField(t, "status", c.status)), pidType, f.anchors, f.now, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := v.Status != nil; got != c.reference {
				t.Errorf("status reference %v, want one: %v", v.Status, c.reference)
			}
			if c.reference && (v.Status.URI != uri || v.Status.Index != 1) {
				t.Errorf("status reference %+v", v.Status)
			}
			if !slices.Equal(v.StatusMechanisms, c.mechanisms) {
				t.Errorf("mechanisms %v, want %v", v.StatusMechanisms, c.mechanisms)
			}
			_, identifier := c.status["identifier_list"]
			if got := v.IdentifierStatus != nil; got != identifier {
				t.Errorf("identifier reference %v, want one: %v", v.IdentifierStatus, identifier)
			}
			if identifier && (v.IdentifierStatus.URI != "https://issuer.test/ids" || !slices.Equal(v.IdentifierStatus.ID, []byte{1})) {
				t.Errorf("identifier reference %+v", v.IdentifierStatus)
			}
			// The named certificate is the root, not the signer.
			for name, got := range map[string]*x509.Certificate{"status_list": v.StatusCertificate, "identifier_list": v.IdentifierCertificate} {
				list, _ := c.status[name].(map[string]any)
				if _, named := list["certificate"]; named != (got != nil) || (named && !got.Equal(f.root.Cert)) {
					t.Errorf("%s certificate %v, want the root: %v", name, got, named)
				}
			}
		})
	}
	t.Run("a copy without status names no mechanism", func(t *testing.T) {
		d := f.document()
		d.Status = nil
		v, err := f.verify(f.issue(t, d))
		if err != nil || v.Status != nil || v.StatusMechanisms != nil {
			t.Errorf("status %v, mechanisms %v, %v", v.Status, v.StatusMechanisms, err)
		}
	})
}
