package mdoc

import (
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The disclosed items: their digests, their encoding and their values, and
// the IssuerSigned structure that holds them.
func TestVerifyItems(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())
	first := func(t *testing.T, is rawIssuerSigned) issuerSignedItem { return item(t, is.NameSpaces[pidNS][0]) }

	for _, c := range []struct {
		name  string
		build func(t *testing.T) []byte
		want  string
	}{
		{"a changed value", func(t *testing.T) []byte {
			is := decodeIssuerSigned(t, raw)
			it := first(t, is)
			it.ElementValue = "de Vries"
			is.NameSpaces[pidNS][0] = encode(t, cbor.Tag{Number: tagEncodedCBOR, Content: encode(t, it)})
			return encode(t, is)
		}, "digest does not match"},
		{"a digest the MSO does not hold", func(t *testing.T) []byte {
			id := first(t, decodeIssuerSigned(t, raw)).DigestID
			return f.resign(t, raw, func(m *mso) { delete(m.ValueDigests[pidNS], id) })
		}, "digest does not match"},
		{"an item from another copy", func(t *testing.T) []byte {
			is := decodeIssuerSigned(t, raw)
			is.NameSpaces[pidNS][0] = decodeIssuerSigned(t, f.issue(t, f.document())).NameSpaces[pidNS][0]
			return encode(t, is)
		}, "digest does not match"},
		{"a namespace the MSO has no digests for", func(t *testing.T) []byte {
			is := decodeIssuerSigned(t, raw)
			is.NameSpaces["org.example.unsigned"] = []cbor.RawMessage{}
			return encode(t, is)
		}, "no signed items"},
		{"a namespace without items", func(t *testing.T) []byte {
			is := decodeIssuerSigned(t, raw)
			is.NameSpaces[pidNS] = []cbor.RawMessage{}
			return encode(t, is)
		}, "no signed items"},
		{"an item without elementValue", func(t *testing.T) []byte {
			return f.replaceItem(t, raw, "family_name", func(it issuerSignedItem) any {
				return map[string]any{"digestID": it.DigestID, "random": it.Random, "elementIdentifier": it.ElementIdentifier}
			})
		}, "lacks elementValue"},
		// These two have their digest also under digestID 0, which null
		// would decode as.
		{"a digestID that is null", func(t *testing.T) []byte {
			return f.replaceItem(t, raw, "family_name", func(it issuerSignedItem) any {
				return map[string]any{"digestID": nil, "random": it.Random, "elementIdentifier": it.ElementIdentifier, "elementValue": "x"}
			}, 0)
		}, "digestID has the wrong type"},
		{"an empty elementIdentifier", func(t *testing.T) []byte {
			return f.replaceItem(t, raw, "family_name", func(it issuerSignedItem) any {
				return map[string]any{"digestID": it.DigestID, "random": it.Random, "elementIdentifier": "", "elementValue": "x"}
			}, 0)
		}, "empty elementIdentifier"},
		{"a tagged item", func(t *testing.T) []byte {
			return f.replaceItem(t, raw, "family_name", func(it issuerSignedItem) any {
				return cbor.Tag{Number: tagFullDate, Content: cbor.RawMessage(encode(t, it))}
			})
		}, "IssuerSignedItemBytes"},
		{"a self-described tag around an item", func(t *testing.T) []byte {
			is := decodeIssuerSigned(t, raw)
			is.NameSpaces[pidNS][0] = append([]byte{0xd9, 0xd9, 0xf7}, is.NameSpaces[pidNS][0]...)
			return encode(t, is)
		}, "self-described"},
		{"a tagged namespace", func(t *testing.T) []byte {
			is := decodeIssuerSigned(t, raw)
			tagged := cbor.Tag{Number: tagFullDate, Content: pidNS}
			return encode(t, map[any]any{"nameSpaces": map[any]any{tagged: is.NameSpaces[pidNS]}, "issuerAuth": is.IssuerAuth})
		}, "a namespace must be a text string"},
		{"a tag around issuerSigned", func(t *testing.T) []byte {
			return encode(t, cbor.Tag{Number: tagFullDate, Content: cbor.RawMessage(raw)})
		}, "issuerSigned must be a map"},
		{"a tag around the items of a namespace", func(t *testing.T) []byte {
			is := decodeIssuerSigned(t, raw)
			return encode(t, map[string]any{
				"nameSpaces": map[string]any{pidNS: cbor.Tag{Number: tagFullDate, Content: is.NameSpaces[pidNS]}},
				"issuerAuth": is.IssuerAuth})
		}, "must be an array"},
		{"nameSpaces null", func(t *testing.T) []byte {
			return encode(t, map[string]any{"nameSpaces": nil, "issuerAuth": decodeIssuerSigned(t, raw).IssuerAuth})
		}, "non-empty map"},
		{"nameSpaces empty", func(t *testing.T) []byte {
			return encode(t, map[string]any{"nameSpaces": map[string]any{}, "issuerAuth": decodeIssuerSigned(t, raw).IssuerAuth})
		}, "non-empty map"},
		{"nameSpaces left out", func(t *testing.T) []byte {
			return encode(t, map[string]any{"issuerAuth": decodeIssuerSigned(t, raw).IssuerAuth})
		}, ""},
		// Issue refuses these values, so they are put in by hand.
		{"a date that is not on the calendar", func(t *testing.T) []byte {
			return f.replaceItem(t, raw, "birth_date", value(cbor.Tag{Number: tagFullDate, Content: "1990-02-30"}))
		}, "not a full-date"},
		{"a full-date in year 0", func(t *testing.T) []byte {
			return f.replaceItem(t, raw, "birth_date", value(cbor.Tag{Number: tagFullDate, Content: "0000-01-01"}))
		}, "years 1 to 9999"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := f.verify(c.build(t))
			check(t, err, c.want)
			// A verifier may record the error: it names no value.
			for _, v := range []string{"1990-02-30", "0000-01-01"} {
				if err != nil && strings.Contains(err.Error(), v) {
					t.Errorf("the refusal quotes the value %s: %v", v, err)
				}
			}
		})
	}
	t.Run("an item left out still verifies", func(t *testing.T) {
		is := decodeIssuerSigned(t, raw)
		is.NameSpaces[pidNS] = is.NameSpaces[pidNS][1:]
		v, err := f.verify(encode(t, is))
		if err != nil || len(v.Items[pidNS]) != len(f.document().Items)-1 {
			t.Fatalf("%v %v", v.Items, err)
		}
	})
}
