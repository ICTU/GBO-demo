package mdoc

import (
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// The MSO's fields and their CBOR types.
func TestVerifyMSOStructure(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())
	tagged := func(field string) func(map[string]cbor.RawMessage) {
		return func(fields map[string]cbor.RawMessage) {
			var s string
			if err := decMode.Unmarshal(fields[field], &s); err != nil {
				t.Fatal(err)
			}
			fields[field] = encode(t, cbor.Tag{Number: tagFullDate, Content: s})
		}
	}
	valueDigests := func(fields map[string]cbor.RawMessage) map[string]map[uint64][]byte {
		var d map[string]map[uint64][]byte
		if err := decMode.Unmarshal(fields["valueDigests"], &d); err != nil {
			t.Fatal(err)
		}
		return d
	}

	f.runMSOCases(t, raw, []msoCase{
		{name: "a digest that is not a SHA-256 digest", want: "malformed",
			typed: func(m *mso) { m.ValueDigests["org.example.other"] = map[uint64][]byte{1: {1, 2, 3}} }},
		{name: "a digest that is an array, not a byte string", want: "byte string",
			fields: func(fields map[string]cbor.RawMessage) {
				asArray := map[string]map[uint64][]uint64{}
				for ns, ids := range valueDigests(fields) {
					asArray[ns] = map[uint64][]uint64{}
					for id, d := range ids {
						for _, b := range d {
							asArray[ns][id] = append(asArray[ns][id], uint64(b))
						}
					}
				}
				fields["valueDigests"] = encode(t, asArray)
			}},
		{name: "a namespace in valueDigests that is tagged", want: "a namespace in valueDigests must be a text string",
			fields: func(fields map[string]cbor.RawMessage) {
				var d map[string]cbor.RawMessage
				if err := decMode.Unmarshal(fields["valueDigests"], &d); err != nil {
					t.Fatal(err)
				}
				fields["valueDigests"] = encode(t, map[any]any{cbor.Tag{Number: tagFullDate, Content: pidNS}: d[pidNS]})
			}},
		{name: "field names are case-sensitive", want: "docType must be a text string",
			fields: func(fields map[string]cbor.RawMessage) {
				fields["DOCTYPE"] = fields["docType"]
				delete(fields, "docType")
			}},
		{name: "a tagged docType", fields: tagged("docType"), want: "text string"},
		{name: "a tagged version", fields: tagged("version"), want: "text string"},
		{name: "a tagged digestAlgorithm", fields: tagged("digestAlgorithm"), want: "text string"},
		{name: "no docType", noDocType: true, want: "docType must be a text string",
			fields: func(fields map[string]cbor.RawMessage) { delete(fields, "docType") }},
		{name: "an empty docType", noDocType: true, want: "docType",
			typed: func(m *mso) { m.DocType = "" }},
	})
	t.Run("the digest table is checked when nothing is disclosed", func(t *testing.T) {
		none := f.resign(t, raw, func(m *mso) { m.ValueDigests = map[string]map[uint64][]byte{} })
		_, err := f.verify(encode(t, map[string]any{"issuerAuth": decodeIssuerSigned(t, none).IssuerAuth}))
		refused(t, err, "no valueDigests")
	})
}

func TestVerifyValidity(t *testing.T) {
	f := newFixture(t)
	d := f.document()
	raw := f.issue(t, d)
	signed := func(s string) func(*mso) {
		return func(m *mso) { m.ValidityInfo.Signed = cbor.Tag{Number: tagDateTime, Content: s} }
	}
	// The same instant as the fixture's signed, written otherwise.
	whole := f.now.UTC().Truncate(time.Second)

	f.runMSOCases(t, raw, []msoCase{
		{name: "before validFrom", now: d.ValidFrom.Add(-time.Second), want: "not valid yet"},
		{name: "at validUntil, both ends inclusive", now: d.ValidUntil},
		{name: "after validUntil", now: d.ValidUntil.Add(time.Second), want: "has expired"},
		{name: "signed after validFrom", now: d.ValidFrom.Add(2 * time.Minute), want: "signed is after validFrom",
			typed: func(m *mso) { m.ValidityInfo.Signed = tdate(d.ValidFrom.Add(time.Minute)) }},
		{name: "signed before the signing certificate is valid", want: "within the validity of the signing certificate",
			typed: func(m *mso) { m.ValidityInfo.Signed = tdate(f.signer.Cert.NotBefore.Add(-time.Hour)) }},
		{name: "validUntil after the signing certificate", want: "within the validity of the signing certificate",
			typed: func(m *mso) { m.ValidityInfo.ValidUntil = tdate(f.signer.Cert.NotAfter.Add(time.Hour)) }},
		{name: "validUntil at validFrom", want: "validFrom is not before validUntil",
			typed: func(m *mso) { m.ValidityInfo.ValidUntil = m.ValidityInfo.ValidFrom }},
		{name: "a tdate with a comma fraction", typed: signed(whole.Format("2006-01-02T15:04:05") + ",000Z"), want: "without fractions of seconds"},
		{name: "a tdate with a dot fraction", typed: signed(whole.Format("2006-01-02T15:04:05") + ".000Z"), want: "without fractions of seconds"},
		{name: "a tdate with an offset", typed: signed(whole.In(time.FixedZone("", 3600)).Format(time.RFC3339)), want: "without fractions of seconds"},
		{name: "an expectedUpdate that is true", fields: setIn(t, "validityInfo", "expectedUpdate", true), want: "validityInfo"},
		{name: "an expectedUpdate that is null", fields: setIn(t, "validityInfo", "expectedUpdate", cbor.RawMessage{0xf6}), want: "expectedUpdate"},
		{name: "an expectedUpdate that is undefined", fields: setIn(t, "validityInfo", "expectedUpdate", cbor.RawMessage{0xf7}), want: "expectedUpdate"},
		{name: "an expectedUpdate with a fraction", want: "expectedUpdate",
			typed: func(m *mso) {
				m.ValidityInfo.ExpectedUpdate = &cbor.Tag{Number: tagDateTime, Content: f.now.UTC().Format("2006-01-02T15:04:05") + ".5Z"}
			}},
		{name: "a valid expectedUpdate",
			typed: func(m *mso) { u := tdate(f.now.Add(time.Hour)); m.ValidityInfo.ExpectedUpdate = &u }},
	})
}
