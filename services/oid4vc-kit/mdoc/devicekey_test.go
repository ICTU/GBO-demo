package mdoc

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The device key (a COSE_Key) and the rest of deviceKeyInfo.
func TestVerifyDeviceKey(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())
	set := func(label, v any) func(*mso) { return coseKey(t, func(k map[any]any) { k[label] = v }) }
	keyAuth := func(ka any) func(map[string]cbor.RawMessage) {
		return setIn(t, "deviceKeyInfo", "keyAuthorizations", ka)
	}
	keyInfo := func(ki any) func(map[string]cbor.RawMessage) { return setIn(t, "deviceKeyInfo", "keyInfo", ki) }

	f.runMSOCases(t, raw, []msoCase{
		{name: "a device key with its private part", typed: set(int64(coseKeyD), f.holder.D.FillBytes(make([]byte, 32))), want: "private key"},
		{name: "key_ops deriveKey only", typed: set(uint64(coseKeyOps), []any{uint64(7)}), want: "do not allow verifying"},
		{name: "alg ECDH-ES", typed: set(uint64(coseKeyAlg), int64(-25)), want: "another algorithm"},
		{name: "ES256 with key_ops verify",
			typed: coseKey(t, func(k map[any]any) {
				k[uint64(coseKeyOps)], k[uint64(coseKeyAlg)] = []any{uint64(coseKeyOpVerify)}, int64(-7)
			})},
		{name: "ESP256, the fully specified ES256", typed: set(uint64(coseKeyAlg), int64(-9))},
		{name: "key_ops with a value that is not an operation", typed: set(int64(coseKeyOps), []any{true, uint64(coseKeyOpVerify)}), want: "key_ops holds a value"},
		{name: "a label that is not an integer or text string", want: "not an integer or text string",
			typed: coseKey(t, func(k map[any]any) {
				k[cbor.SimpleValue(1)] = k[uint64(1)]
				delete(k, uint64(1))
			})},
		{name: "a text label", typed: set("example", true)},
		{name: "a kid that is not a byte string", typed: set(uint64(coseKeyKid), uint64(7)), want: "byte string"},
		{name: "a Base IV that is not a byte string", typed: set(uint64(coseKeyBaseIV), uint64(7)), want: "byte string"},
		{name: "a tagged device key", want: "deviceKey must be a map",
			typed: func(m *mso) {
				m.DeviceKeyInfo.DeviceKey = encode(t, cbor.Tag{Number: tagFullDate, Content: cbor.RawMessage(m.DeviceKeyInfo.DeviceKey)})
			}},
		{name: "empty keyAuthorizations", fields: keyAuth(map[string]any{}), want: "keyAuthorizations"},
		{name: "keyAuthorizations with a namespace in both", want: "keyAuthorizations",
			fields: keyAuth(map[string]any{"nameSpaces": []any{pidNS}, "dataElements": map[string]any{pidNS: []any{"family_name"}}})},
		{name: "keyAuthorizations with an empty list", fields: keyAuth(map[string]any{"nameSpaces": []any{}}), want: "keyAuthorizations"},
		{name: "keyAuthorizations with an unknown member", fields: keyAuth(map[string]any{"other": true}), want: "keyAuthorizations"},
		{name: "keyAuthorizations with an identifier that is not a string", want: "keyAuthorizations",
			fields: keyAuth(map[string]any{"dataElements": map[string]any{pidNS: []any{uint64(1)}}})},
		{name: "valid keyAuthorizations", fields: keyAuth(map[string]any{"dataElements": map[string]any{pidNS: []any{"family_name"}}})},
		{name: "keyInfo that is not a map", fields: keyInfo(false), want: "keyInfo"},
		{name: "keyInfo with a text key", fields: keyInfo(map[string]any{"a": 1}), want: "keyInfo"},
		{name: "a valid keyInfo", fields: keyInfo(map[int64]any{-1: "x", 7: true})},
	})
	t.Run("y as its sign bit", func(t *testing.T) {
		odd := f.holder.Y.Bit(0) == 1
		v, err := f.verify(f.resign(t, raw, set(int64(coseKeyY), odd)))
		if err != nil || !v.DeviceKey.Equal(&f.holder.PublicKey) {
			t.Fatalf("compressed: %v", err)
		}
		if v, err := f.verify(f.resign(t, raw, set(int64(coseKeyY), !odd))); err == nil && v.DeviceKey.Equal(&f.holder.PublicKey) {
			t.Error("the other sign gave the same key")
		}
	})
}
