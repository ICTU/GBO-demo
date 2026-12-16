package statuslist_test

import (
	"encoding/json"
	"testing"
	"time"

	"gbo-demo/oid4vc-kit/statuslist"
)

func TestParseMaintained(t *testing.T) {
	got, err := statuslist.ParseMaintained(json.RawMessage(`{"status":{"status_list":{"idx":0,"uri":"https://wp.test/1"}},"exp":1800000000}`))
	if err != nil || got == nil || got.Reference != (statuslist.Reference{URI: "https://wp.test/1", Index: 0}) || !got.Until.Equal(time.Unix(1800000000, 0)) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, raw := range []string{"", "null"} {
		if got, err := statuslist.ParseMaintained(json.RawMessage(raw)); got != nil || err != nil {
			t.Errorf("missing %q: %+v %v", raw, got, err)
		}
	}
	for name, raw := range map[string]string{
		"not an object":  `"x"`,
		"no status":      `{"exp":1800000000}`,
		"no status_list": `{"status":{},"exp":1800000000}`,
		"no idx":         `{"status":{"status_list":{"uri":"https://wp.test/1"}},"exp":1800000000}`,
		"negative idx":   `{"status":{"status_list":{"idx":-1,"uri":"https://wp.test/1"}},"exp":1800000000}`,
		"http uri":       `{"status":{"status_list":{"idx":1,"uri":"http://wp.test/1"}},"exp":1800000000}`,
		"no exp":         `{"status":{"status_list":{"idx":1,"uri":"https://wp.test/1"}}}`,
	} {
		if got, err := statuslist.ParseMaintained(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: %+v without an error", name, got)
		}
	}
}
