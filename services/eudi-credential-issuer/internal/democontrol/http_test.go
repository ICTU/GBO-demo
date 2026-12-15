package democontrol_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/democontrol"
	"gbo-demo/eudi-credential-issuer/internal/issuance"
)

func config() issuance.Config {
	return issuance.Config{
		BatchSize: 4,
		Providers: []issuance.Provider{{Name: "tax"}, {Name: "civil"}},
		Configurations: []issuance.CredentialConfiguration{
			{ID: "income-2024", Provider: "tax", ValidDays: 365, Display: []issuance.Display{{Name: "Inkomensverklaring 2024", Locale: "nl"}}},
			{ID: "income-2025", Provider: "tax", ValidDays: 1, Display: []issuance.Display{{Name: "Inkomensverklaring 2025", Locale: "nl"}}},
			{ID: "death", Provider: "civil"},
		},
	}
}

func newOverrides() *democontrol.Overrides {
	cfg := config()
	return democontrol.NewOverrides(cfg, issuance.ConfiguredSettings(cfg))
}

func call(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: %d %q is not JSON", method, path, rec.Code, rec.Body.String())
	}
	return rec.Code, out
}

func view(t *testing.T, h http.Handler) democontrol.View {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/demo/settings", nil))
	var v democontrol.View
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &v) != nil {
		t.Fatalf("GET /demo/settings = %d %s", rec.Code, rec.Body.String())
	}
	return v
}

func provider(v democontrol.View, name string) democontrol.ProviderSettings {
	for _, p := range v.Providers {
		if p.Name == name {
			return p
		}
	}
	return democontrol.ProviderSettings{}
}

func configuration(v democontrol.View, id string) democontrol.ConfigurationSettings {
	for _, c := range v.Configurations {
		if c.ID == id {
			return c
		}
	}
	return democontrol.ConfigurationSettings{}
}

// A1, A6: without changes, and after a restart, the configuration's
// settings are in force.
func TestSettingsOfTheConfiguration(t *testing.T) {
	v := view(t, handler(newOverrides()))
	if p := provider(v, "tax"); p.BatchSize != 4 || p.Overridden {
		t.Errorf("tax = %+v, want the configured batch size 4", p)
	}
	if c := configuration(v, "income-2024"); c.ReusePolicy != nil || c.BatchSize != 4 || c.Name != "Inkomensverklaring 2024" {
		t.Errorf("income-2024 = %+v, want no policy and the provider's batch size", c)
	}
}

// A2, A3, A5: a provider's batch size and a configuration's reuse policy are
// set, in force at once, and reset.
func TestChangeSettings(t *testing.T) {
	o := newOverrides()
	h := handler(o)
	if status, body := call(t, h, http.MethodPut, "/demo/settings/providers/tax", `{"batch_size":6}`); status != http.StatusOK {
		t.Fatalf("A2: %d %v", status, body)
	}
	if o.BatchSize("tax") != 6 || o.BatchSize("civil") != 4 {
		t.Errorf("A2: batch sizes tax %d, civil %d; want 6 and 4", o.BatchSize("tax"), o.BatchSize("civil"))
	}
	if c := configuration(view(t, h), "income-2025"); c.BatchSize != 6 {
		t.Errorf("A2: income-2025 shows batch size %d, want the provider's 6", c.BatchSize)
	}

	status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024",
		`{"reuse_policy":{"methods":["once_only"],"batch_size":3,"reissue_trigger_unused":1}}`)
	if status != http.StatusOK {
		t.Fatalf("A3: %d %v", status, body)
	}
	if p, ok := o.ReusePolicy("income-2024"); !ok || p.BatchSize != 3 || p.ReissueTriggerUnused == nil || *p.ReissueTriggerUnused != 1 || !reflect.DeepEqual(p.Methods, []string{issuance.ReuseOnceOnly}) {
		t.Errorf("A3: income-2024 policy = %+v %v", p, ok)
	}
	if _, ok := o.ReusePolicy("income-2025"); ok {
		t.Error("A3: income-2025 got a policy too")
	}
	if c := configuration(view(t, h), "income-2024"); c.BatchSize != 3 || !c.Overridden {
		t.Errorf("A3: income-2024 = %+v, want the policy's batch size 3", c)
	}

	if status, body := call(t, h, http.MethodDelete, "/demo/settings/configurations/income-2024", ""); status != http.StatusOK {
		t.Fatalf("A5: %d %v", status, body)
	}
	if _, ok := o.ReusePolicy("income-2024"); ok {
		t.Error("A5: the policy is still in force")
	}
	if status, body := call(t, h, http.MethodDelete, "/demo/settings/providers/tax", ""); status != http.StatusOK || o.BatchSize("tax") != 4 {
		t.Fatalf("reset tax: %d %v, batch size %d", status, body, o.BatchSize("tax"))
	}
}

// A4: the issuer refuses an invalid setting and says why; nothing changes.
func TestInvalidSettingsAreRefused(t *testing.T) {
	o := newOverrides()
	h := handler(o)
	for name, tc := range map[string]struct {
		method, path, body string
		status             int
		code               string
	}{
		"policy batch size below 2": {http.MethodPut, "/demo/settings/configurations/income-2024",
			`{"reuse_policy":{"methods":["once_only"],"batch_size":1,"reissue_trigger_unused":0}}`, http.StatusBadRequest, "invalid_setting"},
		"negative trigger": {http.MethodPut, "/demo/settings/configurations/income-2024",
			`{"reuse_policy":{"methods":["once_only"],"batch_size":3,"reissue_trigger_unused":-1}}`, http.StatusBadRequest, "invalid_setting"},
		"trigger equal to the batch size": {http.MethodPut, "/demo/settings/configurations/income-2024",
			`{"reuse_policy":{"methods":["once_only"],"batch_size":3,"reissue_trigger_unused":3}}`, http.StatusBadRequest, "invalid_setting"},
		"unsupported method": {http.MethodPut, "/demo/settings/configurations/income-2024",
			`{"reuse_policy":{"methods":["twice_only"],"batch_size":3}}`, http.StatusBadRequest, "invalid_setting"},
		"provider batch size 0": {http.MethodPut, "/demo/settings/providers/tax", `{"batch_size":0}`, http.StatusBadRequest, "invalid_setting"},
		"no batch size":         {http.MethodPut, "/demo/settings/providers/tax", `{}`, http.StatusBadRequest, "invalid_setting"},
		"unknown field":         {http.MethodPut, "/demo/settings/providers/tax", `{"batch":6}`, http.StatusBadRequest, "invalid_request"},
		"unknown provider":      {http.MethodPut, "/demo/settings/providers/nobody", `{"batch_size":6}`, http.StatusNotFound, "unknown_provider"},
		"unknown configuration": {http.MethodPut, "/demo/settings/configurations/nothing",
			`{"reuse_policy":{"methods":["once_only"],"batch_size":3,"reissue_trigger_unused":1}}`, http.StatusNotFound, "unknown_configuration"},
	} {
		t.Run(name, func(t *testing.T) {
			status, body := call(t, h, tc.method, tc.path, tc.body)
			if status != tc.status || body["error"] != tc.code || body["error_description"] == "" {
				t.Errorf("%d %v, want %d %s with a reason", status, body, tc.status, tc.code)
			}
		})
	}
	v := view(t, h)
	if p := provider(v, "tax"); p.Overridden {
		t.Errorf("a refused change was applied: %+v", p)
	}
	if c := configuration(v, "income-2024"); c.ReusePolicy != nil {
		t.Errorf("a refused change was applied: %+v", c)
	}
}

func handler(o *democontrol.Overrides) http.Handler {
	return democontrol.Handler(o, democontrol.NewEventLog(&democontrol.MemoryEvents{}, time.Now, slog.Default()))
}

// H10: a policy's batch size stays within its provider's, so the issuer never
// advertises a smaller batch than a policy prescribes: a larger policy is
// refused, and so is a provider batch below an existing policy.
func TestPolicyWithinProviderBatch(t *testing.T) {
	o := newOverrides()
	h := handler(o)
	policy := func(batch string) string {
		return `{"reuse_policy":{"methods":["once_only"],"batch_size":` + batch + `,"reissue_trigger_unused":1}}`
	}
	if status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024", policy("5")); status != http.StatusBadRequest || body["error"] != "invalid_setting" {
		t.Errorf("a policy of 5 over a provider of 4: %d %v, want invalid_setting", status, body)
	}
	if status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024", policy("3")); status != http.StatusOK {
		t.Fatalf("a policy of 3: %d %v", status, body)
	}
	if status, body := call(t, h, http.MethodPut, "/demo/settings/providers/tax", `{"batch_size":2}`); status != http.StatusBadRequest || body["error"] != "invalid_setting" {
		t.Errorf("provider 2 under a policy of 3: %d %v, want invalid_setting", status, body)
	}
	if status, body := call(t, h, http.MethodPut, "/demo/settings/providers/tax", `{"batch_size":6}`); status != http.StatusOK {
		t.Fatalf("provider 6: %d %v", status, body)
	}
	if status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024", policy("5")); status != http.StatusOK {
		t.Errorf("a policy of 5 under a provider of 6: %d %v", status, body)
	}
	if o.BatchSize("tax") != 6 {
		t.Errorf("provider batch %d, want 6", o.BatchSize("tax"))
	}
}

// H2, H3, H4, H11: the other reuse methods are set over the API, with the
// lifetime-left trigger in seconds, and shown with the most credentials a
// wallet gets per request and only the fields the methods take.
func TestOtherReuseMethods(t *testing.T) {
	o := newOverrides()
	h := handler(o)
	if status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024/validity", `{"kind":"short"}`); status != http.StatusOK {
		t.Fatalf("short validity: %d %v", status, body)
	}
	for name, tc := range map[string]struct {
		body     string
		methods  []string
		perReq   int
		leftSecs int64
	}{
		"H11 limited_time, 1h left of a short validity": {`{"reuse_policy":{"methods":["limited_time"],"reissue_trigger_lifetime_left":3600}}`,
			[]string{"limited_time"}, 1, 3600},
		"H3 rotating-batch before once_only": {`{"reuse_policy":{"methods":["rotating-batch","once_only"],"batch_size":4,"reissue_trigger_unused":1,"reissue_trigger_lifetime_left":3600}}`,
			[]string{"rotating-batch", "once_only"}, 4, 3600},
		"H4 per-relying-party before limited_time": {`{"reuse_policy":{"methods":["per-relying-party","limited_time"],"batch_size":4,"reissue_trigger_unused":1,"reissue_trigger_lifetime_left":3600}}`,
			[]string{"per-relying-party", "limited_time"}, 4, 3600},
	} {
		t.Run(name, func(t *testing.T) {
			if status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024", tc.body); status != http.StatusOK {
				t.Fatalf("%d %v", status, body)
			}
			c := configuration(view(t, h), "income-2024")
			if c.ReusePolicy == nil || !reflect.DeepEqual(c.ReusePolicy.Methods, tc.methods) || c.ReusePolicy.ReissueTriggerLifetimeLeft == nil || *c.ReusePolicy.ReissueTriggerLifetimeLeft != tc.leftSecs || c.BatchSize != tc.perReq {
				t.Errorf("income-2024 = %+v %+v, want %v, %ds left, %d per request", c, c.ReusePolicy, tc.methods, tc.leftSecs, tc.perReq)
			}
			if (c.ReusePolicy.BatchSize != nil) != (tc.perReq > 1) || (c.ReusePolicy.ReissueTriggerUnused != nil) != (tc.perReq > 1) {
				t.Errorf("fields shown: batch_size %v, reissue_trigger_unused %v", c.ReusePolicy.BatchSize, c.ReusePolicy.ReissueTriggerUnused)
			}
			if p, _ := o.ReusePolicy("income-2024"); p.ReissueTriggerLifetimeLeft != time.Duration(tc.leftSecs)*time.Second {
				t.Errorf("issuer policy lifetime left = %v, want %ds", p.ReissueTriggerLifetimeLeft, tc.leftSecs)
			}
		})
	}
}

// H5 to H9 over the API: the issuer refuses the policy and says why;
// nothing changes.
func TestOtherReuseMethodsRefused(t *testing.T) {
	o := newOverrides()
	h := handler(o)
	for name, body := range map[string]string{
		"H5 rotating-batch alone":                                    `{"reuse_policy":{"methods":["rotating-batch"],"batch_size":4,"reissue_trigger_lifetime_left":3600}}`,
		"H6 once_only and limited_time":                              `{"reuse_policy":{"methods":["once_only","limited_time"],"batch_size":4,"reissue_trigger_unused":1,"reissue_trigger_lifetime_left":3600}}`,
		"H7 per-relying-party without a trigger on unused":           `{"reuse_policy":{"methods":["per-relying-party","once_only"],"batch_size":4,"reissue_trigger_lifetime_left":3600}}`,
		"H8 lifetime left of 7 days of 365":                          `{"reuse_policy":{"methods":["limited_time"],"reissue_trigger_lifetime_left":604800}}`,
		"H9 limited_time without a trigger on lifetime left":         `{"reuse_policy":{"methods":["limited_time"]}}`,
		"H9 rotating-batch without a trigger on lifetime left":       `{"reuse_policy":{"methods":["rotating-batch","once_only"],"batch_size":4,"reissue_trigger_unused":1}}`,
		"lifetime left beyond any validity":                          `{"reuse_policy":{"methods":["limited_time"],"reissue_trigger_lifetime_left":9223372036854775807}}`,
		"limited_time with an explicit batch size 0":                 `{"reuse_policy":{"methods":["limited_time"],"batch_size":0,"reissue_trigger_lifetime_left":3600}}`,
		"once_only with an explicit lifetime left 0":                 `{"reuse_policy":{"methods":["once_only"],"batch_size":4,"reissue_trigger_unused":1,"reissue_trigger_lifetime_left":0}}`,
		"limited_time with an explicit trigger on unused 0":          `{"reuse_policy":{"methods":["limited_time"],"reissue_trigger_unused":0,"reissue_trigger_lifetime_left":3600}}`,
		"limited_time with lifetime left 0":                          `{"reuse_policy":{"methods":["limited_time"],"reissue_trigger_lifetime_left":0}}`,
		"per-relying-party before limited_time, trigger on unused 0": `{"reuse_policy":{"methods":["per-relying-party","limited_time"],"batch_size":4,"reissue_trigger_unused":0,"reissue_trigger_lifetime_left":3600}}`,
		"once_only, trigger on unused 0":                             `{"reuse_policy":{"methods":["once_only"],"batch_size":2,"reissue_trigger_unused":0}}`,
		"negative lifetime left":                                     `{"reuse_policy":{"methods":["limited_time"],"reissue_trigger_lifetime_left":-1}}`,
	} {
		t.Run(name, func(t *testing.T) {
			status, out := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024", body)
			if status != http.StatusBadRequest || out["error"] != "invalid_setting" || out["error_description"] == "" {
				t.Errorf("%d %v, want invalid_setting with a reason", status, out)
			}
		})
	}
	if c := configuration(view(t, h), "income-2024"); c.ReusePolicy != nil {
		t.Errorf("a refused policy was applied: %+v", c.ReusePolicy)
	}
}

// H8: a validity change that would leave the lifetime-left trigger at or
// beyond the shortest validity is refused. In days that is 24 hours, the
// validity of an offer without a revocation reference.
func TestValidityKeepsThePolicyTrigger(t *testing.T) {
	o := newOverrides()
	h := handler(o)
	if status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2025/validity", `{"kind":"minutes","minutes":120}`); status != http.StatusOK {
		t.Fatalf("120 minutes: %d %v", status, body)
	}
	if status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2025",
		`{"reuse_policy":{"methods":["limited_time"],"reissue_trigger_lifetime_left":5400}}`); status != http.StatusOK {
		t.Fatalf("90 minutes left of 120: %d %v", status, body)
	}
	for name, body := range map[string]string{
		"60 minutes": `{"kind":"minutes","minutes":60}`,
		"90 minutes": `{"kind":"minutes","minutes":90}`,
	} {
		t.Run(name, func(t *testing.T) {
			status, out := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2025/validity", body)
			if status != http.StatusBadRequest || out["error"] != "invalid_setting" {
				t.Errorf("%d %v, want invalid_setting", status, out)
			}
		})
	}
	if c := configuration(view(t, h), "income-2025"); c.Validity.Kind != "minutes" || c.Validity.Minutes != 120 {
		t.Errorf("a refused validity was applied: %+v", c.Validity)
	}
	for name, body := range map[string]string{
		"91 minutes": `{"kind":"minutes","minutes":91}`,
		"short":      `{"kind":"short"}`,
		"30 days":    `{"kind":"days","days":30}`,
	} {
		if status, out := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2025/validity", body); status != http.StatusOK {
			t.Errorf("%s holds 90 minutes left: %d %v", name, status, out)
		}
	}
	if status, body := call(t, h, http.MethodDelete, "/demo/settings/configurations/income-2025/validity", ""); status != http.StatusOK {
		t.Errorf("the configured day holds 90 minutes left: %d %v", status, body)
	}
}

// H8: in days, the trigger is held to the 24 hours of an offer without a
// revocation reference, however many days.
func TestLifetimeLeftWithinADay(t *testing.T) {
	o := newOverrides()
	h := handler(o)
	// income-2024 is configured for 365 days.
	for left, want := range map[string]int{"86400": http.StatusBadRequest, "172800": http.StatusBadRequest, "82800": http.StatusOK} {
		status, out := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024",
			`{"reuse_policy":{"methods":["limited_time"],"reissue_trigger_lifetime_left":`+left+`}}`)
		if status != want {
			t.Errorf("%ss left of 365 days: %d %v, want %d", left, status, out, want)
		}
	}
}
