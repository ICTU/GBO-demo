package democontrol_test

// Validity, refresh and the test clock in the developer portal's settings
// API (#733): cases G4, G5, R5-R7, T5, K1-K3 and P1, P2.

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/democontrol"
	"gbo-demo/eudi-credential-issuer/internal/issuance"
)

func lifecycleConfig() issuance.Config {
	cfg := config()
	cfg.RefreshTTL = 30 * 24 * time.Hour
	for i := range cfg.Configurations {
		cfg.Configurations[i].ValidDays = 365
	}
	return cfg
}

func lifecycleOverrides() *democontrol.Overrides {
	cfg := lifecycleConfig()
	return democontrol.NewOverrides(cfg, issuance.ConfiguredSettings(cfg))
}

// P1: without changes the configured validity and refresh are in force.
func TestLifecycleSettingsOfTheConfiguration(t *testing.T) {
	o := lifecycleOverrides()
	c := configuration(view(t, handler(o)), "income-2024")
	if c.Validity.Kind != issuance.ValidityDays || c.Validity.Days != 365 || c.ValidityOverridden {
		t.Errorf("validity = %+v (overridden %v), want the configured 365 days", c.Validity, c.ValidityOverridden)
	}
	if !c.Refresh.Enabled || c.Refresh.LifetimeSeconds != 30*24*3600 || c.RefreshOverridden {
		t.Errorf("refresh = %+v (overridden %v), want on for the configured 30 days", c.Refresh, c.RefreshOverridden)
	}
	if v, ok := o.Validity("income-2024"); ok {
		t.Errorf("the issuer is told about a validity %+v that is not set", v)
	}
	if v := view(t, handler(o)); v.Clock.OffsetSeconds != 0 {
		t.Errorf("clock offset = %d, want 0", v.Clock.OffsetSeconds)
	}
}

// P1, G5: a validity is set per type, and reset to the configuration's.
func TestValiditySetting(t *testing.T) {
	o := lifecycleOverrides()
	h := handler(o)
	status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024/validity", `{"kind":"minutes","minutes":15}`)
	if status != http.StatusOK {
		t.Fatalf("PUT validity = %d %v", status, body)
	}
	c := configuration(view(t, h), "income-2024")
	if c.Validity.Kind != issuance.ValidityMinutes || c.Validity.Minutes != 15 || !c.ValidityOverridden {
		t.Errorf("validity = %+v, want 15 minutes, overridden", c.Validity)
	}
	if v, ok := o.Validity("income-2024"); !ok || v != (issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 15}) {
		t.Errorf("issuer gets %+v %v", v, ok)
	}
	if other := configuration(view(t, h), "income-2025"); other.ValidityOverridden {
		t.Error("the setting of one type changed another")
	}
	if status, body := call(t, h, http.MethodDelete, "/demo/settings/configurations/income-2024/validity", ""); status != http.StatusOK {
		t.Fatalf("DELETE validity = %d %v", status, body)
	}
	if _, ok := o.Validity("income-2024"); ok {
		t.Error("after a reset the issuer still gets a set validity")
	}
}

// G4: an invalid validity is refused with a reason, and the old one stays.
func TestValidityRefused(t *testing.T) {
	h := handler(lifecycleOverrides())
	if status, _ := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024/validity", `{"kind":"days","days":30}`); status != http.StatusOK {
		t.Fatal("setting 30 days failed")
	}
	for _, body := range []string{
		`{"kind":"days","days":0}`,
		`{"kind":"minutes","minutes":0}`,
		`{"kind":"minutes","minutes":1440}`,
		`{"kind":"days","days":3651}`,
		`{"kind":"weeks"}`,
	} {
		status, out := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024/validity", body)
		if status != http.StatusBadRequest || out["error"] != "invalid_setting" || out["error_description"] == "" {
			t.Errorf("%s = %d %v, want 400 invalid_setting with a reason", body, status, out)
		}
	}
	if c := configuration(view(t, h), "income-2024"); c.Validity.Days != 30 {
		t.Errorf("validity = %+v, want the 30 days set before", c.Validity)
	}
	if status, _ := call(t, h, http.MethodPut, "/demo/settings/configurations/nope/validity", `{"kind":"short"}`); status != http.StatusNotFound {
		t.Errorf("unknown configuration = %d, want 404", status)
	}
}

// P1, R5: refresh is set per type, refused when invalid, and reset.
func TestRefreshSetting(t *testing.T) {
	o := lifecycleOverrides()
	h := handler(o)
	if status, body := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024/refresh", `{"enabled":true,"lifetime_seconds":3600}`); status != http.StatusOK {
		t.Fatalf("PUT refresh = %d %v", status, body)
	}
	if r, ok := o.Refresh("income-2024"); !ok || r != (issuance.Refresh{Enabled: true, Lifetime: time.Hour}) {
		t.Errorf("issuer gets %+v %v", r, ok)
	}
	if status, _ := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024/refresh", `{"enabled":false}`); status != http.StatusOK {
		t.Fatal("turning refresh off failed")
	}
	if c := configuration(view(t, h), "income-2024"); c.Refresh.Enabled || !c.RefreshOverridden {
		t.Errorf("refresh = %+v, want off, overridden", c.Refresh)
	}
	for _, body := range []string{
		`{"enabled":true,"lifetime_seconds":0}`,
		`{"enabled":true,"lifetime_seconds":7776060}`,
		`{"enabled":false,"lifetime_seconds":60}`,
	} {
		if status, out := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024/refresh", body); status != http.StatusBadRequest || out["error_description"] == "" {
			t.Errorf("%s = %d %v, want 400 with a reason", body, status, out)
		}
	}
	if c := configuration(view(t, h), "income-2024"); c.Refresh.Enabled {
		t.Error("a refused change altered the setting")
	}
	if status, _ := call(t, h, http.MethodDelete, "/demo/settings/configurations/income-2024/refresh", ""); status != http.StatusOK {
		t.Fatal("DELETE refresh failed")
	}
	if _, ok := o.Refresh("income-2024"); ok {
		t.Error("after a reset the issuer still gets a set refresh")
	}
}

// R6, R7: a refresh request states whether refresh is on, and a lifetime
// is checked against its bounds before it becomes a duration.
func TestRefreshRequestRefused(t *testing.T) {
	o := lifecycleOverrides()
	h := handler(o)
	for _, body := range []string{
		`{}`,
		`{"lifetime_seconds":60}`,
		`{"enabled":null,"lifetime_seconds":60}`,
		`{"enabled":true,"lifetime_seconds":-60}`,
		`{"enabled":true,"lifetime_seconds":18446744134}`,
		`{"enabled":true,"lifetime_seconds":9223372036854775807}`,
	} {
		status, out := call(t, h, http.MethodPut, "/demo/settings/configurations/income-2024/refresh", body)
		if status != http.StatusBadRequest || out["error"] != "invalid_setting" || out["error_description"] == "" {
			t.Errorf("%s = %d %v, want 400 invalid_setting with a reason", body, status, out)
		}
	}
	if _, ok := o.Refresh("income-2024"); ok {
		t.Error("a refused request changed the refresh")
	}
}

// P2, T5: the test clock moves ahead only, shows in the settings, and
// resets to 0.
func TestTestClockSetting(t *testing.T) {
	o := lifecycleOverrides()
	h := handler(o)
	if status, body := call(t, h, http.MethodPut, "/demo/clock", `{"offset_seconds":7200}`); status != http.StatusOK {
		t.Fatalf("PUT clock = %d %v", status, body)
	}
	if o.Offset() != 2*time.Hour {
		t.Errorf("offset = %v, want 2h", o.Offset())
	}
	if v := view(t, h); v.Clock.OffsetSeconds != 7200 {
		t.Errorf("settings show offset %d, want 7200", v.Clock.OffsetSeconds)
	}
	if status, out := call(t, h, http.MethodPut, "/demo/clock", `{"offset_seconds":-60}`); status != http.StatusBadRequest || out["error_description"] == "" {
		t.Errorf("back in time = %d %v, want 400 with a reason", status, out)
	}
	if status, out := call(t, h, http.MethodPut, "/demo/clock", `{"offset_seconds":3600}`); status != http.StatusBadRequest || out["error_description"] == "" {
		t.Errorf("a smaller offset = %d %v, want 400: only a reset goes back", status, out)
	}
	if o.Offset() != 2*time.Hour {
		t.Error("a refused change moved the clock")
	}
	if status, _ := call(t, h, http.MethodDelete, "/demo/clock", ""); status != http.StatusOK {
		t.Fatal("DELETE clock failed")
	}
	if o.Offset() != 0 {
		t.Errorf("after a reset the offset is %v", o.Offset())
	}
}

// shifts records the shifts of a reset of the test clock.
type shifts struct {
	by   []time.Duration
	fail bool
}

func (s *shifts) ShiftTimers(_ context.Context, by time.Duration) error {
	if s.fail {
		return errors.New("store down")
	}
	s.by = append(s.by, by)
	return nil
}

// K1-K3: a reset shifts the timers the issuer stamped by the test clock back
// by the offset, then sets the clock to the real time; when the store
// fails, the clock stays where it was.
func TestTestClockResetShiftsTimers(t *testing.T) {
	o := lifecycleOverrides()
	timers := &shifts{}
	o.Timers = timers
	h := handler(o)
	if status, _ := call(t, h, http.MethodDelete, "/demo/clock", ""); status != http.StatusOK || len(timers.by) != 0 {
		t.Errorf("a reset at the real time = %d, shifts %v; want 200 and no shift", status, timers.by)
	}
	if status, _ := call(t, h, http.MethodPut, "/demo/clock", `{"offset_seconds":7200}`); status != http.StatusOK {
		t.Fatal("PUT clock failed")
	}
	timers.fail = true
	if status, _ := call(t, h, http.MethodDelete, "/demo/clock", ""); status != http.StatusInternalServerError || o.Offset() != 2*time.Hour {
		t.Errorf("a failed shift = %d, offset %v; want 500 and the clock kept", status, o.Offset())
	}
	timers.fail = false
	if status, _ := call(t, h, http.MethodDelete, "/demo/clock", ""); status != http.StatusOK {
		t.Fatal("DELETE clock failed")
	}
	if len(timers.by) != 1 || timers.by[0] != -2*time.Hour || o.Offset() != 0 {
		t.Errorf("shifts %v, offset %v; want one shift of -2h and the real time", timers.by, o.Offset())
	}
}
