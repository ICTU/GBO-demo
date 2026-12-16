package lifecycle_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gbo-demo/dev-portal-backend/internal/lifecycle"
	"gbo-demo/dev-portal-backend/internal/lifecycle/demoapi"
)

type call struct{ method, path, body string }

// fakeIssuer records the calls and answers 200.
type fakeIssuer struct{ calls []call }

func (f *fakeIssuer) Call(_ context.Context, method, path string, body []byte) (lifecycle.Answer, error) {
	f.calls = append(f.calls, call{method, path, string(body)})
	return lifecycle.Answer{Status: http.StatusOK, Body: []byte(`{}`)}, nil
}

// Each change reaches its own path of the demo API; names are escaped and a
// DELETE carries no body.
func TestPaths(t *testing.T) {
	ctx := context.Background()
	body := []byte(`{"x":1}`)
	for name, tc := range map[string]struct {
		do   func(*lifecycle.Service) (lifecycle.Answer, error)
		want call
	}{
		"settings": {func(s *lifecycle.Service) (lifecycle.Answer, error) { return s.Settings(ctx) }, call{"GET", "/demo/settings", ""}},
		"events":   {func(s *lifecycle.Service) (lifecycle.Answer, error) { return s.Events(ctx) }, call{"GET", "/demo/events", ""}},
		"provider": {func(s *lifecycle.Service) (lifecycle.Answer, error) {
			return s.Provider(ctx, http.MethodPut, "a/b", body)
		}, call{"PUT", "/demo/settings/providers/a%2Fb", `{"x":1}`}},
		"reuse policy": {func(s *lifecycle.Service) (lifecycle.Answer, error) {
			return s.Configuration(ctx, http.MethodPut, "pid", "", body)
		}, call{"PUT", "/demo/settings/configurations/pid", `{"x":1}`}},
		"validity": {func(s *lifecycle.Service) (lifecycle.Answer, error) {
			return s.Configuration(ctx, http.MethodPut, "pid", "validity", body)
		}, call{"PUT", "/demo/settings/configurations/pid/validity", `{"x":1}`}},
		"reset refresh": {func(s *lifecycle.Service) (lifecycle.Answer, error) {
			return s.Configuration(ctx, http.MethodDelete, "pid", "refresh", body)
		}, call{"DELETE", "/demo/settings/configurations/pid/refresh", ""}},
		"clock": {func(s *lifecycle.Service) (lifecycle.Answer, error) {
			return s.Clock(ctx, http.MethodPut, body)
		}, call{"PUT", "/demo/clock", `{"x":1}`}},
		"reset clock": {func(s *lifecycle.Service) (lifecycle.Answer, error) {
			return s.Clock(ctx, http.MethodDelete, nil)
		}, call{"DELETE", "/demo/clock", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			issuer := &fakeIssuer{}
			if _, err := tc.do(lifecycle.New(issuer)); err != nil {
				t.Fatal(err)
			}
			if len(issuer.calls) != 1 || issuer.calls[0] != tc.want {
				t.Errorf("calls %v, want %v", issuer.calls, tc.want)
			}
		})
	}
}

// A change the demo API does not have is refused without a call.
func TestUnknownChange(t *testing.T) {
	ctx := context.Background()
	issuer := &fakeIssuer{}
	s := lifecycle.New(issuer)
	for name, do := range map[string]func() (lifecycle.Answer, error){
		"setting":      func() (lifecycle.Answer, error) { return s.Configuration(ctx, http.MethodPut, "pid", "batch", nil) },
		"POST clock":   func() (lifecycle.Answer, error) { return s.Clock(ctx, http.MethodPost, nil) },
		"GET provider": func() (lifecycle.Answer, error) { return s.Provider(ctx, http.MethodGet, "p", nil) },
	} {
		if _, err := do(); !errors.Is(err, lifecycle.ErrUnknownChange) {
			t.Errorf("%s: %v, want ErrUnknownChange", name, err)
		}
	}
	if len(issuer.calls) != 0 {
		t.Errorf("calls %v, want none", issuer.calls)
	}
}

// B5: the round of checks may take longer than the other calls; it has a
// client of its own (review of #846).
func TestRoundHasItsOwnTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`{"checked":2,"revoked":0,"failed":0}`))
	}))
	defer slow.Close()
	s := lifecycle.New(demoapi.New(slow.URL, 50*time.Millisecond)).WithRound(demoapi.New(slow.URL, 2*time.Second))
	if answer, err := s.CheckWallets(context.Background()); err != nil || answer.Status != http.StatusOK {
		t.Fatalf("round: %+v, %v", answer, err)
	}
	if _, err := s.Events(context.Background()); !errors.Is(err, lifecycle.ErrIssuerUnavailable) {
		t.Fatalf("events: %v, want the short time-out", err)
	}
}
