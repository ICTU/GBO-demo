package demoapi_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gbo-demo/dev-portal-backend/internal/lifecycle"
	"gbo-demo/dev-portal-backend/internal/lifecycle/demoapi"
)

// A call reaches the issuer with its method, path and JSON body, and the
// issuer's status and body come back as they are.
func TestCall(t *testing.T) {
	var method, path, body, contentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, path, body, contentType = r.Method, r.URL.EscapedPath(), string(b), r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_setting"}`)
	}))
	defer srv.Close()
	answer, err := demoapi.New(srv.URL+"/", time.Second).Call(context.Background(), http.MethodPut, "/demo/clock", []byte(`{"offset_seconds":60}`))
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPut || path != "/demo/clock" || body != `{"offset_seconds":60}` || contentType != "application/json" {
		t.Errorf("issuer got %s %s %q (%s)", method, path, body, contentType)
	}
	if answer.Status != http.StatusBadRequest || string(answer.Body) != `{"error":"invalid_setting"}` {
		t.Errorf("answer %d %s", answer.Status, answer.Body)
	}
}

func TestUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if _, err := demoapi.New(srv.URL, time.Second).Call(context.Background(), http.MethodGet, "/demo/settings", nil); !errors.Is(err, lifecycle.ErrIssuerUnavailable) {
		t.Errorf("%v, want ErrIssuerUnavailable", err)
	}
}

// The portal takes back at most MaxAnswer bytes.
func TestAnswerBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", demoapi.MaxAnswer+10))
	}))
	defer srv.Close()
	answer, err := demoapi.New(srv.URL, time.Second).Call(context.Background(), http.MethodGet, "/demo/events", nil)
	if err != nil || len(answer.Body) != demoapi.MaxAnswer {
		t.Errorf("%d bytes, %v; want %d", len(answer.Body), err, demoapi.MaxAnswer)
	}
}
