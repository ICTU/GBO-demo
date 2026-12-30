package main

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

// The wallet finds a local issuer at the address in its public URL.
func TestALocalIssuerIsReachedAtItsPublicAddress(t *testing.T) {
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Host) }))
	defer issuer.Close()
	log := slog.New(slog.DiscardHandler)
	for _, host := range []string{"localhost", "127.0.0.1"} {
		public := "http://" + host + ":" + freePort(t)
		if err := forwardLocal(t.Context(), public, strings.TrimPrefix(issuer.URL, "http://"), log); err != nil {
			t.Fatal(err)
		}
		res, err := http.Get(public)
		if err != nil {
			t.Fatalf("%s: %v", public, err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if "http://"+string(body) != public {
			t.Errorf("%s answered as %s", public, body)
		}
	}
	if err := forwardLocal(t.Context(), "https://issuer.example", "issuer:1", log); err != nil {
		t.Errorf("a public issuer needs no forward: %v", err)
	}
	for _, public := range []string{"https://localhost:" + freePort(t), "https://127.0.0.1:" + freePort(t)} {
		if err := forwardLocal(t.Context(), public, "issuer:1", log); err == nil {
			t.Errorf("%s was accepted: no connection to it can work", public)
		}
	}
	if err := forwardLocal(t.Context(), "", "issuer:1", log); err == nil {
		t.Error("a missing ISSUER_PUBLIC_URL was accepted")
	}
}
