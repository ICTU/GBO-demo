package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The metadata listener is the endpoint of the FSC metadata service: it
// serves the document and the health check, and not the source's own API.
func TestMetadataListenerServesOnlyTheDocument(t *testing.T) {
	publisher, err := newSourceMetadataPublisher([]byte(`{"source_oin":"99999999900000000200","version":"v1","attestations":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newMetadataMux(publisher))
	defer srv.Close()

	for path, want := range map[string]int{
		"/.well-known/gbo": http.StatusOK,
		"/health":          http.StatusOK,
		"/graphql":         http.StatusNotFound,
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", path, resp.StatusCode, want)
		}
	}
}
