package mailbox_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"gbo-demo/business-wallet-demo/internal/mailbox"
)

func TestReadsTheMailboxOfACompany(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /mailboxes/{euid}/messages", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("euid") != "DE.1/2" {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `[{"id":"m/1@x","sender":"demo-authority","received":"2026-12-28T14:00:00Z"}]`)
	})
	mux.HandleFunc("GET /mailboxes/{euid}/messages/{id}/document", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("euid") != "DE.1/2" || r.PathValue("id") != "m/1@x" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "%PDF")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := mailbox.Client{Base: srv.URL, HTTP: srv.Client()}
	list, err := c.Messages(t.Context(), "DE.1/2")
	if err != nil || len(list) != 1 || list[0].Sender != "demo-authority" || list[0].Received.Hour() != 14 {
		t.Fatalf("%+v %v", list, err)
	}
	if pdf, err := c.Document(t.Context(), "DE.1/2", list[0].ID); err != nil || string(pdf) != "%PDF" {
		t.Errorf("%q %v", pdf, err)
	}
	if _, err := c.Document(t.Context(), "other", list[0].ID); !errors.Is(err, mailbox.ErrUnknown) {
		t.Errorf("message of another company: %v", err)
	}
	if list, err := c.Messages(t.Context(), "other"); err == nil {
		t.Errorf("a failing mailbox looks like %v", list)
	}
}
