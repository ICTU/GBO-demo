package web

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"gbo-demo/qerds-demo/internal/delivery"
	"gbo-demo/qerds-demo/internal/mailbox"
)

// message is one line of a mailbox, as business-wallet-demo reads it.
type message struct {
	ID       string    `json:"id"`
	Sender   string    `json:"sender"`
	Received time.Time `json:"received"`
}

// NewMailbox serves the mailboxes to business-wallet-demo. It has no login.
func NewMailbox(m mailbox.Mailbox, ready func() bool, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, err error) {
		log.Error("mailbox", "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
	mux.HandleFunc("GET /mailboxes/{euid}/messages", func(w http.ResponseWriter, r *http.Request) {
		euid := r.PathValue("euid")
		if _, ok := delivery.Find(euid); !ok {
			http.NotFound(w, r)
			return
		}
		items, err := m.Of(euid)
		if err != nil {
			fail(w, err)
			return
		}
		out := make([]message, 0, len(items))
		for _, i := range items {
			out = append(out, message{i.ID, i.Sender, i.At})
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(out); err != nil {
			log.Warn("mailbox", "error", err)
		}
	})
	mux.HandleFunc("GET /mailboxes/{euid}/messages/{id}/document", func(w http.ResponseWriter, r *http.Request) {
		item, ok, err := m.Open(r.PathValue("euid"), r.PathValue("id"))
		if err != nil {
			fail(w, err)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write(item.Document)
	})
	mux.HandleFunc("GET /healthz", health(ready))
	return mux
}
