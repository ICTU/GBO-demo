// Package web serves the page of the test authority and the mailboxes.
package web

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"time"
	_ "time/tzdata" // the image has none

	"gbo-demo/qerds-demo/internal/delivery"
	"gbo-demo/qerds-demo/internal/sender"
)

//go:embed sender.html
var files embed.FS

// UnknownEUID is a company number the page offers that nobody has.
const UnknownEUID = "NLNHR.99999999"

var amsterdam = func() *time.Location {
	l, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		panic(err)
	}
	return l
}()

// Sender is the test authority.
type Sender interface {
	Send(ctx context.Context, recipient string, impostor bool) error
	All(ctx context.Context) ([]sender.Sent, error)
}

type line struct {
	To, From, Outcome string
	Good, Bad         bool
	At                time.Time
}

func show(s sender.Sent) line {
	l := line{To: s.Recipient, From: "Testoverheid", At: s.At.In(amsterdam), Good: s.Progress == delivery.Received, Bad: s.Progress == delivery.Failed || s.Progress == delivery.NotSent}
	if c, ok := delivery.Find(s.Recipient); ok {
		l.To = c.Name
	}
	if s.Impostor {
		l.From = "Onbekende afzender die zich Testoverheid noemt"
	}
	switch {
	case s.UnknownRecipient:
		l.Outcome = "Niet bezorgd: onbekend bedrijf"
	case s.Progress == delivery.NotSent:
		l.Outcome = "Niet verstuurd: de server van deze afzender draait nog niet"
	case s.Progress == delivery.UnderWay:
		l.Outcome = "Onderweg"
	case s.Progress == delivery.Retrying:
		l.Outcome = "Wordt opnieuw geprobeerd"
	case s.Progress == delivery.Received:
		l.Outcome = "Ontvangen"
	case s.Progress == delivery.Failed:
		l.Outcome = "Niet bezorgd"
	default:
		l.Outcome = "Onbekend: de server van de afzender kent dit bericht niet"
	}
	return l
}

type senderView struct {
	Companies []delivery.Company
	Unknown   string
	Lines     []line
	// Pending is whether something can still change: the page reloads.
	Pending bool
	Stale   bool
}

// NewSender serves the page of the test authority. It has no login.
func NewSender(s Sender, ready func() bool, log *slog.Logger) http.Handler {
	page := template.Must(template.ParseFS(files, "sender.html"))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		v := senderView{Companies: delivery.Companies, Unknown: UnknownEUID}
		all, err := s.All(r.Context())
		if err != nil {
			log.Warn("read the progress", "error", err)
			v.Stale = true
		}
		for _, m := range all {
			v.Lines = append(v.Lines, show(m))
			v.Pending = v.Pending || !m.Progress.Final()
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
		if err := page.Execute(w, v); err != nil {
			log.Error("page", "error", err)
		}
	})
	mux.HandleFunc("POST /messages", func(w http.ResponseWriter, r *http.Request) {
		// What became of a message that was kept is on the page.
		if err := s.Send(r.Context(), r.PostFormValue("recipient"), r.PostFormValue("sender") == "impostor"); err != nil {
			log.Warn("send", "error", err)
			if errors.Is(err, sender.ErrNotKept) {
				http.Error(w, "Het bericht is niet verstuurd: de afzender kan het nu niet bewaren.", http.StatusInternalServerError)
				return
			}
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /healthz", health(ready))
	return http.NewCrossOriginProtection().Handler(mux)
}

// health is healthy once the access point runs and has the agreement.
func health(ready func() bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if !ready() {
			http.Error(w, "the access point is starting", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}
}
