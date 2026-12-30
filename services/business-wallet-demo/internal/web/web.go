// Package web serves the page of the demo and, for the credential issuer,
// the status list of the test register.
package web

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"

	"gbo-demo/business-wallet-demo/internal/demo"
	"gbo-demo/business-wallet-demo/internal/kvk"
	"gbo-demo/oid4vc-kit/statuslist"
)

//go:embed page.html
var files embed.FS

// StatusPath is where the register's status list is served.
const StatusPath = "/register/status"

// Demo is the walk through the demo.
type Demo interface {
	State(ctx context.Context, company string) (demo.State, error)
	Open(ctx context.Context, company, wallet string) error
	Get(ctx context.Context, company, wallet, offer string) error
	Decline(ctx context.Context, company, wallet, offer string) error
	RevokeEBWOID(company, wallet string) error
}

type handler struct {
	demo       Demo
	statusList func() (string, error)
	log        *slog.Logger
	page       *template.Template
}

// walletField names, in each form, the wallet the page showed.
const walletField = "wallet"

// claimNames are the Dutch names of what the page shows.
var claimNames = map[string]string{
	"id": "Europees bedrijfsnummer (EUID)", "name": "Naam",
	"vat_id": "Btw-identificatienummer", "start_date": "Geregistreerd sinds",
	"registered_eu_cross_border_transactions": "Handel binnen de EU",
	"legal_name": "Statutaire naam", "legal_identifier": "Europees bedrijfsnummer (EUID)",
}

// outcomeCookie carries what a step did to the next page, once: a page opened
// again later must not tell of an attestation the wallet no longer has.
const outcomeCookie = "outcome"

// messages is what happened, by the name in the cookie.
var messages = map[string]struct {
	Good bool
	Text string
}{
	"opened":   {true, "De business wallet staat klaar, met de EBWOID van het bedrijf."},
	"received": {true, "De attestatie staat in de business wallet."},
	"declined": {false, "Het bedrijf heeft geweigerd de EBWOID te delen. Er is niets opgevraagd en niets uitgegeven."},
	"revoked":  {true, "Het testregister heeft de EBWOID ingetrokken. De wallet heeft hem nog wel."},
	"no-data":  {false, "De bron heeft geen gegevens voor dit bedrijf. Er is niets aan de wallet toegevoegd."},
	"refused":  {false, "GBO heeft de EBWOID geweigerd. Er is niets bij de bron opgevraagd."},
	"replaced": {false, "Dit bedrijf heeft intussen een andere wallet, die u hier ziet. Er is niets gedeeld en niets ingetrokken."},
	"error":    {false, "Het ophalen is niet gelukt. Probeer het later opnieuw."},
}

func New(d Demo, statusList func() (string, error), log *slog.Logger) http.Handler {
	h := &handler{demo: d, statusList: statusList, log: log}
	h.page = template.Must(template.New("page.html").Funcs(template.FuncMap{
		"claim": func(name string) string {
			if s, ok := claimNames[name]; ok {
				return s
			}
			return name
		},
		"value": func(v string) string {
			switch v {
			case "true":
				return "ja"
			case "false":
				return "nee"
			}
			return v
		},
		"title": func(card demo.Card, offers []demo.Offer) string {
			if card.Type == kvk.Type {
				return "EBWOID"
			}
			for _, o := range offers {
				if o.Type == card.Type {
					return o.Label
				}
			}
			return card.Type
		},
	}).ParseFS(files, "page.html"))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.start)
	mux.HandleFunc("GET /companies/{company}", h.company)
	mux.HandleFunc("POST /companies/{company}/wallet", h.act("opened", func(r *http.Request, company string) error {
		return d.Open(r.Context(), company, r.PostFormValue(walletField))
	}))
	mux.HandleFunc("POST /companies/{company}/revoke", h.act("revoked", func(r *http.Request, company string) error {
		return d.RevokeEBWOID(company, r.PostFormValue(walletField))
	}))
	mux.HandleFunc("POST /companies/{company}/offers/{offer}/share", h.act("received", func(r *http.Request, company string) error {
		return d.Get(r.Context(), company, r.PostFormValue(walletField), r.PathValue("offer"))
	}))
	mux.HandleFunc("POST /companies/{company}/offers/{offer}/decline", h.act("declined", func(r *http.Request, company string) error {
		return d.Decline(r.Context(), company, r.PostFormValue(walletField), r.PathValue("offer"))
	}))
	mux.HandleFunc("GET "+StatusPath, h.status)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	return http.NewCrossOriginProtection().Handler(mux)
}

type view struct {
	Companies []demo.Company
	State     *demo.State
	Asked     *demo.Offer
	Message   any
	Down      bool
}

func (h *handler) render(w http.ResponseWriter, code int, v view) {
	v.Companies = demo.Companies
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(code)
	if err := h.page.Execute(w, v); err != nil {
		h.log.Error("page", "error", err)
	}
}

func (h *handler) start(w http.ResponseWriter, _ *http.Request) {
	h.render(w, http.StatusOK, view{})
}

// setOutcome sets the outcome cookie, Secure when the browser came over https,
// also through a proxy. On plain http a browser would drop a Secure cookie.
func setOutcome(w http.ResponseWriter, r *http.Request, path, outcome string, maxAge int) {
	https := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{Name: outcomeCookie, Value: outcome, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: https, SameSite: http.SameSiteStrictMode})
}

func (h *handler) company(w http.ResponseWriter, r *http.Request) {
	state, err := h.demo.State(r.Context(), r.PathValue("company"))
	if errors.Is(err, demo.ErrUnknown) {
		http.NotFound(w, r)
		return
	}
	v := view{State: &state}
	if c, err := r.Cookie(outcomeCookie); err == nil {
		setOutcome(w, r, r.URL.Path, "", -1)
		if m, ok := messages[c.Value]; ok {
			v.Message = m
		}
	}
	for _, o := range state.Offers {
		if o.Key == r.URL.Query().Get("ask") {
			v.Asked = &o
		}
	}
	code := http.StatusOK
	if err != nil {
		h.log.Error("state", "error", err)
		v.Down, code = true, http.StatusBadGateway
	}
	h.render(w, code, v)
}

// act runs one step for a company and returns to its page.
func (h *handler) act(done string, step func(*http.Request, string) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		company := r.PathValue("company")
		outcome := done
		if err := step(r, company); err != nil {
			switch {
			case errors.Is(err, demo.ErrUnknown):
				http.NotFound(w, r)
				return
			case errors.Is(err, demo.ErrNoData):
				outcome = "no-data"
			case errors.Is(err, demo.ErrReplaced):
				outcome = "replaced"
			case errors.Is(err, demo.ErrRefused):
				outcome = "refused"
			default:
				outcome = "error"
			}
			h.log.Warn("step", "step", done, "outcome", outcome, "error", err)
		}
		page := "/companies/" + url.PathEscape(company)
		setOutcome(w, r, page, outcome, 60)
		http.Redirect(w, r, page, http.StatusSeeOther)
	}
}

func (h *handler) status(w http.ResponseWriter, _ *http.Request) {
	list, err := h.statusList()
	if err != nil {
		h.log.Error("status list", "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", statuslist.MediaType)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, list)
}
