// Package httpapi serves the register over plain HTTP. Everything here is
// public information, so there is no token.
//
//	GET /organisaties                                              every organisation
//	GET /{organisatie}/verwerkingsactiviteiten                     its complete edition
//	GET /{organisatie}/verwerkingsactiviteiten/{activiteitcode}/{versie}
//	GET /verwerkingsactiviteiten?uri=<full URI>                    resolve a record's URI
package httpapi

import (
	"encoding/json"
	"net/http"

	"verwerkingsactiviteitenregister/internal/register"
)

// Registry is what the handler needs of the core.
type Registry interface {
	Organisations() []register.Document
	Edition(organisatie string) (register.Edition, bool)
	Get(organisatie, activiteitcode, versie string) (register.Resolved, bool)
	Resolve(uri string) (register.Resolved, bool)
}

// NewHandler routes the register's endpoints.
func NewHandler(registry Registry) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /organisaties", func(w http.ResponseWriter, _ *http.Request) {
		type organisation struct {
			Organisatie       string `json:"organisatie"`
			Verantwoordelijke string `json:"verantwoordelijke"`
			BaseURI           string `json:"base_uri"`
			Editie            string `json:"editie"`
			Aantal            int    `json:"aantal_verwerkingsactiviteiten"`
		}
		out := []organisation{}
		for _, document := range registry.Organisations() {
			edition, _ := registry.Edition(document.Organisatie)
			out = append(out, organisation{document.Organisatie, document.Verantwoordelijke, document.BaseURI, edition.Editie, len(document.Verwerkingsactiviteiten)})
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("GET /{organisatie}/verwerkingsactiviteiten", func(w http.ResponseWriter, r *http.Request) {
		edition, ok := registry.Edition(r.PathValue("organisatie"))
		if !ok {
			writeError(w, http.StatusNotFound, "unknown organisatie")
			return
		}
		// The ETag lets a logbook tell an unchanged edition apart.
		w.Header().Set("ETag", `"`+edition.Editie+`"`)
		writeJSON(w, http.StatusOK, edition)
	})
	mux.HandleFunc("GET /{organisatie}/verwerkingsactiviteiten/{activiteitcode}/{versie}", func(w http.ResponseWriter, r *http.Request) {
		resolved, ok := registry.Get(r.PathValue("organisatie"), r.PathValue("activiteitcode"), r.PathValue("versie"))
		if !ok {
			writeError(w, http.StatusNotFound, "unknown verwerkingsactiviteit")
			return
		}
		writeJSON(w, http.StatusOK, resolved)
	})
	mux.HandleFunc("GET /verwerkingsactiviteiten", func(w http.ResponseWriter, r *http.Request) {
		uri := r.URL.Query().Get("uri")
		if uri == "" {
			writeError(w, http.StatusBadRequest, "query parameter uri is required")
			return
		}
		resolved, ok := registry.Resolve(uri)
		if !ok {
			writeError(w, http.StatusNotFound, "unknown verwerkingsactiviteit")
			return
		}
		writeJSON(w, http.StatusOK, resolved)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
