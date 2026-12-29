// Package issuancecallback adapts the credential issuer's HTTPS callback to the
// transport-independent pending-attestation store.
package issuancecallback

import (
	"encoding/json"
	"io"
	"net/http"

	"gbo-demo/qtsp-reference/internal/issuance"
)

const attestationPath = "/attestations/"

// Handler exposes only the callback and a health check on the internal TLS
// listener. Unknown paths retain net/http's 404/405 behaviour.
func Handler(store *issuance.Store, callbackToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+Path(callbackToken), func(w http.ResponseWriter, r *http.Request) { attestations(store, w, r) })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

// Path is the unguessable callback path shared through the mounted secret.
func Path(callbackToken string) string { return attestationPath + callbackToken }

// attestations hands the credential issuer the result of an offer the QTSP
// made: it posts {"subject": {"qtsp_request": ref}}, and an unknown, used or
// expired reference is 404, which the issuer reports as no data.
func attestations(store *issuance.Store, w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var offered offerRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := decoder.Decode(&offered); err != nil || offered.Subject.QTSPRequest == "" {
		http.Error(w, "invalid offer request", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "invalid offer request", http.StatusBadRequest)
		return
	}
	document := store.TakeRef(offered.Subject.QTSPRequest)
	if document == nil {
		http.Error(w, "no pending result", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode([]issuance.Document{*document})
}

// offerRequest is what the credential issuer posts for an offer the
// QTSP made: the subject the QTSP named, its reference to the result.
type offerRequest struct {
	Subject struct {
		QTSPRequest string `json:"qtsp_request"`
	} `json:"subject"`
}
