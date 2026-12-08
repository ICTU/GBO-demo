package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"consent-register/refresh"

	ldv "gbo-demo/ldv-client"
)

// The refresh endpoints, on the register's own listener: POST
// /proofs/refresh/check and POST /proofs/refresh.
//
// They are internal. The consent portal backend is the OAuth token endpoint
// over FSC: it reads the client's FSC peer, takes the refresh grant, asks
// here whether the token is good (check), has BSNk make the encrypted values
// for the sources again, and asks here to sign a proof over them (sign).
// These handlers only translate; the rules are in package refresh. Like POST
// /consents they are reachable without authentication on the backend network
// (demo shortcut: a real deployment restricts them to the portal backend).
//
// Check:  {"refresh_token": "...", "client_peer": "<FSC peer ID>", "scope": "a b"}
//
//	scope is optional and space-delimited, as in RFC 6749.
//	200 {"consent_id", "subject_ref", "dienstverlener_oin", "scopes", "scope_entries"}
//
// Sign:   the check's request plus "encrypted_subject", as in POST /consents.
//
//	200 {"consent_id", "consent_token", "expires_at", "scopes"}
//
// Both:   400 {"error": "invalid_request" | "invalid_grant" | "invalid_scope"}
//
//	500 {"error": "server_error"}
//
// Neither answer carries an encrypted value or a new refresh token: the
// token is not rotated, and the client keeps the one it got with the first
// proof.

// refreshRequestLimit bounds the request body.
const refreshRequestLimit = 16 << 10

// refreshRequest is the body of both refresh endpoints. Only sign reads
// EncryptedSubject.
type refreshRequest struct {
	RefreshToken     string          `json:"refresh_token"`
	ClientPeer       string          `json:"client_peer"`
	Scope            string          `json:"scope"`
	EncryptedSubject json.RawMessage `json:"encrypted_subject"`
}

func (body refreshRequest) request() refresh.Request {
	return refresh.Request{
		RefreshToken: body.RefreshToken,
		ClientPeer:   body.ClientPeer,
		Scopes:       strings.Fields(body.Scope),
	}
}

// readRefreshRequest reads the body of a refresh endpoint, or answers the
// refusal itself and returns false.
func readRefreshRequest(w http.ResponseWriter, r *http.Request) (refreshRequest, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return refreshRequest{}, false
	}
	var body refreshRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, refreshRequestLimit)).Decode(&body); err != nil {
		slog.Info("refresh refused", "reason", "unreadable request body")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return refreshRequest{}, false
	}
	return body, true
}

// handleRefreshCheck answers the consent a refresh token stands for,
// without any value: the first step of a refresh.
func handleRefreshCheck(store ConsentStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := readRefreshRequest(w, r)
		if !ok {
			return
		}
		service := refresh.Service{Store: refreshStore{store}}
		consent, err := service.Check(r.Context(), body.request())
		if err != nil {
			writeRefreshError(w, body.ClientPeer, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"consent_id":         consent.ID,
			"subject_ref":        consent.SubjectRef,
			"dienstverlener_oin": consent.DienstverlenerOIN,
			"scopes":             consent.Scopes,
			"scope_entries":      consent.ScopeEntries,
		})
	}
}

// handleRefreshSign signs a new proof over the values the portal sends: the
// second step of a refresh.
func handleRefreshSign(store ConsentStore, issuer *ConsentIssuer, logbook *registerLogbook) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now().UTC()
		body, ok := readRefreshRequest(w, r)
		if !ok {
			return
		}
		// The same shape check as POST /consents; an empty or missing value
		// is the core's invalid_request.
		if len(body.EncryptedSubject) > 0 {
			var subject map[string]EncryptedSubject
			if err := json.Unmarshal(body.EncryptedSubject, &subject); err != nil {
				writeRefreshError(w, body.ClientPeer, fmt.Errorf("%w: encrypted_subject is no object of values per party", refresh.ErrInvalidRequest))
				return
			}
			if err := validateEncryptedSubject(subject); err != nil {
				writeRefreshError(w, body.ClientPeer, fmt.Errorf("%w: %s", refresh.ErrInvalidRequest, err.Error()))
				return
			}
		}
		service := refresh.Service{
			Store:   refreshStore{store},
			Signer:  refreshSigner{issuer},
			Logbook: refreshLogbook{logbook: logbook, store: store, request: r, start: start},
		}
		result, err := service.Sign(r.Context(), body.request(), body.EncryptedSubject)
		if err != nil {
			writeRefreshError(w, body.ClientPeer, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"consent_id":    result.ConsentID,
			"consent_token": result.Proof.Token,
			"expires_at":    result.Proof.ExpiresAt,
			"scopes":        result.Scopes,
		})
	}
}

// writeRefreshError answers a refusal with its RFC 6749 §5.2 error code and
// the reason in the service log, or the register's own failure with
// server_error.
func writeRefreshError(w http.ResponseWriter, clientPeer string, err error) {
	for _, refusal := range []error{refresh.ErrInvalidRequest, refresh.ErrInvalidGrant, refresh.ErrInvalidScope} {
		if errors.Is(err, refusal) {
			slog.Info("refresh refused", "client_peer", clientPeer, "reason", err.Error())
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": refusal.Error()})
			return
		}
	}
	slog.Error("refresh failed", "err", err.Error())
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
}

// refreshStore adapts the consent store to the refresh core.
type refreshStore struct{ store ConsentStore }

func (s refreshStore) ByRefreshToken(ctx context.Context, tokenHash []byte) (refresh.Consent, bool, error) {
	consent, found, err := s.store.ByRefreshToken(ctx, tokenHash)
	if err != nil || !found {
		return refresh.Consent{}, found, err
	}
	return refresh.Consent{
		ID:                consent.ConsentID,
		Status:            consent.Status,
		SubjectRef:        consent.SubjectRef,
		DienstverlenerOIN: consent.DienstverlenrOIN,
		ClientPeer:        consent.ClientPeer,
		Scopes:            consent.Scopes,
		ScopeEntries:      consent.ScopeEntries,
		ValidUntil:        consent.ValidUntil,
	}, true, nil
}

// refreshSigner adapts the consent issuer to the refresh core.
type refreshSigner struct{ issuer *ConsentIssuer }

func (s refreshSigner) Sign(_ context.Context, consent refresh.Consent, values json.RawMessage) (refresh.Proof, error) {
	var subject map[string]EncryptedSubject
	if err := json.Unmarshal(values, &subject); err != nil {
		return refresh.Proof{}, fmt.Errorf("decode the encrypted values: %w", err)
	}
	token, expiresAt, err := s.issuer.Sign(Consent{
		ConsentID:        consent.ID,
		DienstverlenrOIN: consent.DienstverlenerOIN,
		Scopes:           consent.Scopes,
		ScopeEntries:     consent.ScopeEntries,
		ValidUntil:       consent.ValidUntil,
	}, subject)
	if err != nil {
		return refresh.Proof{}, err
	}
	return refresh.Proof{Token: token, ExpiresAt: expiresAt}, nil
}

// refreshLogbook records a refresh as a processing of the register for the
// client peer. A refresh changes nothing in the store, so the record has
// nothing to be in one transaction with and goes in on its own, like a status
// confirmation.
type refreshLogbook struct {
	logbook *registerLogbook
	store   ConsentStore
	request *http.Request
	start   time.Time
}

func (l refreshLogbook) RecordRefresh(ctx context.Context, consent refresh.Consent) error {
	if l.logbook == nil {
		return nil
	}
	const name = "dataverwerking.toestemmingsbewijs-vernieuwen"
	// The portal backend calls this register on its own network, not over
	// FSC, so the processor is the client peer it passes on. The service
	// provider the consent is for is an attribute: today it is the same
	// peer, but an integrator may refresh for a provider.
	record, err := l.logbook.buildRecordFor(l.request, l.logbook.PeerProcessor(consent.ClientPeer),
		consentProofRefreshActivity, name, consent.SubjectRef, l.start, http.StatusOK,
		map[string]any{
			"dpl.gbo.consentId":         consent.ID,
			"dpl.gbo.dienstverlenerOin": consent.DienstverlenerOIN,
		})
	if err != nil || record == nil {
		return err
	}
	if err := l.store.AppendRecord(ctx, record); err != nil {
		ldv.LogFailure(name, err)
		return err
	}
	return nil
}
