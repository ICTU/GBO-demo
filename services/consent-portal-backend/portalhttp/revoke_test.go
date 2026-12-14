package portalhttp

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"gbo-demo/consent-portal-backend/consent"
)

// revokeRegister records every attempt to revoke, including unknown IDs.
type revokeRegister struct {
	*fakeRegister
	recs        map[string]consent.Record
	revokeCalls []string
}

func (f *revokeRegister) Get(_ context.Context, consentID string) (consent.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.recs[consentID]
	if !ok {
		return consent.Record{}, fmt.Errorf("get %s: %w", consentID, consent.ErrNotFound)
	}
	return rec, nil
}

func (f *revokeRegister) Revoke(_ context.Context, consentID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeCalls = append(f.revokeCalls, consentID)
	rec, ok := f.recs[consentID]
	if !ok {
		return consent.ErrNotFound
	}
	rec.Status = "REVOKED"
	f.recs[consentID] = rec
	return nil
}

// revokeHarness serves the portal over a register with one consent of
// citizenA per status: active, expired and revoked.
func revokeHarness(t *testing.T) (*harness, *revokeRegister) {
	t.Helper()
	h := newHarness(t, returnURL)
	owner, err := h.portal.SubjectRefs.For(citizenA)
	if err != nil {
		t.Fatal(err)
	}
	register := &revokeRegister{fakeRegister: h.register, recs: map[string]consent.Record{
		"c-active":  {ID: "c-active", SubjectRef: owner, Status: "ACTIVE", ValidUntil: h.now.Add(time.Hour)},
		"c-expired": {ID: "c-expired", SubjectRef: owner, Status: "ACTIVE", ValidUntil: h.now.Add(-time.Hour)},
		"c-revoked": {ID: "c-revoked", SubjectRef: owner, Status: "REVOKED", ValidUntil: h.now.Add(time.Hour)},
	}}
	h.portal.Consents = register
	return h, register
}

func TestRevokeAnActiveConsent(t *testing.T) {
	h, register := revokeHarness(t)

	status, raw := h.call(t, http.MethodDelete, "/portal/consents/c-active", citizenA, nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, body %s", status, raw)
	}
	if len(register.revokeCalls) != 1 || register.recs["c-active"].Status != "REVOKED" {
		t.Fatalf("revoke calls = %v, record %+v", register.revokeCalls, register.recs["c-active"])
	}
}

// An expired or revoked consent is refused with CONSENT_NOT_REVOCABLE, and
// the register is not asked to revoke it (#600).
func TestRevokeRefusesAConsentThatIsNotActive(t *testing.T) {
	for _, id := range []string{"c-expired", "c-revoked"} {
		t.Run(id, func(t *testing.T) {
			h, register := revokeHarness(t)
			before := register.recs[id]

			status, raw := h.call(t, http.MethodDelete, "/portal/consents/"+id, citizenA, nil)
			if status != http.StatusConflict {
				t.Fatalf("status = %d, want 409; body %s", status, raw)
			}
			if got := decode(t, raw)["reason"]; got != "CONSENT_NOT_REVOCABLE" {
				t.Errorf("reason = %v, want CONSENT_NOT_REVOCABLE", got)
			}
			if len(register.revokeCalls) != 0 || register.recs[id].Status != before.Status {
				t.Errorf("revoke calls = %v, record %+v", register.revokeCalls, register.recs[id])
			}
		})
	}
}

func TestRevokeHidesOtherCitizensConsents(t *testing.T) {
	h, register := revokeHarness(t)
	status, unknown := h.call(t, http.MethodDelete, "/portal/consents/c-unknown", citizenB, nil)
	if status != http.StatusNotFound || decode(t, unknown)["reason"] != "CONSENT_NOT_FOUND" {
		t.Errorf("unknown ID = %d %s, want 404 CONSENT_NOT_FOUND", status, unknown)
	}

	for _, id := range []string{"c-active", "c-expired", "c-revoked"} {
		t.Run(id, func(t *testing.T) {
			before := register.recs[id].Status
			status, raw := h.call(t, http.MethodDelete, "/portal/consents/"+id, citizenB, nil)
			if status != http.StatusNotFound || !bytes.Equal(raw, unknown) {
				t.Errorf("got %d %s, want the same 404 as an unknown ID: %s", status, raw, unknown)
			}
			if got := register.recs[id].Status; got != before {
				t.Errorf("status changed from %s to %s", before, got)
			}
		})
	}
	if len(register.revokeCalls) != 0 {
		t.Errorf("revoke calls = %v, want none", register.revokeCalls)
	}
}
