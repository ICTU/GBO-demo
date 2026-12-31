package issuance_test

import (
	"context"
	"crypto/ecdsa"
	"testing"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/oid4vci"
)

// The copies of an offer and of its refresh share a lineage, each batch with
// an id of its own; those of another offer have another. A refresh leaves
// the earlier copies valid.
func TestBatchesOfALineage(t *testing.T) {
	e, _, _ := eventsEnv(t)
	target := tax("eudi")
	issue := func(tok oid4vci.TokenResponse, dpopKey *ecdsa.PrivateKey) issuance.Batch {
		t.Helper()
		if _, err := credentialAt(t, e, target, tok, dpopKey, attestedProof(t, e, target, newKeys(t, 1))); err != nil {
			t.Fatal(err)
		}
		return e.store.batches[len(e.store.batches)-1]
	}
	offer := func(reference string) (oid4vci.TokenResponse, *ecdsa.PrivateKey) {
		t.Helper()
		_, c := code(t, e, "eudi", reference, "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		return tok, dpopKey
	}

	tok, dpopKey := offer("ref-1")
	first := issue(tok, dpopKey)
	again := issue(refresh(t, e, target, tok.RefreshToken, dpopKey), dpopKey)
	other := issue(offer("ref-2"))

	if first.Lineage == "" || first.Configuration != "income" || first.Reference != "ref-1" {
		t.Errorf("first batch %+v", first)
	}
	if again.Lineage != first.Lineage || again.ID == first.ID || again.Reference != "ref-1" {
		t.Errorf("batch of the refresh %+v, first %+v; want the same lineage and another id", again, first)
	}
	if other.Lineage == first.Lineage {
		t.Errorf("another offer has the same lineage %q", other.Lineage)
	}
	if revoked, err := e.store.Revoked(context.Background(), "tax/income"); err != nil || len(revoked) != 0 {
		t.Errorf("revoked %v, %v; want none", revoked, err)
	}
}
