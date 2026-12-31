package onboarding

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

type registryUseCaseFake struct {
	candidates map[string]SourceCandidate
	releases   map[string]SourceRelease
	active     string
	promoted   *SourceRelease
	statuses   []Status
}

func (f *registryUseCaseFake) Candidate(_ context.Context, sourceID string) (SourceCandidate, bool, error) {
	candidate, found := f.candidates[sourceID]
	return candidate, found, nil
}

func (*registryUseCaseFake) PutCandidate(context.Context, SourceCandidate) error { return nil }
func (f *registryUseCaseFake) PutStatus(_ context.Context, status Status) error {
	f.statuses = append(f.statuses, status)
	return nil
}
func (f *registryUseCaseFake) Promote(_ context.Context, release SourceRelease) (bool, error) {
	if f.releases == nil {
		f.releases = make(map[string]SourceRelease)
	}
	if _, exists := f.releases[release.ID]; exists && f.active != "" && f.active != release.ID {
		return false, nil
	}
	f.releases[release.ID] = release
	f.active = release.ID
	f.promoted = &release
	return true, nil
}
func (f *registryUseCaseFake) ActiveReleaseState(context.Context) (ActiveReleaseState, bool, error) {
	if f.active == "" {
		return ActiveReleaseState{}, false, nil
	}
	return ActiveReleaseState{ReleaseID: f.active}, true, nil
}
func (f *registryUseCaseFake) ActiveRelease(context.Context) (SourceRelease, error) {
	if f.active == "" {
		return SourceRelease{}, ErrNoActiveRelease
	}
	return f.releases[f.active], nil
}
func (f *registryUseCaseFake) Release(_ context.Context, releaseID string) (SourceRelease, error) {
	release, found := f.releases[releaseID]
	if !found {
		return SourceRelease{}, ErrReleaseNotFound
	}
	return release, nil
}
func (f *registryUseCaseFake) ActivateRelease(_ context.Context, releaseID string) error {
	if _, found := f.releases[releaseID]; !found {
		return ErrReleaseNotFound
	}
	f.active = releaseID
	return nil
}

func TestSourceReleaseDigestIsDeterministic(t *testing.T) {
	now := time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC)
	one := registryTestCandidate("rvig", "rvig-offer", now)
	two := registryTestCandidate("belastingdienst", "belastingdienst-offer", now)

	first, err := NewSourceRelease(now, []SourceCandidate{one, two})
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewSourceRelease(now.Add(time.Hour), []SourceCandidate{two, one})
	if err != nil {
		t.Fatal(err)
	}
	if first.Digest != second.Digest || first.ID != second.ID || first.MaterializationDigest != second.MaterializationDigest {
		t.Fatalf("release digests differ for identical inputs: first=%+v second=%+v", first, second)
	}
	if first.Sources[0].SourceID != "belastingdienst" {
		t.Fatalf("sources are not canonical: %+v", first.Sources)
	}
}

func TestPromoteUsableSourcesActivatesEveryPromotedSource(t *testing.T) {
	now := time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC)
	registry := &registryUseCaseFake{candidates: map[string]SourceCandidate{
		"belastingdienst": registryTestCandidate("belastingdienst", "income", now),
		"rvig":            registryTestCandidate("rvig", "address", now),
	}}
	result, err := PromoteUsableSources(context.Background(), registry, []UsableSource{{SourceID: "belastingdienst"}, {SourceID: "rvig"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Activated || registry.promoted == nil || registry.promoted.ID != result.Release.ID {
		t.Fatalf("promotion result = %+v, promoted release = %+v", result, registry.promoted)
	}
	if len(registry.statuses) != 2 || registry.statuses[0].State != StateActive || registry.statuses[1].State != StateActive {
		t.Fatalf("active statuses = %+v", registry.statuses)
	}
}

func TestPromoteUsableSourcesPreservesOperatorRollback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC)
	registry := newMemoryRegistry()
	firstCandidate := registryTestCandidate("belastingdienst", "offer-v1", now)
	if err := registry.PutCandidate(ctx, firstCandidate); err != nil {
		t.Fatal(err)
	}
	first, err := PromoteUsableSources(ctx, registry, []UsableSource{{SourceID: "belastingdienst"}}, now)
	if err != nil || !first.Activated {
		t.Fatalf("first promotion = %+v, err = %v", first, err)
	}

	secondCandidate := registryTestCandidate("belastingdienst", "offer-v2", now.Add(time.Minute))
	if err := registry.PutCandidate(ctx, secondCandidate); err != nil {
		t.Fatal(err)
	}
	second, err := PromoteUsableSources(ctx, registry, []UsableSource{{SourceID: "belastingdienst"}}, now.Add(time.Minute))
	if err != nil || !second.Activated || second.Release.ID == first.Release.ID {
		t.Fatalf("second promotion = %+v, err = %v", second, err)
	}
	if err := registry.ActivateRelease(ctx, first.Release.ID); err != nil {
		t.Fatal(err)
	}

	reconciled, err := PromoteUsableSources(ctx, registry, []UsableSource{{SourceID: "belastingdienst"}}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if reconciled.Activated || reconciled.Release.ID != second.Release.ID {
		t.Fatalf("reconciliation after rollback = %+v", reconciled)
	}
	active, err := registry.ActiveRelease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if active.ID != first.Release.ID {
		t.Fatalf("auto-promotion undid rollback: active = %s, want %s", active.ID, first.Release.ID)
	}
}

func TestFreshnessDoesNotChangeReleaseIdentity(t *testing.T) {
	now := time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC)
	firstCandidate := registryTestCandidate("belastingdienst", "offer", now)
	secondCandidate := firstCandidate
	secondCandidate.CheckedAt = now.Add(time.Minute)
	secondCandidate.FreshUntil = secondCandidate.FreshUntil.Add(time.Minute)
	secondCandidate.StaleUntil = secondCandidate.StaleUntil.Add(time.Minute)

	first, err := NewSourceRelease(now, []SourceCandidate{firstCandidate})
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewSourceRelease(now.Add(time.Minute), []SourceCandidate{secondCandidate})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID || first.Digest != second.Digest || first.MaterializationDigest != second.MaterializationDigest {
		t.Fatalf("freshness-only refresh changed release identity: first=%+v second=%+v", first, second)
	}
}

func TestSourceCandidateRejectsPrivateKeyMaterial(t *testing.T) {
	candidate := registryTestCandidate("belastingdienst", "offer", time.Now().UTC())
	candidate.Snapshot = json.RawMessage(`{"issuer_key_reference":"/secret/issuer.key"}`)
	if err := candidate.Validate(); err == nil || !strings.Contains(err.Error(), "key_reference") {
		t.Fatalf("Validate() error = %v, want secret-bearing field rejection", err)
	}

	candidate.Snapshot = json.RawMessage(`{"value":"-----BEGIN PRIVATE KEY-----"}`)
	if err := candidate.Validate(); err == nil || !strings.Contains(err.Error(), "private key material") {
		t.Fatalf("Validate() error = %v, want private key material rejection", err)
	}
}

func TestSourceReleaseRejectsDuplicateOfferKeys(t *testing.T) {
	now := time.Now().UTC()
	_, err := NewSourceRelease(now, []SourceCandidate{
		registryTestCandidate("belastingdienst", "shared", now),
		registryTestCandidate("rvig", "shared", now),
	})
	if err == nil || !strings.Contains(err.Error(), "not globally unique") {
		t.Fatalf("NewSourceRelease() error = %v, want duplicate offer failure", err)
	}
}

// The key of an offer as an mdoc is an offer key too.
func TestSourceReleaseRejectsAnOfferWithTheKeyOfAnMDoc(t *testing.T) {
	now := time.Now().UTC()
	withMDoc := registryTestCandidate("belastingdienst", "income", now)
	withMDoc.Offers = json.RawMessage(`[{"key":"income","mdoc_key":"income-mdoc"}]`)
	_, err := NewSourceRelease(now, []SourceCandidate{withMDoc, registryTestCandidate("rvig", "income-mdoc", now)})
	if err == nil || !strings.Contains(err.Error(), "income-mdoc") {
		t.Fatalf("NewSourceRelease error = %v, want a duplicate key", err)
	}
	if _, err := NewSourceRelease(now, []SourceCandidate{withMDoc, registryTestCandidate("rvig", "death", now)}); err != nil {
		t.Fatalf("NewSourceRelease error = %v, want accepted", err)
	}
}

func TestSourceReleaseValidationRejectsMutationAfterDigest(t *testing.T) {
	now := time.Now().UTC()
	release, err := NewSourceRelease(now, []SourceCandidate{registryTestCandidate("belastingdienst", "offer", now)})
	if err != nil {
		t.Fatal(err)
	}
	release.Sources[0].MetadataVersion = "2.0"
	if err := release.Validate(); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("Validate() error = %v, want immutable-content digest failure", err)
	}
}

func registryTestCandidate(sourceID, offerKey string, now time.Time) SourceCandidate {
	digest := strings.Repeat("a", 64)
	metadataBytes := []byte(`{"name":"example"}`)
	metadataDigest := sha256.Sum256(metadataBytes)
	certificates := make([]PublicCertificate, 0, 4)
	for _, role := range []string{"issuer", "status", "issuer_ca", "reader_ca"} {
		certificates = append(certificates, PublicCertificate{
			Role: role, Subject: "CN=" + sourceID + " " + role, SHA256: strings.Repeat("b", 64), NotAfter: now.AddDate(1, 0, 0),
		})
	}
	return SourceCandidate{
		SourceID: sourceID, MetadataVersion: "1.0", MetadataPayloadDigest: digest,
		DeploymentDigest: digest, CheckedAt: now, ExpiresAt: now.Add(2 * time.Hour),
		FreshUntil: now.Add(15 * time.Minute), StaleUntil: now.Add(time.Hour),
		TransportAuthenticated: true,
		Snapshot:               json.RawMessage(`{"source":{"source_id":"` + sourceID + `"}}`),
		Offers:                 json.RawMessage(`[{"key":"` + offerKey + `"}]`),
		CertificateSet:         PublicCertificateSet{ID: sourceID, Certificates: certificates},
		TypeMetadata: []TypeMetadata{{
			VCT: "https://example.test/types/" + sourceID + "/example/v1.0", Version: "1.0",
			Integrity: "sha256-" + base64.StdEncoding.EncodeToString(metadataDigest[:]), MediaType: "application/json", Bytes: metadataBytes,
		}},
	}
}

// withReaderCertificate is candidate as versions stored it that still issued
// each source a reader certificate.
func withReaderCertificate(candidate SourceCandidate) SourceCandidate {
	reader := candidate.CertificateSet.Certificates[0]
	reader.Role, reader.Subject = "reader", "CN="+candidate.SourceID+" reader"
	candidate.CertificateSet.Certificates = slices.Insert(slices.Clone(candidate.CertificateSet.Certificates), 1, reader)
	return candidate
}

func TestCandidateNeedsTheCertificatesInUse(t *testing.T) {
	now := time.Now().UTC()
	if err := registryTestCandidate("a", "offer", now).Validate(); err != nil {
		t.Errorf("without a reader certificate: %v", err)
	}
	if err := withReaderCertificate(registryTestCandidate("a", "offer", now)).Validate(); err != nil {
		t.Errorf("stored by an earlier version: %v", err)
	}
	for _, role := range []string{"issuer", "status", "issuer_ca", "reader_ca"} {
		candidate := withReaderCertificate(registryTestCandidate("a", "offer", now))
		candidate.CertificateSet.Certificates = slices.DeleteFunc(candidate.CertificateSet.Certificates,
			func(certificate PublicCertificate) bool { return certificate.Role == role })
		if err := candidate.Validate(); err == nil || !strings.HasSuffix(err.Error(), "missing roles: "+role) {
			t.Errorf("without %s: %v", role, err)
		}
	}
}
