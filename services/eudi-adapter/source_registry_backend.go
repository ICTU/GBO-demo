package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	asimapping "gbo-demo/asi-mapping"
	"gbo-demo/source-registry/onboarding"
)

// registrySnapshotSchemaVersion changes whenever a stored snapshot can no
// longer be decoded into a valid activation. 3.0 stores each definition in
// the claims-once shape as an order-preserving string.
const registrySnapshotSchemaVersion = "3.0"

// registrySnapshotASISchemaVersion is the version of a snapshot that holds an
// asi capability. An adapter without asi reads 3.0 only; were a snapshot with
// asi 3.0, such an adapter would rewrite it on a not-modified fetch and drop
// asi. At 4.0 it treats the candidate as absent and fetches the source again.
// Snapshots without asi stay 3.0, so a rollback leaves those sources alone.
const registrySnapshotASISchemaVersion = "4.0"

// registrySnapshotMDocSchemaVersion is the version of a snapshot with an
// attestation that is also an mdoc, with or without asi, for the same reason:
// an adapter that does not know mdoc would drop it.
const registrySnapshotMDocSchemaVersion = "5.0"

func registrySnapshotVersionFor(asi *asimapping.Capability, types []activatedType) string {
	switch {
	case slices.ContainsFunc(types, func(t activatedType) bool { return t.Definition.MDoc != nil }):
		return registrySnapshotMDocSchemaVersion
	case asi != nil:
		return registrySnapshotASISchemaVersion
	default:
		return registrySnapshotSchemaVersion
	}
}

// errIncompatibleRegistrySnapshot marks a candidate written by an older
// adapter. The reconciler treats it as absent and activates the source from
// freshly fetched metadata, instead of blocking on a snapshot it cannot read.
var errIncompatibleRegistrySnapshot = errors.New("registry source snapshot has an incompatible schema version")

type registryActivationBackend struct {
	ctx      context.Context
	registry onboarding.SourceRegistry
}

type registryStatusWriter struct {
	ctx      context.Context
	registry onboarding.SourceRegistry
}

func (w registryStatusWriter) Write(status sourceReconcileStatus) error {
	return w.registry.PutStatus(w.ctx, onboarding.Status{
		SourceID: status.SourceID, State: onboarding.State(status.State), Reason: onboarding.Reason(status.Reason),
		Message: status.Message, MetadataVersion: status.MetadataVersion, DeploymentDigest: status.DeploymentDigest,
		TransportAuthenticated: status.TransportAuthenticated, CheckedAt: status.CheckedAt,
	})
}

// transportAuthentication carries both legs together so a caller cannot
// silently pass one boolean where two distinct facts are meant.
type transportAuthentication struct {
	metadata bool
	data     bool
}

// registryActivationSnapshot is the content of a source. What only says
// something about the last check, the times and the ETag, is stored beside it:
// in the snapshot it would make a new release of the same content.
type registryActivationSnapshot struct {
	SchemaVersion              string                  `json:"schema_version"`
	Source                     sourceRegistration      `json:"source"`
	MetadataURL                string                  `json:"metadata_url"`
	MetadataVersion            string                  `json:"metadata_version"`
	MetadataPayloadDigest      string                  `json:"metadata_payload_digest"`
	ExpiresAt                  time.Time               `json:"expires_at"`
	TransportAuthenticated     bool                    `json:"transport_authenticated"`
	DataTransportAuthenticated bool                    `json:"data_transport_authenticated"`
	Types                      []registryActivatedType `json:"types"`
	// ASI is the validated asi capability. Its order carries no meaning, so
	// it is stored as an object.
	ASI *asimapping.Capability `json:"asi,omitempty"`
}

type registryActivatedType struct {
	TypeID       string        `json:"type_id"`
	TypeVersion  string        `json:"type_version"`
	VCT          string        `json:"vct"`
	VCTIntegrity string        `json:"vct_integrity"`
	Offers       []sourceOffer `json:"offers"`
	// Definition is the attestation definition encoded as a JSON string. The
	// registry stores snapshots as jsonb, which reorders object keys, and
	// the order of claims and languages is the order the wallet shows.
	Definition string `json:"definition"`
}

func newRegistryActivationBackend(ctx context.Context, registry onboarding.SourceRegistry) *registryActivationBackend {
	return &registryActivationBackend{ctx: ctx, registry: registry}
}

func (b *registryActivationBackend) CurrentCandidate(sourceID string) (*sourceActivation, error) {
	if b == nil || b.registry == nil {
		return nil, fmt.Errorf("source registry is required")
	}
	candidate, found, err := b.registry.Candidate(b.ctx, sourceID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, os.ErrNotExist
	}
	activation, err := activationFromRegistryCandidate(candidate)
	if errors.Is(err, errIncompatibleRegistrySnapshot) {
		return nil, os.ErrNotExist
	}
	return activation, err
}

// RequirePromotable refuses a promotion that would activate a candidate this
// adapter cannot load, such as one stored under an older snapshot schema whose
// source could not be fetched again, or two sources with one doctype, for
// which the issuer would refuse its configuration.
func (b *registryActivationBackend) RequirePromotable(sourceIDs []string) error {
	docTypes := map[string]string{}
	for _, sourceID := range sourceIDs {
		candidate, found, err := b.registry.Candidate(b.ctx, sourceID)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		activation, err := activationFromRegistryCandidate(candidate)
		if err != nil {
			return fmt.Errorf("source %q candidate cannot be loaded: %w", sourceID, err)
		}
		for _, t := range activation.Types {
			docType := t.Definition.mdocDocType()
			if docType == "" {
				continue
			}
			if err := takeName(docTypes, "doctype", docType, sourceID+"/"+t.TypeID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *registryActivationBackend) Activate(validated *validatedSourceRegistration, certificates certificateArtifacts) (*sourceActivation, error) {
	if validated == nil || !sourceIDPattern.MatchString(validated.Registration.SourceID) {
		return nil, fmt.Errorf("activation requires a valid source_id")
	}
	activation := activationFromValidatedSource(validated)
	certificateSet, err := publicCertificateSet(validated.Registration.certificateSetID(), certificates)
	if err != nil {
		return nil, err
	}
	typeMetadata := make([]onboarding.TypeMetadata, 0, len(validated.Publications))
	for _, publication := range validated.Publications {
		typeMetadata = append(typeMetadata, onboarding.TypeMetadata{
			VCT: publication.VCT, Version: publication.TypeVersion, Integrity: publication.Integrity,
			MediaType: "application/json", Bytes: append([]byte(nil), publication.body...),
		})
	}
	candidate, err := registryCandidateFromActivation(activation, certificateSet, typeMetadata)
	if err != nil {
		return nil, err
	}
	if existing, found, err := b.registry.Candidate(b.ctx, candidate.SourceID); err != nil {
		return nil, err
	} else if found {
		comparison, err := compareNumericVersion(candidate.MetadataVersion, existing.MetadataVersion)
		if err != nil {
			return nil, fmt.Errorf("compare candidate versions: %w", err)
		}
		if comparison < 0 {
			return nil, fmt.Errorf("metadata version rollback from %q to %q is not allowed", existing.MetadataVersion, candidate.MetadataVersion)
		}
		if comparison == 0 && existing.MetadataPayloadDigest != candidate.MetadataPayloadDigest {
			return nil, fmt.Errorf("metadata version %q has a different metadata payload", candidate.MetadataVersion)
		}
	}
	if err := b.registry.PutCandidate(b.ctx, candidate); err != nil {
		return nil, err
	}
	activation.RegistryDeploymentDigest = candidate.DeploymentDigest
	activation.PublicCertificates = certificateSet
	return activation, nil
}

func (b *registryActivationBackend) RefreshCandidate(sourceID string, source sourceRegistration, metadataURL string, certificates certificateArtifacts, authentication transportAuthentication, now time.Time) (*sourceActivation, error) {
	candidate, found, err := b.registry.Candidate(b.ctx, sourceID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, os.ErrNotExist
	}
	activation, err := activationFromRegistryCandidate(candidate)
	if err != nil {
		return nil, err
	}
	if source.SourceID != sourceID {
		return nil, fmt.Errorf("refreshed source registration belongs to %q", source.SourceID)
	}
	if err := source.validate(); err != nil {
		return nil, fmt.Errorf("validate refreshed source registration: %w", err)
	}
	if activation.ExpiresAt.Sub(now) < defaultSourceMetadataCachePolicy.MinimumValidity {
		return nil, fmt.Errorf("source metadata validity is shorter than the GBO minimum")
	}
	certificateSet, err := publicCertificateSet(source.certificateSetID(), certificates)
	if err != nil {
		return nil, err
	}
	activation.Source = source
	activation.MetadataURL = metadataURL
	activation.TransportAuthenticated = authentication.metadata
	activation.DataTransportAuthenticated = authentication.data
	activation.CheckedAt = now.UTC()
	activation.FreshUntil = minTime(now.Add(defaultSourceMetadataCachePolicy.MaximumFreshness), activation.ExpiresAt)
	activation.StaleUntil = minTime(activation.FreshUntil.Add(defaultSourceMetadataCachePolicy.StaleGrace), activation.ExpiresAt)
	refreshed, err := registryCandidateFromActivation(activation, certificateSet, candidate.TypeMetadata)
	if err != nil {
		return nil, err
	}
	if err := b.registry.PutCandidate(b.ctx, refreshed); err != nil {
		return nil, err
	}
	activation.RegistryDeploymentDigest = refreshed.DeploymentDigest
	activation.PublicCertificates = certificateSet
	return activation, nil
}

func (b *registryActivationBackend) RolloutRequired(candidate *sourceActivation) (bool, error) {
	if candidate == nil {
		return false, fmt.Errorf("source activation is required")
	}
	digest, err := activationDeploymentDigest(candidate)
	if err != nil {
		return false, err
	}
	release, err := b.registry.ActiveRelease(b.ctx)
	if errors.Is(err, onboarding.ErrNoActiveRelease) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	for _, source := range release.Sources {
		if source.SourceID == candidate.Source.SourceID {
			return source.DeploymentDigest != digest, nil
		}
	}
	return true, nil
}

func activationFromValidatedSource(validated *validatedSourceRegistration) *sourceActivation {
	types := make([]activatedType, 0, len(validated.Publications))
	for _, publication := range validated.Publications {
		var offers []sourceOffer
		var definition sourceAttestationDefinition
		for _, candidate := range validated.Document.eudiAttestations() {
			if candidate.TypeID == publication.TypeID {
				offers = append([]sourceOffer(nil), candidate.Offers...)
				definition = candidate
				break
			}
		}
		types = append(types, activatedType{
			TypeID: publication.TypeID, TypeVersion: publication.TypeVersion,
			VCT: publication.VCT, VCTIntegrity: publication.Integrity,
			Offers: offers, Definition: definition,
		})
	}
	payloadDigest := sha256.Sum256(validated.Payload)
	return &sourceActivation{
		SchemaVersion: registrySnapshotVersionFor(validated.Document.Capabilities.ASI, types), Source: validated.Registration, MetadataURL: validated.MetadataURL,
		MetadataVersion: validated.Document.Version, MetadataPayloadDigest: hex.EncodeToString(payloadDigest[:]),
		MetadataETag: validated.MetadataETag, ExpiresAt: validated.ExpiresAt,
		CheckedAt:                  validated.ValidatedAt.UTC(),
		FreshUntil:                 minTime(validated.ValidatedAt.Add(defaultSourceMetadataCachePolicy.MaximumFreshness), validated.ExpiresAt),
		StaleUntil:                 minTime(validated.ValidatedAt.Add(defaultSourceMetadataCachePolicy.MaximumFreshness+defaultSourceMetadataCachePolicy.StaleGrace), validated.ExpiresAt),
		TransportAuthenticated:     validated.Registration.MetadataEndpoint.Transport == sourceTransportFSC,
		DataTransportAuthenticated: validated.Registration.DataAccess.Transport == sourceTransportFSC,
		Types:                      types,
		ASI:                        validated.Document.Capabilities.ASI,
	}
}

func registryCandidateFromActivation(activation *sourceActivation, certificateSet onboarding.PublicCertificateSet, typeMetadata []onboarding.TypeMetadata) (onboarding.SourceCandidate, error) {
	snapshot, err := registrySnapshotFromActivation(activation)
	if err != nil {
		return onboarding.SourceCandidate{}, err
	}
	snapshotBody, err := json.Marshal(snapshot)
	if err != nil {
		return onboarding.SourceCandidate{}, fmt.Errorf("marshal registry source snapshot: %w", err)
	}
	offers := make([]publicIssuanceOffer, 0)
	for _, activatedType := range activation.Types {
		for _, offer := range activatedType.Offers {
			public := publicIssuanceOffer{
				Key: offer.ID, Label: offer.Label, Description: offer.Description,
				AttestationType: activatedType.VCT, SourceID: activation.Source.SourceID,
				SourceOIN: activation.Source.SourceOIN, TypeID: activatedType.TypeID, Parameters: offer.Parameters,
			}
			if activatedType.Definition.MDoc != nil {
				public.MDocKey = offer.ID + mdocSuffix
			}
			offers = append(offers, public)
		}
	}
	sort.Slice(offers, func(i, j int) bool { return offers[i].Key < offers[j].Key })
	offersBody, err := json.Marshal(offers)
	if err != nil {
		return onboarding.SourceCandidate{}, fmt.Errorf("marshal source offers: %w", err)
	}
	// A refresh of what the registry stored must give the digest of the first
	// activation. The registry returns Type Metadata by vct, and the snapshot
	// with its keys and escapes rewritten.
	typeMetadata = slices.Clone(typeMetadata)
	slices.SortFunc(typeMetadata, func(a, b onboarding.TypeMetadata) int {
		return cmp.Or(strings.Compare(a.VCT, b.VCT), strings.Compare(a.Version, b.Version))
	})
	var snapshotContent any
	if err := json.Unmarshal(snapshotBody, &snapshotContent); err != nil {
		return onboarding.SourceCandidate{}, fmt.Errorf("read registry source snapshot: %w", err)
	}
	material, err := json.Marshal(struct {
		Snapshot     any                             `json:"snapshot"`
		Certificates onboarding.PublicCertificateSet `json:"certificates"`
		TypeMetadata []onboarding.TypeMetadata       `json:"type_metadata"`
		Offers       json.RawMessage                 `json:"offers"`
	}{Snapshot: snapshotContent, Certificates: certificateSet, TypeMetadata: typeMetadata, Offers: offersBody})
	if err != nil {
		return onboarding.SourceCandidate{}, fmt.Errorf("marshal source deployment material: %w", err)
	}
	materialDigest := sha256.Sum256(material)
	return onboarding.SourceCandidate{
		SourceID: activation.Source.SourceID, MetadataVersion: activation.MetadataVersion,
		MetadataPayloadDigest: activation.MetadataPayloadDigest, MetadataETag: activation.MetadataETag,
		DeploymentDigest: hex.EncodeToString(materialDigest[:]), CheckedAt: activation.CheckedAt,
		ExpiresAt: activation.ExpiresAt, FreshUntil: activation.FreshUntil, StaleUntil: activation.StaleUntil,
		TransportAuthenticated: activation.TransportAuthenticated, DataTransportAuthenticated: activation.DataTransportAuthenticated,
		Snapshot: snapshotBody, Offers: offersBody,
		CertificateSet: certificateSet, TypeMetadata: typeMetadata,
	}, nil
}

func registrySnapshotFromActivation(activation *sourceActivation) (registryActivationSnapshot, error) {
	if activation == nil {
		return registryActivationSnapshot{}, fmt.Errorf("source activation is required")
	}
	types := make([]registryActivatedType, len(activation.Types))
	for index, activatedType := range activation.Types {
		definition, err := json.Marshal(activatedType.Definition)
		if err != nil {
			return registryActivationSnapshot{}, fmt.Errorf("marshal definition of type %q: %w", activatedType.TypeID, err)
		}
		types[index] = registryActivatedType{
			TypeID: activatedType.TypeID, TypeVersion: activatedType.TypeVersion,
			VCT: activatedType.VCT, VCTIntegrity: activatedType.VCTIntegrity,
			Offers: append([]sourceOffer(nil), activatedType.Offers...), Definition: string(definition),
		}
	}
	return registryActivationSnapshot{
		SchemaVersion: registrySnapshotVersionFor(activation.ASI, activation.Types), Source: activation.Source, MetadataURL: activation.MetadataURL,
		MetadataVersion: activation.MetadataVersion, MetadataPayloadDigest: activation.MetadataPayloadDigest,
		ExpiresAt:              activation.ExpiresAt,
		TransportAuthenticated: activation.TransportAuthenticated, DataTransportAuthenticated: activation.DataTransportAuthenticated,
		Types: types, ASI: activation.ASI,
	}, nil
}

func activationFromRegistryCandidate(candidate onboarding.SourceCandidate) (*sourceActivation, error) {
	var version struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(candidate.Snapshot, &version); err != nil {
		return nil, fmt.Errorf("decode registry source snapshot: %w", err)
	}
	if !slices.Contains([]string{registrySnapshotSchemaVersion, registrySnapshotASISchemaVersion, registrySnapshotMDocSchemaVersion}, version.SchemaVersion) {
		return nil, fmt.Errorf("%w: %q", errIncompatibleRegistrySnapshot, version.SchemaVersion)
	}
	var snapshot registryActivationSnapshot
	decoder := json.NewDecoder(strings.NewReader(string(candidate.Snapshot)))
	if err := decoder.Decode(&snapshot); err != nil {
		return nil, fmt.Errorf("decode registry source snapshot: %w", err)
	}
	if snapshot.Source.SourceID != candidate.SourceID {
		return nil, fmt.Errorf("registry source snapshot is inconsistent")
	}
	types := make([]activatedType, len(snapshot.Types))
	for index, stored := range snapshot.Types {
		var definition sourceAttestationDefinition
		if err := json.Unmarshal([]byte(stored.Definition), &definition); err != nil {
			return nil, fmt.Errorf("decode registry definition of type %q: %w", stored.TypeID, err)
		}
		types[index] = activatedType{
			TypeID: stored.TypeID, TypeVersion: stored.TypeVersion, VCT: stored.VCT,
			VCTIntegrity: stored.VCTIntegrity, TypeMetadataReference: stored.VCT,
			Offers: append([]sourceOffer(nil), stored.Offers...), Definition: definition,
		}
		if err := types[index].validate(); err != nil {
			return nil, fmt.Errorf("registry source snapshot type %q is invalid: %w", stored.TypeID, err)
		}
	}
	return &sourceActivation{
		SchemaVersion: snapshot.SchemaVersion, Source: snapshot.Source, MetadataURL: snapshot.MetadataURL,
		MetadataVersion: snapshot.MetadataVersion, MetadataPayloadDigest: snapshot.MetadataPayloadDigest,
		MetadataETag: candidate.MetadataETag, ExpiresAt: snapshot.ExpiresAt,
		CheckedAt:  candidate.CheckedAt,
		FreshUntil: candidate.FreshUntil, StaleUntil: candidate.StaleUntil,
		TransportAuthenticated: snapshot.TransportAuthenticated, DataTransportAuthenticated: snapshot.DataTransportAuthenticated,
		Types:                    types,
		ASI:                      snapshot.ASI,
		RegistryDeploymentDigest: candidate.DeploymentDigest, PublicCertificates: candidate.CertificateSet,
	}, nil
}

func publicCertificateSet(id string, artifacts certificateArtifacts) (onboarding.PublicCertificateSet, error) {
	paths := []struct {
		role string
		path string
		pem  bool
	}{
		{"issuer", artifacts.IssuerCertReference, false},
		{"status", artifacts.StatusCertReference, false},
		{"issuer_ca", artifacts.IssuerCACertReference, true},
		{"reader_ca", artifacts.ReaderCACertReference, true},
	}
	result := onboarding.PublicCertificateSet{ID: id, Certificates: make([]onboarding.PublicCertificate, 0, len(paths))}
	for _, item := range paths {
		if item.path == "" {
			return onboarding.PublicCertificateSet{}, fmt.Errorf("public %s certificate reference is missing", item.role)
		}
		body, err := os.ReadFile(item.path)
		if err != nil {
			return onboarding.PublicCertificateSet{}, fmt.Errorf("read public %s certificate: %w", item.role, err)
		}
		var der []byte
		if item.pem {
			block, rest := pem.Decode(body)
			if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
				return onboarding.PublicCertificateSet{}, fmt.Errorf("public %s certificate must contain exactly one PEM certificate", item.role)
			}
			der = block.Bytes
		} else {
			der, err = base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
			if err != nil {
				return onboarding.PublicCertificateSet{}, fmt.Errorf("decode public %s certificate: %w", item.role, err)
			}
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return onboarding.PublicCertificateSet{}, fmt.Errorf("parse public %s certificate: %w", item.role, err)
		}
		digest := sha256.Sum256(certificate.Raw)
		var ekuOIDs []string
		if len(certificate.UnknownExtKeyUsage) > 0 {
			ekuOIDs = make([]string, 0, len(certificate.UnknownExtKeyUsage))
		}
		for _, oid := range certificate.UnknownExtKeyUsage {
			ekuOIDs = append(ekuOIDs, oid.String())
		}
		result.Certificates = append(result.Certificates, onboarding.PublicCertificate{
			Role: item.role, Subject: certificate.Subject.String(), SHA256: hex.EncodeToString(digest[:]),
			NotAfter: certificate.NotAfter.UTC(), DNSNames: append([]string(nil), certificate.DNSNames...), EKUOIDs: ekuOIDs,
		})
	}
	return result, nil
}
