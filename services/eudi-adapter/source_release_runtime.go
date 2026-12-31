package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"gbo-demo/source-registry/onboarding"
	"gbo-demo/source-registry/postgresregistry"
)

type sourceReleaseReader interface {
	ActiveReleaseState(context.Context) (onboarding.ActiveReleaseState, bool, error)
	ActiveRelease(context.Context) (onboarding.SourceRelease, error)
}

type releaseRuntimeSnapshot struct {
	releaseID    string
	bindings     map[string]sourceRuntimeBinding
	typeMetadata map[string]*typeMetadataPublication
	offers       []byte
	offerList    []runtimeOffer
	// sourceStaleUntil holds the end of grace per source; the offer list
	// leaves out a source once its grace has passed.
	sourceStaleUntil map[string]time.Time
}

type runtimeOffer struct {
	sourceID string
	body     json.RawMessage
}

// offersAt returns the offer list without the sources past their grace at
// now. It reports false when no source is left, so the caller answers 503
// instead of an empty list. An offer of a source the release does not know is
// left out.
func (s *releaseRuntimeSnapshot) offersAt(now time.Time) ([]byte, bool) {
	listed := make([]json.RawMessage, 0, len(s.offerList))
	for _, offer := range s.offerList {
		staleUntil, known := s.sourceStaleUntil[offer.sourceID]
		if known && !now.After(staleUntil) {
			listed = append(listed, offer.body)
		}
	}
	if len(listed) == 0 {
		return nil, false
	}
	body, err := json.Marshal(listed)
	if err != nil {
		return nil, false
	}
	return body, true
}

type sourceReleaseRuntime struct {
	ctx             context.Context
	registry        sourceReleaseReader
	baseConfig      config
	refreshInterval time.Duration

	mu          sync.Mutex
	snapshot    *releaseRuntimeSnapshot
	checkAfter  time.Time
	refreshing  bool
	refreshDone chan struct{}
	lastErr     error
}

type releaseSourceRuntime struct {
	config     config
	metadata   activeSourceMetadata
	freshUntil time.Time
	staleUntil time.Time
}

func openRuntimeSourceRegistry(ctx context.Context, cfg config) (*postgresregistry.Store, error) {
	return postgresregistry.Open(ctx, postgresregistry.Options{
		DatabaseURL: cfg.SourceRegistryDatabaseURL,
		Schema:      cfg.SourceRegistrySchema,
	})
}

func newSourceReleaseRuntimeMux(ctx context.Context, cfg config, client *http.Client, registry sourceReleaseReader, logbook *issuanceLogbook) *http.ServeMux {
	runtime := &sourceReleaseRuntime{ctx: ctx, registry: registry, baseConfig: cfg, refreshInterval: cfg.SourceRegistryRefresh}
	if runtime.refreshInterval <= 0 {
		runtime.refreshInterval = 5 * time.Second
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("POST /attestations/{sourceID}/{typeID}", func(w http.ResponseWriter, request *http.Request) {
		snapshot, err := runtime.current(request.Context(), time.Now())
		if err != nil {
			http.Error(w, "source activations unavailable", http.StatusServiceUnavailable)
			return
		}
		binding := snapshot.bindings[request.PathValue("sourceID")+"\x00"+request.PathValue("typeID")]
		if binding.runtime == nil {
			// Not a person without data (404) but a caller configured for
			// another release: the issuer must not tell the citizen there is
			// nothing.
			http.Error(w, "unknown source or type", http.StatusServiceUnavailable)
			return
		}
		handleSourceAttestation(binding.config, client, binding.runtime, logbook).ServeHTTP(w, request)
	})
	mux.HandleFunc("GET /types/", func(w http.ResponseWriter, request *http.Request) {
		snapshot, err := runtime.current(request.Context(), time.Now())
		if err != nil {
			http.Error(w, "source release unavailable", http.StatusServiceUnavailable)
			return
		}
		publication := snapshot.typeMetadata[request.URL.Path]
		if publication == nil {
			http.NotFound(w, request)
			return
		}
		publication.ServeHTTP(w, request)
	})
	mux.HandleFunc("GET /eudi-offers.json", func(w http.ResponseWriter, request *http.Request) {
		snapshot, err := runtime.current(request.Context(), time.Now())
		if err != nil {
			http.Error(w, "source release unavailable", http.StatusServiceUnavailable)
			return
		}
		// Read the clock after loading: a cold start waits for the first
		// release, and a grace may end in the meantime.
		offers, ok := snapshot.offersAt(time.Now())
		if !ok {
			http.Error(w, "source release unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(offers)
	})
	return mux
}

func (r *sourceReleaseRuntime) current(ctx context.Context, now time.Time) (*releaseRuntimeSnapshot, error) {
	r.mu.Lock()
	if r.snapshot != nil && now.Before(r.checkAfter) {
		snapshot := r.snapshot
		r.mu.Unlock()
		return snapshot, nil
	}
	if r.snapshot == nil && r.lastErr != nil && now.Before(r.checkAfter) {
		err := r.lastErr
		r.mu.Unlock()
		return nil, err
	}
	if r.refreshing {
		snapshot, done := r.snapshot, r.refreshDone
		r.mu.Unlock()
		if snapshot != nil {
			return snapshot, nil
		}
		return r.waitForInitialRefresh(ctx, done)
	}
	r.refreshing = true
	r.refreshDone = make(chan struct{})
	done := r.refreshDone
	snapshot := r.snapshot
	r.mu.Unlock()
	go r.refresh(now)
	if snapshot != nil {
		return snapshot, nil
	}
	return r.waitForInitialRefresh(ctx, done)
}

func (r *sourceReleaseRuntime) waitForInitialRefresh(ctx context.Context, done <-chan struct{}) (*releaseRuntimeSnapshot, error) {
	select {
	case <-done:
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.snapshot != nil {
			return r.snapshot, nil
		}
		return nil, r.lastErr
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *sourceReleaseRuntime) refresh(now time.Time) {
	startedAt := time.Now()
	finish := func(next *releaseRuntimeSnapshot, err error) {
		r.finishRefresh(now.Add(time.Since(startedAt)), next, err)
	}
	baseCtx := r.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 10*time.Second)
	defer cancel()

	state, found, err := r.registry.ActiveReleaseState(ctx)
	if err != nil {
		finish(nil, err)
		slog.Warn("Source Registry active release check failed; retaining complete previous snapshot", "err", err.Error())
		return
	}
	if !found {
		finish(nil, onboarding.ErrNoActiveRelease)
		return
	}
	r.mu.Lock()
	current := r.snapshot
	r.mu.Unlock()
	if current != nil && current.releaseID == state.ReleaseID {
		next, err := refreshReleaseRuntimeLifecycle(current, state)
		if err != nil {
			finish(nil, err)
			slog.Warn("Source Registry release lifecycle refresh failed; retaining complete previous snapshot", "release_id", state.ReleaseID, "err", err.Error())
			return
		}
		finish(next, nil)
		return
	}
	release, err := r.registry.ActiveRelease(ctx)
	if err != nil {
		finish(nil, err)
		slog.Warn("Source Registry release refresh failed; retaining complete previous snapshot", "release_id", state.ReleaseID, "err", err.Error())
		return
	}
	if release.ID != state.ReleaseID {
		err = fmt.Errorf("active release changed while loading: pointer=%s release=%s", state.ReleaseID, release.ID)
		finish(nil, err)
		slog.Warn("Source Registry release changed during refresh; retaining complete previous snapshot", "err", err.Error())
		return
	}
	next, err := buildReleaseRuntimeSnapshot(r.baseConfig, release)
	if err != nil {
		finish(nil, err)
		slog.Error("active Source Registry release is invalid; retaining complete previous snapshot", "release_id", state.ReleaseID, "err", err.Error())
		return
	}
	finish(next, nil)
	slog.Info("Source Registry release activated", "release_id", release.ID, "materialization_digest", release.MaterializationDigest)
}

func refreshReleaseRuntimeLifecycle(current *releaseRuntimeSnapshot, state onboarding.ActiveReleaseState) (*releaseRuntimeSnapshot, error) {
	if current == nil || current.releaseID != state.ReleaseID || len(state.Sources) == 0 {
		return nil, fmt.Errorf("active release lifecycle is incomplete")
	}
	lifecycleBySource := make(map[string]onboarding.ReleaseSourceLifecycle, len(state.Sources))
	for _, lifecycle := range state.Sources {
		if lifecycle.SourceID == "" || lifecycle.FreshUntil.After(lifecycle.StaleUntil) || lifecycle.StaleUntil.After(lifecycle.ExpiresAt) {
			return nil, fmt.Errorf("source %q lifecycle is invalid", lifecycle.SourceID)
		}
		if _, duplicate := lifecycleBySource[lifecycle.SourceID]; duplicate {
			return nil, fmt.Errorf("source %q lifecycle is duplicated", lifecycle.SourceID)
		}
		lifecycleBySource[lifecycle.SourceID] = lifecycle
	}
	next := &releaseRuntimeSnapshot{
		releaseID: current.releaseID, bindings: make(map[string]sourceRuntimeBinding, len(current.bindings)),
		typeMetadata: current.typeMetadata, offers: current.offers, offerList: current.offerList,
		sourceStaleUntil: make(map[string]time.Time, len(lifecycleBySource)),
	}
	seenSources := make(map[string]struct{}, len(lifecycleBySource))
	for key, binding := range current.bindings {
		lifecycle, found := lifecycleBySource[binding.config.SourceMetadataSourceID]
		if !found {
			return nil, fmt.Errorf("source %q lifecycle is missing", binding.config.SourceMetadataSourceID)
		}
		runtime, ok := binding.runtime.(*releaseSourceRuntime)
		if !ok {
			return nil, fmt.Errorf("source %q runtime cannot refresh lifecycle", binding.config.SourceMetadataSourceID)
		}
		updatedRuntime := *runtime
		updatedRuntime.freshUntil = lifecycle.FreshUntil
		updatedRuntime.staleUntil = lifecycle.StaleUntil
		updatedRuntime.config.SourceMetadataFreshUntil = lifecycle.FreshUntil
		updatedRuntime.config.SourceMetadataStaleUntil = lifecycle.StaleUntil
		binding.config.SourceMetadataFreshUntil = lifecycle.FreshUntil
		binding.config.SourceMetadataStaleUntil = lifecycle.StaleUntil
		binding.runtime = &updatedRuntime
		next.bindings[key] = binding
		seenSources[lifecycle.SourceID] = struct{}{}
		next.sourceStaleUntil[lifecycle.SourceID] = lifecycle.StaleUntil
	}
	if len(seenSources) != len(lifecycleBySource) {
		return nil, fmt.Errorf("active release lifecycle contains an unknown source")
	}
	return next, nil
}

func (r *sourceReleaseRuntime) finishRefresh(now time.Time, next *releaseRuntimeSnapshot, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if next != nil {
		r.snapshot = next
	}
	r.lastErr = err
	if err != nil {
		r.checkAfter = now.Add(activationReloadRetryInterval)
	} else {
		r.checkAfter = now.Add(r.refreshInterval)
	}
	r.refreshing = false
	close(r.refreshDone)
	r.refreshDone = nil
}

func buildReleaseRuntimeSnapshot(base config, release onboarding.SourceRelease) (*releaseRuntimeSnapshot, error) {
	if release.ID == "" || len(release.Sources) == 0 {
		return nil, fmt.Errorf("active source release is incomplete")
	}
	snapshot := &releaseRuntimeSnapshot{
		releaseID: release.ID, bindings: make(map[string]sourceRuntimeBinding),
		typeMetadata: make(map[string]*typeMetadataPublication), offers: append([]byte(nil), release.Offers...),
		sourceStaleUntil: make(map[string]time.Time, len(release.Sources)),
	}
	offerList, err := runtimeOffers(release.Offers)
	if err != nil {
		return nil, err
	}
	snapshot.offerList = offerList
	for _, source := range release.Sources {
		candidate := onboarding.SourceCandidate{
			SourceID: source.SourceID, MetadataVersion: source.MetadataVersion,
			MetadataPayloadDigest: source.MetadataPayloadDigest, MetadataETag: source.MetadataETag,
			DeploymentDigest: source.DeploymentDigest, CheckedAt: source.CheckedAt,
			ExpiresAt: source.ExpiresAt, FreshUntil: source.FreshUntil, StaleUntil: source.StaleUntil,
			TransportAuthenticated: source.TransportAuthenticated, DataTransportAuthenticated: source.DataTransportAuthenticated,
			Snapshot:       source.Snapshot,
			CertificateSet: source.CertificateSet, TypeMetadata: source.TypeMetadata,
		}
		activation, err := activationFromRegistryCandidate(candidate)
		if err != nil {
			return nil, fmt.Errorf("source %q: %w", source.SourceID, err)
		}
		snapshot.sourceStaleUntil[source.SourceID] = source.StaleUntil
		for _, activatedType := range activation.Types {
			cfg := base
			cfg.SourceMetadataSourceID = activation.Source.SourceID
			cfg.SourceMetadataOIN = activation.Source.SourceOIN
			cfg.SourceMetadataTypeID = activatedType.TypeID
			cfg.SourceMetadataVersion = activation.MetadataVersion
			cfg.SourceMetadataDefinition = activatedType.Definition
			cfg.SourceMetadataVCT = activatedType.VCT
			cfg.SourceMetadataVCTIntegrity = activatedType.VCTIntegrity
			cfg.SourceMetadataFreshUntil = activation.FreshUntil
			cfg.SourceMetadataStaleUntil = activation.StaleUntil
			cfg.SourceDataTransport = activation.Source.DataAccess.Transport
			cfg.SourceDataFSCServiceReference = activation.Source.DataAccess.ServiceReference
			cfg.SourceDataFSCGrantHash = activation.Source.DataAccess.GrantHash
			runtime := &releaseSourceRuntime{
				config: cfg,
				metadata: activeSourceMetadata{
					Version: cfg.SourceMetadataVersion, SourceID: cfg.SourceMetadataSourceID,
					SourceOIN: cfg.SourceMetadataOIN, TypeID: cfg.SourceMetadataTypeID,
					Definition: cfg.SourceMetadataDefinition, VCT: cfg.SourceMetadataVCT,
					VCTIntegrity: cfg.SourceMetadataVCTIntegrity,
				},
				freshUntil: activation.FreshUntil, staleUntil: activation.StaleUntil,
			}
			key := source.SourceID + "\x00" + activatedType.TypeID
			if _, duplicate := snapshot.bindings[key]; duplicate {
				return nil, fmt.Errorf("duplicate active source/type %s/%s", source.SourceID, activatedType.TypeID)
			}
			snapshot.bindings[key] = sourceRuntimeBinding{config: cfg, runtime: runtime}
		}
		for _, metadata := range source.TypeMetadata {
			publication, err := publicationFromRelease(metadata)
			if err != nil {
				return nil, fmt.Errorf("source %q Type Metadata: %w", source.SourceID, err)
			}
			if existing := snapshot.typeMetadata[publication.path]; existing != nil {
				return nil, fmt.Errorf("duplicate Type Metadata path %q", publication.path)
			}
			snapshot.typeMetadata[publication.path] = publication
		}
	}
	return snapshot, nil
}

func runtimeOffers(body json.RawMessage) ([]runtimeOffer, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("active source release offers: %w", err)
	}
	offers := make([]runtimeOffer, 0, len(raw))
	for _, offer := range raw {
		var identity struct {
			SourceID string `json:"source_id"`
		}
		if err := json.Unmarshal(offer, &identity); err != nil {
			return nil, fmt.Errorf("active source release offer: %w", err)
		}
		offers = append(offers, runtimeOffer{sourceID: identity.SourceID, body: offer})
	}
	return offers, nil
}

func (r *releaseSourceRuntime) current(now time.Time) (*activeSourceMetadata, error) {
	metadata, _, err := r.currentSource(now)
	return metadata, err
}

func (r *releaseSourceRuntime) currentSource(now time.Time) (*activeSourceMetadata, config, error) {
	if now.After(r.staleUntil) {
		return nil, config{}, fmt.Errorf("activated source snapshot expired outside stale grace")
	}
	metadata := r.metadata
	metadata.CacheState = "fresh"
	if now.After(r.freshUntil) {
		metadata.CacheState = "stale"
	}
	return &metadata, r.config, nil
}

func publicationFromRelease(metadata onboarding.TypeMetadata) (*typeMetadataPublication, error) {
	parsed, err := url.Parse(metadata.VCT)
	if err != nil || parsed.Path == "" {
		return nil, fmt.Errorf("invalid VCT %q", metadata.VCT)
	}
	digest := sha256.Sum256(metadata.Bytes)
	integrity := "sha256-" + base64.StdEncoding.EncodeToString(digest[:])
	if integrity != metadata.Integrity {
		return nil, fmt.Errorf("integrity mismatch for %q", metadata.VCT)
	}
	return &typeMetadataPublication{
		TypeVersion: metadata.Version, VCT: metadata.VCT, Integrity: metadata.Integrity,
		body: append([]byte(nil), metadata.Bytes...), etag: `"` + fmt.Sprintf("%x", digest) + `"`, path: parsed.Path,
	}, nil
}

// publicIssuanceOffer is one offer in /eudi-offers.json.
type publicIssuanceOffer struct {
	Key             string         `json:"key"`
	Label           string         `json:"label"`
	Description     string         `json:"description,omitempty"`
	AttestationType string         `json:"attestation_type"`
	SourceID        string         `json:"source_id"`
	SourceOIN       string         `json:"source_oin"`
	TypeID          string         `json:"type_id"`
	Parameters      map[string]any `json:"parameters"`
	// MDocKey is the key of the same offer as an mdoc, when the source has
	// one. It is no offer of its own here: the developer portal makes one
	// of it, the landing page leaves it out.
	MDocKey string `json:"mdoc_key,omitempty"`
}

func canonicalOfferParameter(value any) (string, error) {
	switch typed := value.(type) {
	case string:
		return typed, nil
	case bool:
		return strconv.FormatBool(typed), nil
	case float64:
		if typed != float64(int64(typed)) {
			return "", fmt.Errorf("numeric offer values must be integers")
		}
		return strconv.FormatInt(int64(typed), 10), nil
	case int:
		return strconv.Itoa(typed), nil
	case int64:
		return strconv.FormatInt(typed, 10), nil
	case json.Number:
		integer, err := typed.Int64()
		if err != nil {
			return "", fmt.Errorf("numeric offer values must be integers")
		}
		return strconv.FormatInt(integer, 10), nil
	default:
		return "", fmt.Errorf("unsupported offer value type %T", value)
	}
}
