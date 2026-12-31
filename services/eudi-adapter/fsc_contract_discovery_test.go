package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testConsumerPeerID     = "0000009961MINEZK0000"
	testProviderPeerID     = "0000009958MINBZK0000"
	testSourceOIN          = "99999999900000000200"
	gboMetadataServiceName = "gbo-metadata"
	gboWellKnownPath       = "/.well-known/gbo"
)

func TestFSCContractDiscoverySelectsNewestValidConsumerGrant(t *testing.T) {
	now := time.Now().UTC()
	payload := fscContractPayload(t, []map[string]any{
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, gboMetadataServiceName, "old-grant", now.Add(-time.Hour).Unix(), now),
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, gboMetadataServiceName, "new-grant", now.Unix(), now),
		fscConnectionContract("99999999900000000999", testProviderPeerID, gboMetadataServiceName, "other-consumer", now.Add(time.Minute).Unix(), now),
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", "data-grant", now.Unix(), now),
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/peers" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fscPeerPayload(t))
			return
		}
		if got := request.URL.Query().Get("grant_type"); got != "GRANT_TYPE_SERVICE_CONNECTION" {
			t.Errorf("grant_type = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer server.Close()

	snapshot, err := loadFSCContractSnapshot(context.Background(), server.Client(), server.URL, testConsumerPeerID, now)
	if err != nil {
		t.Fatalf("load contracts: %v", err)
	}
	metadata, ok := snapshot.service(testProviderPeerID, gboMetadataServiceName)
	if !ok || metadata.GrantHash != "new-grant" {
		t.Fatalf("metadata grant = %+v, exists=%v", metadata, ok)
	}
	if data, ok := snapshot.service(testProviderPeerID, "bri"); !ok || data.GrantHash != "data-grant" {
		t.Fatalf("data grant = %+v, exists=%v", data, ok)
	}
}

func TestFSCContractDiscoveryFollowsManagerPagination(t *testing.T) {
	now := time.Now().UTC()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/peers" {
			_, _ = w.Write(fscPeerPayload(t))
			return
		}
		if request.URL.Query().Get("cursor") == "next-page" {
			_, _ = w.Write(fscContractPagePayload(t, []map[string]any{
				fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", "data-grant", now.Unix(), now),
			}, ""))
			return
		}
		_, _ = w.Write(fscContractPagePayload(t, []map[string]any{
			fscConnectionContract(testConsumerPeerID, testProviderPeerID, gboMetadataServiceName, "metadata-grant", now.Unix(), now),
		}, "next-page"))
	}))
	defer server.Close()

	snapshot, err := loadFSCContractSnapshot(context.Background(), server.Client(), server.URL, testConsumerPeerID, now)
	if err != nil {
		t.Fatalf("load paginated contracts: %v", err)
	}
	if _, ok := snapshot.service(testProviderPeerID, "bri"); !ok {
		t.Fatal("data grant from second Manager page was not discovered")
	}
}

func TestFSCSourceReconcilerActivatesOnlyConfiguredSource(t *testing.T) {
	now := time.Now().UTC()
	managerPayload := fscContractPayload(t, []map[string]any{
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, gboMetadataServiceName, "metadata-grant", now.Unix(), now),
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", "data-grant", now.Unix(), now),
	})
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/peers" {
			_, _ = w.Write(fscPeerPayload(t))
			return
		}
		_, _ = w.Write(managerPayload)
	}))
	defer manager.Close()
	metadataPayload, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != gboWellKnownPath {
			t.Errorf("metadata path = %q", request.URL.Path)
		}
		if got := request.Header.Get("Fsc-Grant-Hash"); got != "metadata-grant" {
			t.Errorf("metadata grant hash = %q", got)
		}
		w.Header().Set("Content-Type", sourceMetadataMediaType)
		_, _ = w.Write(metadataPayload)
	}))
	defer source.Close()
	backend := &capturingActivationBackend{}
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		managerClient: manager.Client(), sourceClient: source.Client(),
		managerURL: manager.URL, consumerPeerID: testConsumerPeerID, outwayURL: source.URL,
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{fscSourceConfiguration("belastingdienst", gboMetadataServiceName)},
		store:   staticCertificateStore{}, backend: backend, statuses: statuses,
	}
	if err := reconciler.Reconcile(context.Background(), now); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if backend.validated == nil {
		t.Fatal("source was not activated")
	}
	registration := backend.validated.Registration
	if registration.SourceID != "belastingdienst" || registration.ProviderPeerID != testProviderPeerID || registration.SourceOIN != testSourceOIN || registration.Name != "Belastingdienst" || registration.MetadataEndpoint.GrantHash != "metadata-grant" || registration.DataAccess.ServiceReference != "bri" || registration.DataAccess.GrantHash != "data-grant" {
		t.Fatalf("derived registration = %+v", registration)
	}
	if statuses.last.State != sourceStateActive || statuses.last.SourceID != "belastingdienst" {
		t.Fatalf("status = %+v", statuses.last)
	}
}

func TestFSCSourceReconcilerIgnoresUnconfiguredMetadataContract(t *testing.T) {
	now := time.Now().UTC()
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/peers" {
			_, _ = w.Write(fscPeerPayload(t))
			return
		}
		_, _ = w.Write(fscContractPayload(t, []map[string]any{
			fscConnectionContract(testConsumerPeerID, testProviderPeerID, gboMetadataServiceName, "metadata-grant", now.Unix(), now),
		}))
	}))
	defer manager.Close()

	backend := &capturingActivationBackend{}
	reconciler := &sourceReconciler{
		managerClient: manager.Client(), sourceClient: http.DefaultClient,
		managerURL: manager.URL, consumerPeerID: testConsumerPeerID, outwayURL: "http://source.invalid",
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		store: staticCertificateStore{}, backend: backend, statuses: &capturingSourceStatusWriter{},
	}
	if err := reconciler.Reconcile(context.Background(), now); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if backend.validated != nil {
		t.Fatal("unconfigured FSC contract activated a source")
	}
}

func TestFSCSourceReconcilerChecksCertificatesBeforeNetwork(t *testing.T) {
	backend := &capturingActivationBackend{}
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		managerClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("FSC Manager was called before certificate preflight")
			return nil, nil
		})},
		sourceClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("source metadata was fetched before certificate preflight")
			return nil, nil
		})},
		managerURL: "https://manager.example", consumerPeerID: testConsumerPeerID, outwayURL: "http://outway.example",
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{fscSourceConfiguration("belastingdienst", gboMetadataServiceName)},
		store:   failingCertificateStore{err: os.ErrNotExist}, backend: backend, statuses: statuses,
	}
	err := reconciler.Reconcile(context.Background(), time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), sourceReasonCertificateSetNotFound) {
		t.Fatalf("reconcile error = %v", err)
	}
	if backend.validated != nil {
		t.Fatal("source with missing certificates was activated")
	}
	if statuses.last.State != sourceStateBlocked || statuses.last.Reason != sourceReasonCertificateSetNotFound {
		t.Fatalf("status = %+v", statuses.last)
	}
}

func TestFSCSourceReconcilerReportsMissingConfiguredMetadataContract(t *testing.T) {
	now := time.Now().UTC()
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fscContractPayload(t, nil))
	}))
	defer manager.Close()
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		managerClient: manager.Client(), sourceClient: http.DefaultClient,
		managerURL: manager.URL, consumerPeerID: testConsumerPeerID, outwayURL: "http://source.invalid",
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{fscSourceConfiguration("belastingdienst", gboMetadataServiceName)},
		store:   staticCertificateStore{}, backend: &capturingActivationBackend{}, statuses: statuses,
	}
	err := reconciler.Reconcile(context.Background(), now)
	if err == nil || !strings.Contains(err.Error(), sourceReasonMetadataContractMissing) {
		t.Fatalf("reconcile error = %v", err)
	}
	if statuses.last.State != sourceStateBlocked || statuses.last.Reason != sourceReasonMetadataContractMissing {
		t.Fatalf("status = %+v", statuses.last)
	}
}

func TestFSCSourceReconcilerSupportsSharedOINWithDistinctServicesAndCertificates(t *testing.T) {
	now := time.Now().UTC()
	managerPayload := fscContractPayload(t, []map[string]any{
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, "gbo-metadata-bd", "metadata-bd", now.Unix(), now),
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, "gbo-metadata-rvig", "metadata-rvig", now.Unix(), now),
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", "data-grant", now.Unix(), now),
	})
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(managerPayload)
	}))
	defer manager.Close()
	metadataPayload, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if got := request.Header.Get("Fsc-Grant-Hash"); got != "metadata-bd" && got != "metadata-rvig" {
			t.Errorf("metadata grant = %q", got)
		}
		w.Header().Set("Content-Type", sourceMetadataMediaType)
		_, _ = w.Write(metadataPayload)
	}))
	defer source.Close()
	backend := &capturingActivationBackend{}
	statuses := &capturingSourceStatusWriter{}
	store := &recordingCertificateStore{}
	reconciler := &sourceReconciler{
		managerClient: manager.Client(), sourceClient: source.Client(), managerURL: manager.URL,
		consumerPeerID: testConsumerPeerID, outwayURL: source.URL,
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{
			sharedOINSourceConfiguration("belastingdienst", "gbo-metadata-bd"),
			sharedOINSourceConfiguration("rvig", "gbo-metadata-rvig"),
		},
		store: store, backend: backend, statuses: statuses,
	}
	if err := reconciler.Reconcile(context.Background(), now); err != nil {
		t.Fatalf("reconcile shared OIN: %v", err)
	}
	if len(backend.activations) != 2 || backend.activations[0].Registration.SourceID == backend.activations[1].Registration.SourceID {
		t.Fatalf("activations = %+v", backend.activations)
	}
	if got := strings.Join(store.loaded, ","); got != "belastingdienst,rvig" {
		t.Fatalf("loaded certificate sets = %q", got)
	}
	for _, sourceID := range []string{"belastingdienst", "rvig"} {
		if statuses.bySource[sourceID].State != sourceStateActive {
			t.Errorf("status %s = %+v", sourceID, statuses.bySource[sourceID])
		}
	}
}

func TestFSCSourceReconcilerIsolatesCertificateFailureForSharedOIN(t *testing.T) {
	now := time.Now().UTC()
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fscContractPayload(t, []map[string]any{
			fscConnectionContract(testConsumerPeerID, testProviderPeerID, "gbo-metadata-bd", "metadata-bd", now.Unix(), now),
			fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", "data-grant", now.Unix(), now),
		}))
	}))
	defer manager.Close()
	metadataPayload, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", sourceMetadataMediaType)
		_, _ = w.Write(metadataPayload)
	}))
	defer source.Close()
	backend := &capturingActivationBackend{}
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		managerClient: manager.Client(), sourceClient: source.Client(), managerURL: manager.URL,
		consumerPeerID: testConsumerPeerID, outwayURL: source.URL,
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{
			sharedOINSourceConfiguration("belastingdienst", "gbo-metadata-bd"),
			sharedOINSourceConfiguration("rvig", "gbo-metadata-rvig"),
		},
		store: &recordingCertificateStore{missing: map[string]bool{"rvig": true}}, backend: backend, statuses: statuses,
	}
	err = reconciler.Reconcile(context.Background(), now)
	if err == nil || !strings.Contains(err.Error(), sourceReasonCertificateSetNotFound) {
		t.Fatalf("reconcile error = %v", err)
	}
	if len(backend.activations) != 1 || backend.activations[0].Registration.SourceID != "belastingdienst" {
		t.Fatalf("healthy activations = %+v", backend.activations)
	}
	if statuses.bySource["belastingdienst"].State != sourceStateActive || statuses.bySource["rvig"].Reason != sourceReasonCertificateSetNotFound {
		t.Fatalf("statuses = %+v", statuses.bySource)
	}
}

func TestSourceReconcilerActivatesUnsecuredHTTPSourceWithoutFSCManager(t *testing.T) {
	now := time.Now().UTC()
	raw, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	graphql := document["capabilities"].(map[string]any)["eudi"].(map[string]any)["attestations"].([]any)[0].(map[string]any)["graphql"].(map[string]any)
	delete(graphql, "service_reference")

	var source *httptest.Server
	source = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Fsc-Grant-Hash") != "" || request.Header.Get("Fsc-Transaction-Id") != "" {
			t.Fatalf("unsecured metadata request contains FSC headers: %v", request.Header)
		}
		graphql["endpoint"] = source.URL + "/graphql"
		w.Header().Set("Content-Type", sourceMetadataMediaType)
		_ = json.NewEncoder(w).Encode(document)
	}))
	defer source.Close()

	backend := &capturingActivationBackend{}
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		managerClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("unsecured-only reconciliation called the FSC Manager")
			return nil, nil
		})},
		sourceClient: source.Client(), managerURL: "https://manager.invalid", consumerPeerID: testConsumerPeerID,
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{unsecuredSourceConfiguration("demo", source.URL)},
		store:   staticCertificateStore{}, backend: backend, statuses: statuses,
	}
	if err := reconciler.Reconcile(context.Background(), now); err != nil {
		t.Fatalf("reconcile unsecured source: %v", err)
	}
	if backend.validated == nil || backend.validated.Registration.DataAccess.Transport != sourceTransportUnsecured {
		t.Fatalf("activation = %+v", backend.validated)
	}
	if statuses.last.State != sourceStateActive || statuses.last.TransportAuthenticated {
		t.Fatalf("status = %+v", statuses.last)
	}
}

func TestUnsecuredSourceFailureIsReportedAsUnauthenticated(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer source.Close()
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		sourceClient: source.Client(), schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{unsecuredSourceConfiguration("demo", source.URL)},
		store:   staticCertificateStore{}, backend: &capturingActivationBackend{}, statuses: statuses,
	}
	if err := reconciler.Reconcile(context.Background(), time.Now().UTC()); err == nil {
		t.Fatal("unavailable unsecured source reconciled successfully")
	}
	if statuses.last.TransportAuthenticated {
		t.Fatalf("status incorrectly authenticates unsecured transport: %+v", statuses.last)
	}
}

func TestReconcilerUsesETagAndRefreshesCandidateLifetime(t *testing.T) {
	now := time.Now().UTC()
	raw, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	graphql := document["capabilities"].(map[string]any)["eudi"].(map[string]any)["attestations"].([]any)[0].(map[string]any)["graphql"].(map[string]any)
	delete(graphql, "service_reference")
	requestCount := 0
	var source *httptest.Server
	source = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		requestCount++
		if requestCount == 2 {
			if got, want := request.Header.Get("If-None-Match"), `"metadata-v1"`; got != want {
				t.Errorf("If-None-Match = %q, want %q", got, want)
			}
			w.WriteHeader(http.StatusNotModified)
			return
		}
		graphql["endpoint"] = source.URL + "/graphql"
		w.Header().Set("Content-Type", sourceMetadataMediaType)
		w.Header().Set("ETag", `"metadata-v1"`)
		_ = json.NewEncoder(w).Encode(document)
	}))
	defer source.Close()
	backend := newMemoryActivationBackend()
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		sourceClient: source.Client(), schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{unsecuredSourceConfiguration("demo", source.URL)}, store: staticCertificateStore{}, backend: backend, statuses: statuses,
	}
	if err := reconciler.Reconcile(context.Background(), now); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	first, err := backend.CurrentCandidate("demo")
	if err != nil {
		t.Fatal(err)
	}
	if statuses.last.State != sourceStateRolloutRequired {
		t.Fatalf("initial status = %+v", statuses.last)
	}
	if err := reconciler.Reconcile(context.Background(), now.Add(10*time.Minute)); err != nil {
		t.Fatalf("conditional reconcile: %v", err)
	}
	second, err := backend.CurrentCandidate("demo")
	if err != nil {
		t.Fatal(err)
	}
	if !second.FreshUntil.After(first.FreshUntil) {
		t.Fatalf("fresh lifetime did not advance: first=%s second=%s", first.FreshUntil, second.FreshUntil)
	}
	if requestCount != 2 {
		t.Fatalf("metadata requests = %d, want 2", requestCount)
	}
}

func TestFSCNotModifiedRefreshesResolvedGrantHashes(t *testing.T) {
	now := time.Now().UTC()
	metadataPayload, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	contractVersion := 1
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fscContractPayload(t, []map[string]any{
			fscConnectionContract(testConsumerPeerID, testProviderPeerID, gboMetadataServiceName, fmt.Sprintf("metadata-grant-v%d", contractVersion), now.Unix()+int64(contractVersion), now),
			fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", fmt.Sprintf("data-grant-v%d", contractVersion), now.Unix()+int64(contractVersion), now),
		}))
	}))
	defer manager.Close()
	requestCount := 0
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		requestCount++
		if got, want := request.Header.Get("Fsc-Grant-Hash"), fmt.Sprintf("metadata-grant-v%d", contractVersion); got != want {
			t.Errorf("metadata grant = %q, want %q", got, want)
		}
		if requestCount == 2 {
			if got, want := request.Header.Get("If-None-Match"), `"metadata-v1"`; got != want {
				t.Errorf("If-None-Match = %q, want %q", got, want)
			}
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", sourceMetadataMediaType)
		w.Header().Set("ETag", `"metadata-v1"`)
		_, _ = w.Write(metadataPayload)
	}))
	defer source.Close()

	backend := newMemoryActivationBackend()
	reconciler := &sourceReconciler{
		managerClient: manager.Client(), sourceClient: source.Client(), managerURL: manager.URL,
		consumerPeerID: testConsumerPeerID, outwayURL: source.URL,
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{fscSourceConfiguration("belastingdienst", gboMetadataServiceName)},
		store:   staticCertificateStore{}, backend: backend, statuses: &capturingSourceStatusWriter{},
	}
	if err := reconciler.Reconcile(context.Background(), now); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	initial, err := backend.CurrentCandidate("belastingdienst")
	if err != nil {
		t.Fatal(err)
	}
	backend.setActive(initial)

	contractVersion = 2
	if err := reconciler.Reconcile(context.Background(), now.Add(10*time.Minute)); err != nil {
		t.Fatalf("conditional reconcile: %v", err)
	}
	for label, load := range map[string]func(string) (*sourceActivation, error){
		"candidate": backend.CurrentCandidate,
		"active":    backend.activeCandidate,
	} {
		activation, err := load("belastingdienst")
		if err != nil {
			t.Fatalf("load %s activation: %v", label, err)
		}
		if got, want := activation.Source.MetadataEndpoint.GrantHash, "metadata-grant-v2"; got != want {
			t.Errorf("%s metadata grant = %q, want %q", label, got, want)
		}
		if got, want := activation.Source.DataAccess.GrantHash, "data-grant-v2"; got != want {
			t.Errorf("%s data grant = %q, want %q", label, got, want)
		}
	}
}

func TestNotModifiedRefreshFailureUsesExistingStaleGrace(t *testing.T) {
	now := time.Now().UTC()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if got, want := request.Header.Get("If-None-Match"), `"metadata-v1"`; got != want {
			t.Errorf("If-None-Match = %q, want %q", got, want)
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	defer source.Close()
	backend := &candidateActivationBackend{
		candidate: &sourceActivation{
			SchemaVersion: "1.0", MetadataVersion: "1.0", MetadataETag: `"metadata-v1"`,
			StaleUntil: now.Add(time.Hour), Source: sourceRegistration{SourceID: "demo", SourceOIN: testSourceOIN},
		},
		refreshErr: errors.New("refresh failed"),
	}
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		sourceClient: source.Client(), schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{unsecuredSourceConfiguration("demo", source.URL)},
		store:   staticCertificateStore{}, backend: backend, statuses: statuses,
	}
	if err := reconciler.Reconcile(context.Background(), now); err == nil {
		t.Fatal("refresh failure reconciled successfully")
	}
	if statuses.last.State != sourceStateStale || statuses.last.Reason != sourceReasonMetadataInvalid {
		t.Fatalf("status = %+v, want stale metadata-invalid status", statuses.last)
	}
}

func TestReconcilerKeepsLastCandidateDuringStaleGrace(t *testing.T) {
	now := time.Now().UTC()
	raw, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	graphql := document["capabilities"].(map[string]any)["eudi"].(map[string]any)["attestations"].([]any)[0].(map[string]any)["graphql"].(map[string]any)
	delete(graphql, "service_reference")
	available := true
	var source *httptest.Server
	source = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !available {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		graphql["endpoint"] = source.URL + "/graphql"
		w.Header().Set("Content-Type", sourceMetadataMediaType)
		_ = json.NewEncoder(w).Encode(document)
	}))
	defer source.Close()
	backend := newMemoryActivationBackend()
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		sourceClient: source.Client(), schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		sources: []sourceConfiguration{unsecuredSourceConfiguration("demo", source.URL)}, store: staticCertificateStore{}, backend: backend, statuses: statuses,
	}
	if err := reconciler.Reconcile(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	before, err := backend.CurrentCandidate("demo")
	if err != nil {
		t.Fatal(err)
	}
	available = false
	if err := reconciler.Reconcile(context.Background(), now.Add(20*time.Minute)); err == nil {
		t.Fatal("unavailable source did not report a reconciliation error")
	}
	after, err := backend.CurrentCandidate("demo")
	if err != nil {
		t.Fatal(err)
	}
	if statuses.last.State != sourceStateStale || after.MetadataPayloadDigest != before.MetadataPayloadDigest {
		t.Fatalf("status=%+v before=%+v after=%+v", statuses.last, before, after)
	}
}

// Metadata over FSC counts as authenticated, so it must come over FSC. A
// redirect is a failed refresh: the last valid version stays in use while it
// is within its grace.
func TestAMetadataRedirectOverFSCIsAFailedRefresh(t *testing.T) {
	metadataPayload, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	serveMetadata := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", sourceMetadataMediaType)
		_, _ = w.Write(metadataPayload)
	}
	for _, redirect := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		for _, tc := range []struct {
			name      string
			previous  bool
			wantState string
		}{
			{"with a previous version", true, sourceStateStale},
			{"without a previous version", false, sourceStateBlocked},
		} {
			t.Run(fmt.Sprintf("%d %s", redirect, tc.name), func(t *testing.T) {
				now := time.Now().UTC()
				manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(fscContractPayload(t, []map[string]any{
						fscConnectionContract(testConsumerPeerID, testProviderPeerID, gboMetadataServiceName, "metadata-grant", now.Unix(), now),
						fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", "data-grant", now.Unix(), now),
					}))
				}))
				defer manager.Close()
				var reached, redirecting atomic.Bool
				elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					reached.Store(true)
					serveMetadata(w)
				}))
				defer elsewhere.Close()
				outway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if redirecting.Load() {
						http.Redirect(w, r, elsewhere.URL, redirect)
						return
					}
					serveMetadata(w)
				}))
				defer outway.Close()
				backend, statuses := newMemoryActivationBackend(), &capturingSourceStatusWriter{}
				reconciler := &sourceReconciler{
					managerClient: manager.Client(), sourceClient: outway.Client(), managerURL: manager.URL,
					consumerPeerID: testConsumerPeerID, outwayURL: outway.URL,
					schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
					sources: []sourceConfiguration{fscSourceConfiguration("belastingdienst", gboMetadataServiceName)},
					store:   staticCertificateStore{}, backend: backend, statuses: statuses,
				}
				if tc.previous {
					if err := reconciler.Reconcile(context.Background(), now); err != nil {
						t.Fatalf("first reconcile: %v", err)
					}
				}
				redirecting.Store(true)
				if err := reconciler.Reconcile(context.Background(), now.Add(20*time.Minute)); err == nil {
					t.Error("a redirect reconciled successfully")
				}
				if reached.Load() {
					t.Error("the adapter followed the redirect")
				}
				if statuses.last.State != tc.wantState || statuses.last.Reason != sourceReasonMetadataFetchFailed {
					t.Errorf("status = %s (%s), want %s (%s)", statuses.last.State, statuses.last.Reason, tc.wantState, sourceReasonMetadataFetchFailed)
				}
				if _, err := backend.CurrentCandidate("belastingdienst"); (err == nil) != tc.previous {
					t.Errorf("a version is in use = %v, want %v (%v)", err == nil, tc.previous, err)
				}
			})
		}
	}
}

func TestFSCManagerFailureKeepsCandidateDuringStaleGrace(t *testing.T) {
	now := time.Now().UTC()
	backend := &candidateActivationBackend{candidate: &sourceActivation{
		SchemaVersion: "1.0", MetadataVersion: "1.0", StaleUntil: now.Add(time.Hour),
		Source: sourceRegistration{SourceID: "belastingdienst", ProviderPeerID: testProviderPeerID, SourceOIN: testSourceOIN},
	}}
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		managerClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("manager unavailable")
		})},
		sourceClient: http.DefaultClient, managerURL: "https://manager.example", consumerPeerID: testConsumerPeerID,
		sources: []sourceConfiguration{sharedOINSourceConfiguration("belastingdienst", "gbo-metadata-bd")},
		store:   staticCertificateStore{}, backend: backend, statuses: statuses,
	}

	if err := reconciler.Reconcile(context.Background(), now); err == nil {
		t.Fatal("manager outage reconciled successfully")
	}
	if statuses.last.State != sourceStateStale {
		t.Fatalf("status = %+v, want stale candidate", statuses.last)
	}
}

func sharedOINSourceConfiguration(sourceID, metadataService string) sourceConfiguration {
	return fscSourceConfiguration(sourceID, metadataService)
}

func fscSourceConfiguration(sourceID, metadataService string) sourceConfiguration {
	return sourceConfiguration{
		SourceID: sourceID,
		MetadataEndpoint: configuredSourceMetadataEndpoint{
			Transport: sourceTransportFSC, ProviderPeerID: testProviderPeerID, ServiceReference: metadataService,
		},
	}
}

func unsecuredSourceConfiguration(sourceID, endpoint string) sourceConfiguration {
	return sourceConfiguration{
		SourceID:         sourceID,
		MetadataEndpoint: configuredSourceMetadataEndpoint{Transport: sourceTransportUnsecured, Endpoint: endpoint},
	}
}

type staticCertificateStore struct{}

func (staticCertificateStore) Load(registration sourceRegistration) (certificateArtifacts, error) {
	name := registration.SourceID
	switch name {
	case "belastingdienst":
		name = "Belastingdienst"
	case "demo":
		name = "Demo"
	}
	return certificateArtifacts{sourceOIN: testSourceOIN, sourceName: name}, nil
}

type failingCertificateStore struct{ err error }

func (s failingCertificateStore) Load(sourceRegistration) (certificateArtifacts, error) {
	return certificateArtifacts{}, s.err
}

type capturingActivationBackend struct {
	validated   *validatedSourceRegistration
	activations []*validatedSourceRegistration
}

type candidateActivationBackend struct {
	candidate  *sourceActivation
	refreshErr error
}

func (b *candidateActivationBackend) Activate(*validatedSourceRegistration, certificateArtifacts) (*sourceActivation, error) {
	return b.candidate, nil
}

func (b *candidateActivationBackend) CurrentCandidate(string) (*sourceActivation, error) {
	return b.candidate, nil
}

func (b *candidateActivationBackend) RefreshCandidate(_ string, source sourceRegistration, metadataURL string, certificates certificateArtifacts, authentication transportAuthentication, _ time.Time) (*sourceActivation, error) {
	if b.refreshErr != nil {
		return nil, b.refreshErr
	}
	b.candidate.Source = source
	b.candidate.MetadataURL = metadataURL
	b.candidate.Certificates = certificates
	b.candidate.TransportAuthenticated = authentication.metadata
	b.candidate.DataTransportAuthenticated = authentication.data
	return b.candidate, nil
}

func (*candidateActivationBackend) RolloutRequired(*sourceActivation) (bool, error) {
	return false, nil
}

type capturingSourceStatusWriter struct {
	last     sourceReconcileStatus
	bySource map[string]sourceReconcileStatus
}

func (w *capturingSourceStatusWriter) Write(status sourceReconcileStatus) error {
	w.last = status
	if w.bySource == nil {
		w.bySource = make(map[string]sourceReconcileStatus)
	}
	w.bySource[status.SourceID] = status
	return nil
}

type recordingCertificateStore struct {
	missing map[string]bool
	loaded  []string
}

func (s *recordingCertificateStore) Load(registration sourceRegistration) (certificateArtifacts, error) {
	s.loaded = append(s.loaded, registration.SourceID)
	if s.missing[registration.SourceID] {
		return certificateArtifacts{}, os.ErrNotExist
	}
	return certificateArtifacts{sourceOIN: testSourceOIN, sourceName: registration.SourceID}, nil
}

func (b *capturingActivationBackend) Activate(validated *validatedSourceRegistration, _ certificateArtifacts) (*sourceActivation, error) {
	b.validated = validated
	b.activations = append(b.activations, validated)
	return &sourceActivation{MetadataVersion: validated.Document.Version}, nil
}

func fscContractPayload(t *testing.T, contracts []map[string]any) []byte {
	return fscContractPagePayload(t, contracts, "")
}

func fscPeerPayload(t *testing.T) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"peers": []map[string]any{{"id": testProviderPeerID, "name": "Belastingdienst"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func fscContractPagePayload(t *testing.T, contracts []map[string]any, nextCursor string) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"contracts": contracts, "pagination": map[string]any{"next_cursor": nextCursor}, "test_unknown_field": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func fscConnectionContract(consumerPeerID, providerPeerID, serviceName, grantHash string, createdAt int64, now time.Time) map[string]any {
	return map[string]any{
		"state": "CONTRACT_STATE_VALID",
		"content": map[string]any{
			"created_at": createdAt,
			"validity":   map[string]any{"not_before": now.Add(-time.Hour).Unix(), "not_after": now.Add(time.Hour).Unix()},
			"grants": []any{map[string]any{
				"type": "GRANT_TYPE_SERVICE_CONNECTION", "hash": grantHash,
				"outway":  map[string]any{"peer_id": consumerPeerID},
				"service": map[string]any{"peer_id": providerPeerID, "name": serviceName},
			}},
		},
	}
}

var _ certificateStore = staticCertificateStore{}
var _ certificateStore = failingCertificateStore{}
var _ certificateStore = (*recordingCertificateStore)(nil)
var _ activationBackend = (*capturingActivationBackend)(nil)
var _ activationLifecycleBackend = (*candidateActivationBackend)(nil)
var _ sourceStatusWriter = (*capturingSourceStatusWriter)(nil)

func fileSourceConfiguration(sourceID, documentPath string) sourceConfiguration {
	return sourceConfiguration{
		SourceID:         sourceID,
		MetadataEndpoint: configuredSourceMetadataEndpoint{Transport: sourceTransportFile, Path: documentPath},
		DataAccess:       &configuredSourceDataAccess{Transport: sourceTransportFSC, ProviderPeerID: testProviderPeerID},
	}
}

// The combination this whole split exists for: GBO holds the document because
// the source publishes none, while the data call it describes stays pinned to
// an FSC contract.
func TestFileMetadataSourceActivatesWithFSCDataContract(t *testing.T) {
	now := time.Now().UTC()
	managerPayload := fscContractPayload(t, []map[string]any{
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", "data-grant", now.Unix(), now),
	})
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/peers" {
			_, _ = w.Write(fscPeerPayload(t))
			return
		}
		_, _ = w.Write(managerPayload)
	}))
	defer manager.Close()
	metadataPayload, err := os.ReadFile("../graphql-server/config/gbo-source-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	metadataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(metadataDir, "belastingdienst"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(metadataDir, "belastingdienst", "gbo.json"), metadataPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	backend := &capturingActivationBackend{}
	statuses := &capturingSourceStatusWriter{}
	reconciler := &sourceReconciler{
		managerClient: manager.Client(), sourceClient: http.DefaultClient,
		managerURL: manager.URL, consumerPeerID: testConsumerPeerID, outwayURL: "http://outway.example",
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		metadataDir: metadataDir,
		sources:     []sourceConfiguration{fileSourceConfiguration("belastingdienst", "belastingdienst/gbo.json")},
		store:       staticCertificateStore{}, backend: backend, statuses: statuses,
	}

	if err := reconciler.Reconcile(context.Background(), now); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if backend.validated == nil {
		t.Fatal("source was not activated")
	}
	registration := backend.validated.Registration
	if registration.MetadataEndpoint.Transport != sourceTransportFile || registration.MetadataEndpoint.Path != "belastingdienst/gbo.json" {
		t.Fatalf("metadata endpoint = %+v", registration.MetadataEndpoint)
	}
	if registration.MetadataEndpoint.GrantHash != "" || registration.MetadataEndpoint.Endpoint != "" {
		t.Fatalf("file metadata endpoint carries transport state: %+v", registration.MetadataEndpoint)
	}
	if registration.ProviderPeerID != testProviderPeerID || registration.DataAccess.Transport != sourceTransportFSC ||
		registration.DataAccess.ServiceReference != "bri" || registration.DataAccess.GrantHash != "data-grant" {
		t.Fatalf("data access = %+v peer = %q", registration.DataAccess, registration.ProviderPeerID)
	}
	if backend.validated.MetadataURL != "file:belastingdienst/gbo.json" {
		t.Fatalf("recorded metadata provenance = %q", backend.validated.MetadataURL)
	}
	if statuses.last.State != sourceStateActive || statuses.last.TransportAuthenticated || !statuses.last.DataTransportAuthenticated {
		t.Fatalf("status = %+v", statuses.last)
	}
}

// A missing document must say why it is missing rather than quietly leaving
// the source out of the next release.
func TestMissingMetadataFileBlocksTheSource(t *testing.T) {
	now := time.Now().UTC()
	managerPayload := fscContractPayload(t, []map[string]any{
		fscConnectionContract(testConsumerPeerID, testProviderPeerID, "bri", "data-grant", now.Unix(), now),
	})
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/peers" {
			_, _ = w.Write(fscPeerPayload(t))
			return
		}
		_, _ = w.Write(managerPayload)
	}))
	defer manager.Close()
	statuses := &capturingSourceStatusWriter{bySource: map[string]sourceReconcileStatus{}}
	reconciler := &sourceReconciler{
		managerClient: manager.Client(), sourceClient: http.DefaultClient,
		managerURL: manager.URL, consumerPeerID: testConsumerPeerID, outwayURL: "http://outway.example",
		schemaPath: "../../schemas/gbo-source-metadata-v1.schema.json", publicBaseURL: "https://issuer.example",
		metadataDir: t.TempDir(),
		sources:     []sourceConfiguration{fileSourceConfiguration("belastingdienst", "belastingdienst/gbo.json")},
		store:       staticCertificateStore{}, backend: &capturingActivationBackend{}, statuses: statuses,
	}

	if err := reconciler.Reconcile(context.Background(), now); err == nil {
		t.Fatal("missing source document reconciled successfully")
	}
	if statuses.last.State != sourceStateBlocked || statuses.last.Reason != sourceReasonMetadataFetchFailed {
		t.Fatalf("status = %+v", statuses.last)
	}
}
