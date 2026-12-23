package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	onboardingcore "gbo-demo/source-registry/onboarding"
	"gbo-demo/source-registry/postgresregistry"
)

type reconcileOptions struct {
	managerURL         string
	managerCAPath      string
	managerCertPath    string
	managerKeyPath     string
	consumerPeerID     string
	outwayURL          string
	schemaPath         string
	publicBaseURL      string
	storageBackend     string
	certificateStore   string
	secretsDir         string
	readerPublicURL    string
	sourcesDir         string
	metadataDir        string
	databaseURL        string
	databaseSchema     string
	databaseReaderRole string
	migrate            bool
	autoPromote        bool
	once               bool
	watch              bool
	interval           time.Duration
}

type reconcileDependencies struct {
	sourceClient     *http.Client
	now              func() time.Time
	newManagerClient func(string, string, string) (*http.Client, error)
	stdout           io.Writer
	stderr           io.Writer
}

func defaultReconcileDependencies() reconcileDependencies {
	return reconcileDependencies{
		sourceClient:     &http.Client{Timeout: 15 * time.Second},
		now:              time.Now,
		newManagerClient: newFSCManagerHTTPClient,
		stdout:           os.Stdout,
		stderr:           os.Stderr,
	}
}

func runReconcileCommand(ctx context.Context, arguments []string, dependencies reconcileDependencies) (bool, error) {
	if len(arguments) == 0 || arguments[0] != "reconcile-sources" {
		return false, nil
	}
	options, err := parseReconcileOptions(arguments[1:], dependencies.stderr)
	if err != nil {
		return true, err
	}
	onboarding := onboardingOptions{
		certificateStoreName: options.certificateStore,
		secretsDir:           options.secretsDir,
		readerPublicURL:      options.readerPublicURL,
	}
	store, err := configuredCertificateStore(onboarding)
	if err != nil {
		return true, err
	}
	var backend activationBackend
	var statuses sourceStatusWriter
	var registry onboardingcore.SourceRegistry
	if options.certificateStore != "public-filesystem" {
		return true, fmt.Errorf("registry-backed reconciliation requires --certificate-store=public-filesystem")
	}
	postgresStore, err := postgresregistry.Open(ctx, postgresregistry.Options{DatabaseURL: options.databaseURL, Schema: options.databaseSchema})
	if err != nil {
		return true, err
	}
	defer postgresStore.Close()
	registry = postgresStore
	if options.migrate {
		if err := postgresStore.Migrate(ctx); err != nil {
			return true, err
		}
		if options.databaseReaderRole != "" {
			if err := postgresStore.GrantReadOnly(ctx, options.databaseReaderRole); err != nil {
				return true, err
			}
		}
	}
	registryBackend := newRegistryActivationBackend(ctx, registry)
	backend = registryBackend
	statuses = registryStatusWriter{ctx: ctx, registry: registry}
	var managerClient *http.Client
	reconcile := func() error {
		sources, err := loadSourceConfigurations(options.sourcesDir)
		if err != nil {
			return err
		}
		if sourcesNeedFSCContracts(sources) && managerClient == nil {
			for name, value := range map[string]string{
				"--manager-url": options.managerURL, "--manager-ca": options.managerCAPath,
				"--manager-cert": options.managerCertPath, "--manager-key": options.managerKeyPath,
			} {
				if strings.TrimSpace(value) == "" {
					return fmt.Errorf("%s is required for configured FSC sources", name)
				}
			}
			managerClient, err = dependencies.newManagerClient(options.managerCAPath, options.managerCertPath, options.managerKeyPath)
			if err != nil {
				return err
			}
		}
		reconciler := &sourceReconciler{
			managerClient: managerClient, sourceClient: dependencies.sourceClient,
			managerURL: options.managerURL, consumerPeerID: options.consumerPeerID, outwayURL: options.outwayURL,
			schemaPath: options.schemaPath, publicBaseURL: options.publicBaseURL,
			metadataDir: options.metadataDir,
			sources:     sources, store: store, backend: backend,
			statuses: statuses,
		}
		now := dependencies.now()
		report, err := reconciler.ReconcileReport(ctx, now)
		if err != nil {
			return err
		}
		var promote func([]onboardingcore.UsableSource) error
		if options.autoPromote {
			promote = func(usable []onboardingcore.UsableSource) error {
				sourceIDs := make([]string, len(usable))
				for index, source := range usable {
					sourceIDs[index] = source.SourceID
				}
				if err := registryBackend.RequireLoadableCandidates(sourceIDs); err != nil {
					return err
				}
				promotion, err := onboardingcore.PromoteUsableSources(ctx, registry, usable, now)
				if err != nil {
					return err
				}
				if promotion.Activated {
					_, _ = fmt.Fprintf(dependencies.stdout, "source release %s is active\n", promotion.Release.ID)
				} else {
					_, _ = fmt.Fprintf(dependencies.stdout, "source release %s is not active; the release an operator rolled back to stays active\n", promotion.Release.ID)
				}
				return nil
			}
		}
		if err := finishReconcile(report, promote); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(dependencies.stdout, "source reconciliation completed")
		return nil
	}
	if !options.watch {
		return true, reconcile()
	}
	if err := reconcile(); err != nil {
		slog.Error("initial source reconciliation failed", "err", err.Error())
	}
	ticker := time.NewTicker(options.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return true, nil
		case <-ticker.C:
			if err := reconcile(); err != nil {
				slog.Error("source reconciliation failed", "err", err.Error())
			}
		}
	}
}

// finishReconcile promotes the usable sources of a run before it reports the
// sources that failed, so one failing source does not hold back a release for
// the others. The run still fails and names every failing source.
func finishReconcile(report onboardingcore.Report, promote func([]onboardingcore.UsableSource) error) error {
	runErr := report.Err()
	if promote != nil {
		if err := promote(report.Usable()); err != nil {
			return errors.Join(runErr, fmt.Errorf("promote source release: %w", err))
		}
	}
	return runErr
}

func parseReconcileOptions(arguments []string, errorOutput io.Writer) (reconcileOptions, error) {
	set := flag.NewFlagSet("reconcile-sources", flag.ContinueOnError)
	set.SetOutput(errorOutput)
	options := reconcileOptions{}
	set.StringVar(&options.managerURL, "manager-url", os.Getenv("FSC_MANAGER_URL"), "FSC consumer Manager internal base URL")
	set.StringVar(&options.managerCAPath, "manager-ca", os.Getenv("FSC_MANAGER_CA_FILE"), "FSC Manager TLS CA file")
	set.StringVar(&options.managerCertPath, "manager-cert", os.Getenv("FSC_MANAGER_CERT_FILE"), "FSC Manager mTLS client certificate")
	set.StringVar(&options.managerKeyPath, "manager-key", os.Getenv("FSC_MANAGER_KEY_FILE"), "FSC Manager mTLS client key")
	set.StringVar(&options.consumerPeerID, "consumer-peer-id", os.Getenv("FSC_CONSUMER_PEER_ID"), "20-character ID of the FSC consumer peer")
	set.StringVar(&options.outwayURL, "outway-url", getEnv("FSC_OUTWAY_URL", "http://localhost:8087"), "FSC Outway base URL")
	set.StringVar(&options.schemaPath, "schema", "schemas/gbo-source-metadata-v1.schema.json", "source metadata JSON Schema")
	set.StringVar(&options.publicBaseURL, "type-metadata-base-url", "", "public Type Metadata base URL")
	set.StringVar(&options.storageBackend, "storage-backend", getEnv("ONBOARDING_STORAGE_BACKEND", "postgres"), "onboarding state backend (must be postgres)")
	set.StringVar(&options.certificateStore, "certificate-store", getEnv("ONBOARDING_CERTIFICATE_STORE", "public-filesystem"), "public certificate store")
	set.StringVar(&options.secretsDir, "secrets-dir", ".local/secrets", "filesystem secret directory")
	set.StringVar(&options.readerPublicURL, "reader-public-url", os.Getenv("EUDI_PUBLIC_URL"), "URL whose host the reader certificate DNS SAN carries; empty derives one from the OIN")
	set.StringVar(&options.sourcesDir, "sources-dir", getEnv("SOURCE_CONFIGURATIONS_PATH", "sources/configured"), "directory containing manually managed source configurations")
	set.StringVar(&options.metadataDir, "metadata-dir", os.Getenv("SOURCE_METADATA_PATH"), "directory containing operator-managed source documents for file transport")
	set.StringVar(&options.databaseURL, "database-url", os.Getenv("SOURCE_REGISTRY_DATABASE_URL"), "PostgreSQL Source Registry connection URL")
	set.StringVar(&options.databaseSchema, "database-schema", getEnv("SOURCE_REGISTRY_SCHEMA", "source_registry"), "PostgreSQL Source Registry schema")
	set.StringVar(&options.databaseReaderRole, "database-reader-role", os.Getenv("SOURCE_REGISTRY_READER_ROLE"), "runtime PostgreSQL role that receives read-only release access when migrations run")
	set.BoolVar(&options.migrate, "migrate", false, "apply Source Registry migrations under an advisory lock before reconciliation")
	set.BoolVar(&options.autoPromote, "auto-promote", false, "atomically promote the complete valid source set after reconciliation")
	set.BoolVar(&options.once, "once", false, "run one reconciliation and exit")
	set.BoolVar(&options.watch, "watch", false, "reconcile at startup and continuously watch for source and metadata changes")
	set.DurationVar(&options.interval, "interval", 30*time.Second, "poll interval in watch mode")
	if err := set.Parse(arguments); err != nil {
		return reconcileOptions{}, err
	}
	if set.NArg() != 0 {
		return reconcileOptions{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(set.Args(), " "))
	}
	for name, value := range map[string]string{
		"--consumer-peer-id": options.consumerPeerID,
		"--schema":           options.schemaPath, "--type-metadata-base-url": options.publicBaseURL,
		"--sources-dir": options.sourcesDir,
	} {
		if strings.TrimSpace(value) == "" {
			return reconcileOptions{}, fmt.Errorf("%s is required", name)
		}
	}
	if !peerIDPattern.MatchString(options.consumerPeerID) {
		return reconcileOptions{}, fmt.Errorf("--consumer-peer-id must contain exactly 20 alphanumeric characters")
	}
	if options.interval <= 0 {
		return reconcileOptions{}, fmt.Errorf("--interval must be positive")
	}
	if options.once == options.watch {
		return reconcileOptions{}, fmt.Errorf("exactly one of --once or --watch is required")
	}
	if options.storageBackend != "postgres" {
		return reconcileOptions{}, fmt.Errorf("--storage-backend must be postgres; filesystem onboarding state is no longer supported")
	}
	if strings.TrimSpace(options.databaseURL) == "" {
		return reconcileOptions{}, fmt.Errorf("--database-url is required for PostgreSQL onboarding storage")
	}
	if options.databaseReaderRole != "" && !options.migrate {
		return reconcileOptions{}, fmt.Errorf("--database-reader-role requires --migrate")
	}
	return options, nil
}
