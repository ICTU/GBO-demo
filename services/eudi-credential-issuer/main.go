// Command eudi-credential-issuer is a credential issuer for EUDI wallets
// (OpenID4VCI 1.0, HAIP 1.0). See README.md.
//
// Usage:
//
//	eudi-credential-issuer [serve]   run the issuer
//	eudi-credential-issuer migrate   apply database migrations and exit
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/config"
	"gbo-demo/eudi-credential-issuer/internal/democontrol"
	"gbo-demo/eudi-credential-issuer/internal/httpapi"
	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/login"
	"gbo-demo/eudi-credential-issuer/internal/memstore"
	"gbo-demo/eudi-credential-issuer/internal/postgres"
	"gbo-demo/eudi-credential-issuer/internal/source"
	"gbo-demo/eudi-credential-issuer/internal/testlogin"
	"gbo-demo/eudi-credential-issuer/internal/testloginhttp"
	"gbo-demo/eudi-credential-issuer/internal/testpersons"
	"gbo-demo/eudi-credential-issuer/internal/walletstatus"
	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/statuslist"
)

const defaultSchema = "eudi_credential_issuer"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "eudi-credential-issuer")
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch cmd {
	case "serve":
		err = serve(ctx, log)
	case "migrate":
		err = migrate(ctx)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		log.Error("exit", "error", err)
		os.Exit(1)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func migrate(ctx context.Context) error {
	store, err := postgres.Open(ctx, os.Getenv("ISSUER_DATABASE_URL"), env("ISSUER_DATABASE_SCHEMA", defaultSchema))
	if err != nil {
		return err
	}
	defer store.Close()
	return store.Migrate(ctx)
}

// store is what the issuer needs from its state store.
type store interface {
	issuance.Sessions
	issuance.OneTime
	issuance.StatusLists
	issuance.WalletChecks
}

func serve(ctx context.Context, log *slog.Logger) error {
	loaded, err := config.Load(os.Getenv("ISSUER_CONFIG_FILE"), os.Getenv("ISSUER_PUBLIC_URL"))
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	cfg := loaded.Issuer
	var st store
	var pgStore *postgres.Store
	if os.Getenv("ISSUER_STORE") == "memory" {
		// Demo shortcut for a local run: state is lost on restart and not
		// shared between replicas.
		log.Warn("using the in-memory store")
		st = memstore.New()
	} else {
		pg, err := postgres.Open(ctx, os.Getenv("ISSUER_DATABASE_URL"), env("ISSUER_DATABASE_SCHEMA", defaultSchema))
		if err != nil {
			return err
		}
		defer pg.Close()
		pgStore = pg
		st = pg
	}
	src := &source.Client{HTTP: &http.Client{Timeout: 10 * time.Second}, Endpoints: loaded.SourceEndpoints, Clients: map[string]*http.Client{}}
	for id, roots := range loaded.SourceRoots {
		src.Clients[id] = source.WithRoots(src.HTTP, roots)
	}
	statusTransport, err := login.NewURLMap(os.Getenv("ISSUER_STATUS_URL_MAP"), http.DefaultTransport)
	if err != nil {
		return fmt.Errorf("ISSUER_STATUS_URL_MAP: %w", err)
	}
	cfg.FetchPIDStatus = pidStatusFetcher(&http.Client{Timeout: 10 * time.Second, Transport: statusTransport})
	if err := configureLogin(&cfg, log); err != nil {
		return fmt.Errorf("login: %w", err)
	}
	selectors := configureTestPersonLogins(&cfg, loaded.TestPersonLogins, st, time.Now)
	// Demo shortcut: the developer portal changes the batch settings at
	// runtime, in memory, and shows the events of the wallet sessions. A
	// real deployment keeps the configured settings, records no timeline
	// and leaves democontrol out.
	overrides := democontrol.NewOverrides(cfg, issuance.ConfiguredSettings(cfg))
	cfg.Settings, cfg.TimerClock = overrides, overrides
	if pgStore != nil {
		go purge(ctx, log, pgStore, cfg.TokenTTL)
	}
	var timelineStore democontrol.EventStore = &democontrol.MemoryEvents{}
	if os.Getenv("ISSUER_STORE") != "memory" {
		pe, err := democontrol.OpenPostgresEvents(ctx, os.Getenv("ISSUER_DATABASE_URL"), env("ISSUER_DEMO_DATABASE_SCHEMA", defaultSchema+"_demo"))
		if err != nil {
			return fmt.Errorf("timeline: %w", err)
		}
		defer pe.Close()
		timelineStore = pe
	}
	timeline := democontrol.NewEventLog(timelineStore, time.Now, log)
	cfg.Events = timeline
	// The wallet provider's status of the Wallet Instance and the key
	// storage, checked at issuance and, for a PID, again every interval.
	// Demo shortcut: the developer portal can mark an entry as revoked.
	walletStatus := democontrol.NewWalletStatusOverrides(&walletstatus.Checker{
		Fetch: walletstatus.HTTPFetcher(&http.Client{Timeout: 10 * time.Second}), Now: time.Now})
	cfg.WalletStatus, cfg.WalletChecks = walletStatus, st
	if v := os.Getenv("ISSUER_WALLET_STATUS_INTERVAL"); v != "" {
		if cfg.WalletStatusInterval, err = time.ParseDuration(v); err != nil || cfg.WalletStatusInterval <= 0 {
			return fmt.Errorf("ISSUER_WALLET_STATUS_INTERVAL: %q is not a positive duration", v)
		}
	}
	svc, err := issuance.New(cfg, src, st, st, st, time.Now)
	if err != nil {
		return err
	}
	go checkWallets(ctx, log, svc)

	mux := http.NewServeMux()
	mux.Handle("/", httpapi.Public(svc, log))
	for _, selector := range selectors {
		mux.Handle(selector.Path(), testloginhttp.Handler(selector, splitList(env("ISSUER_WALLET_REDIRECT_URIS", "eu.europa.ec.euidi://authorization"))...))
	}
	internalMux := http.NewServeMux()
	internalMux.Handle("/", httpapi.Internal(svc, log))
	internalMux.Handle("/demo/", democontrol.Handler(overrides, timeline))
	walletStatusAPI := democontrol.WalletStatusHandler(walletStatus, timeline, func(ctx context.Context) (issuance.WalletRound, error) {
		return svc.CheckWallets(ctx, true)
	})
	internalMux.Handle("/demo/wallet-status", walletStatusAPI)
	internalMux.Handle("/demo/wallet-status/", walletStatusAPI)
	public := &http.Server{Addr: env("ISSUER_LISTEN_ADDR", ":8080"), Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	internal := &http.Server{Addr: env("ISSUER_INTERNAL_ADDR", ":8081"), Handler: internalMux, ReadHeaderTimeout: 10 * time.Second}
	errs := make(chan error, 2)
	for _, srv := range []*http.Server{public, internal} {
		go func() {
			log.Info("listening", "addr", srv.Addr)
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}()
	}
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return errors.Join(public.Shutdown(shutdown), internal.Shutdown(shutdown))
}

// configureLogin sets up the authorization code flow when
// ISSUER_LOGIN_SERVER names GBO's authorization server: each provider becomes
// its client, with its access certificate and its entry
// ISSUER_LOGIN_REGISTER_BASE/<provider> in the register of wallet-relying
// parties, and the eudi profiles accept the wallet redirect URIs of
// ISSUER_WALLET_REDIRECT_URIS. ISSUER_LOGIN_URL_MAP maps the server's public
// address to one this container reaches ("public=internal"). Without an eudi
// profile there is nothing to log in for: the login is off, and the nl
// profile still issues.
func configureLogin(cfg *issuance.Config, log *slog.Logger) error {
	server := os.Getenv("ISSUER_LOGIN_SERVER")
	if server == "" {
		return nil
	}
	var eudi string
	for i, p := range cfg.Profiles {
		if p.Kind != issuance.KindEUDI {
			continue
		}
		cfg.Profiles[i].WalletRedirectURIs = splitList(env("ISSUER_WALLET_REDIRECT_URIS", "eu.europa.ec.euidi://authorization"))
		if eudi == "" {
			eudi = p.Name
		}
	}
	if eudi == "" {
		log.Warn("login is off: ISSUER_LOGIN_SERVER is set, but there is no eudi profile")
		return nil
	}
	transport, err := login.NewURLMap(os.Getenv("ISSUER_LOGIN_URL_MAP"), http.DefaultTransport)
	if err != nil {
		return err
	}
	base := strings.TrimRight(env("ISSUER_LOGIN_REGISTER_BASE", "https://register.gbo.example/wrp"), "/")
	var providers []login.Provider
	for _, p := range cfg.Providers {
		providers = append(providers, login.Provider{Name: p.Name, Key: p.AccessKey, Chain: p.AccessChain,
			RegistryURI: base + "/" + p.Name, RedirectURI: strings.TrimRight(cfg.PublicURL, "/") + "/" + p.Name + "/" + eudi + "/callback"})
	}
	client, err := login.New(server, &http.Client{Timeout: 10 * time.Second, Transport: transport}, providers)
	if err != nil {
		return err
	}
	cfg.Login = client
	return nil
}

func splitList(value string) []string {
	var out []string
	for _, v := range strings.Split(value, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// pidStatusFetcher fetches the status lists of disclosed PIDs and EBWOIDs. The
// URI comes from an attestation whose issuer was verified; still, only https
// is fetched and redirects are not followed. ISSUER_STATUS_URL_MAP maps the
// address of a test issuer next to this container to its internal one.
func pidStatusFetcher(base *http.Client) oid4vp.StatusFetcher {
	client := *base
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return func(ctx context.Context, uri string) (string, error) {
		if u, err := url.Parse(uri); err != nil || u.Scheme != "https" {
			return "", fmt.Errorf("status list %q is not an https URL", uri)
		}
		return statuslist.Fetch(ctx, &client, uri)
	}
}

// checkWallets runs the round of wallet checks every minute; a round
// checks only the PID copies that are due. Every replica may run it: a
// revocation is idempotent.
func checkWallets(ctx context.Context, log *slog.Logger, svc *issuance.Service) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if round, err := svc.CheckWallets(ctx, false); err != nil {
				log.Warn("wallet status round failed", "error", err)
			} else if round.Checked > 0 {
				log.Info("wallet status round", "checked", round.Checked, "revoked", round.Revoked, "failed", round.Failed)
			}
		}
	}
}

// purge removes expired state every minute. Every replica may run it; the
// deletes are idempotent.
func purge(ctx context.Context, log *slog.Logger, pg *postgres.Store, tokenTTL time.Duration) {
	if tokenTTL == 0 {
		tokenTTL = issuance.DefaultTokenTTL
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if err := pg.Purge(ctx, now, tokenTTL); err != nil {
				log.Warn("purge failed", "error", err)
			}
		}
	}
}

// configureTestPersonLogins overrides only the explicitly marked demo provider.
// The file is read at login time, so its absence does not stop pre-auth issuance.
func configureTestPersonLogins(cfg *issuance.Config, files map[string]string, st testlogin.Pending, now func() time.Time) []*testlogin.Service {
	var selectors []*testlogin.Service
	for i := range cfg.Providers {
		p := &cfg.Providers[i]
		path, ok := files[p.Name]
		if !ok {
			continue
		}
		for j := range cfg.Profiles {
			profile := &cfg.Profiles[j]
			if profile.Kind != issuance.KindEUDI {
				continue
			}
			profile.WalletRedirectURIs = splitList(env("ISSUER_WALLET_REDIRECT_URIS", "eu.europa.ec.euidi://authorization"))
			selector := testlogin.New(p.Name, strings.TrimRight(cfg.PublicURL, "/")+"/"+p.Name+"/"+profile.Name, testpersons.File(path), st, now)
			p.Login = selector
			p.ReferencePerLogin = true
			selectors = append(selectors, selector)
			break
		}
	}
	return selectors
}
