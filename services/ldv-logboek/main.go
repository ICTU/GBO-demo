// Command ldv-logboek is the Logboek Dataverwerkingen of one Verantwoordelijke.
//
// One image, one instance per Verantwoordelijke — the same pattern as the
// sidecars. LDV is explicit that each Verantwoordelijke logs its own
// processing and that only trace metadata crosses a boundary, so a shared
// logbook would be the wrong shape however convenient it looks in a demo.
// Which organisation an instance belongs to comes from its register document
// and its environment; the code knows nothing about Belastingdienst.
//
// This file is the composition root: configuration, construction, lifecycle.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ldv-logboek/internal/httpapi"
	"ldv-logboek/internal/ldv"
	"ldv-logboek/internal/registersync"
	"ldv-logboek/internal/sqlite"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 15 * time.Second
)

type config struct {
	Port         string
	DatabasePath string
	// RegisterURL and RegisterOrganisation name where this logbook's
	// register lives: the verwerkingsactiviteitenregister and the
	// organisation key whose edition it fetches, at start and every
	// RegisterEvery.
	RegisterURL          string
	RegisterOrganisation string
	RegisterEvery        time.Duration
	// RegisterPath is a register document on disk: the only source when
	// RegisterURL is unset, and otherwise a fallback used only while
	// nothing has been fetched yet.
	RegisterPath string
	WriteToken   string
	ReadToken    string
	// TLSCertPath and TLSKeyPath enable TLS. §3.2.1: "Het Logboek MOET TLS
	// kunnen afdwingen" — the capability is required, using it is not, which
	// is why these are optional and why a deployment behind a terminating
	// proxy leaves them empty.
	TLSCertPath string
	TLSKeyPath  string
	// LogbookID is the URI of this logbook's read API — the value a record's
	// dpl.read.nextLogbookId points at, and what the read response names
	// itself by. Defaults to the register's base host, which is right for the
	// demo and wrong for anything else.
	LogbookID string
	// FSCReadPort, when set, serves the read extension for the consent
	// register on a listener of its own, behind the source's Inway: no
	// bearer token, one traceId, a reduced answer (#686).
	FSCReadPort string
}

func loadConfig() config {
	return config{
		Port:         getEnv("PORT", "4016"),
		DatabasePath: getEnv("DATABASE_PATH", "/data/logboek.db"),
		RegisterPath: os.Getenv("REGISTER_PATH"),

		RegisterURL:          os.Getenv("REGISTER_URL"),
		RegisterOrganisation: os.Getenv("REGISTER_ORGANISATION"),
		RegisterEvery:        getDuration("REGISTER_REFRESH", registersync.DefaultEvery),
		WriteToken:           os.Getenv("LDV_WRITE_TOKEN"),
		ReadToken:            os.Getenv("LDV_READ_TOKEN"),
		LogbookID:            os.Getenv("LDV_LOGBOOK_ID"),
		TLSCertPath:          os.Getenv("LDV_TLS_CERT_PATH"),
		TLSKeyPath:           os.Getenv("LDV_TLS_KEY_PATH"),
		FSCReadPort:          os.Getenv("LDV_FSC_READ_PORT"),
	}
}

// tlsEnabled reports whether the logbook should terminate TLS itself, and
// refuses a half-configured pair.
//
// Both or neither: one without the other is a deployment that meant to serve
// TLS and will silently serve plaintext instead — records of every processing
// about a person, in the clear, because of one unset variable.
func (c config) tlsEnabled() (bool, error) {
	switch {
	case c.TLSCertPath == "" && c.TLSKeyPath == "":
		return false, nil
	case c.TLSCertPath == "" || c.TLSKeyPath == "":
		return false, fmt.Errorf("LDV_TLS_CERT_PATH and LDV_TLS_KEY_PATH must be set together")
	}
	for name, path := range map[string]string{"certificate": c.TLSCertPath, "key": c.TLSKeyPath} {
		if _, err := os.Stat(path); err != nil {
			return false, fmt.Errorf("TLS %s: %w", name, err)
		}
	}
	return true, nil
}

func getDuration(key string, fallback time.Duration) time.Duration {
	if value, err := time.ParseDuration(os.Getenv(key)); err == nil && value > 0 {
		return value
	}
	return fallback
}

func getEnv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func main() {
	serviceName := getEnv("OTEL_SERVICE_NAME", "ldv-logboek")
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", serviceName))
	cfg := loadConfig()

	// No token, no logbook. The write endpoint is the only way records get in;
	// starting without one would quietly turn a Verantwoordelijke's logboek
	// into a write-anything endpoint on the internal network.
	if cfg.WriteToken == "" {
		slog.Error("LDV_WRITE_TOKEN is required")
		os.Exit(1)
	}
	// Reading a logbook is a different capability from writing one: every
	// instrumented component writes, and almost nothing should read. Without
	// a read token the extensie lezen simply is not served, rather than being
	// served to whoever holds the write token.
	if cfg.ReadToken == "" {
		slog.Warn("no LDV_READ_TOKEN configured; the read extension will refuse every request")
	}

	register, source, err := initialRegister(cfg)
	if err != nil {
		slog.Error("loading verwerkingsactiviteiten register", "err", err)
		os.Exit(1)
	}

	repository, err := sqlite.Open(cfg.DatabasePath)
	if err != nil {
		slog.Error("opening logboek store", "err", err)
		os.Exit(1)
	}
	defer func() { _ = repository.Close() }()

	logbook, err := ldv.NewLogbook(repository, register, time.Now)
	if err != nil {
		slog.Error("wiring logbook", "err", err)
		os.Exit(1)
	}

	logbookID := cfg.LogbookID
	if logbookID == "" && register == nil {
		slog.Error("LDV_LOGBOOK_ID is required while no register has been fetched")
		os.Exit(1)
	}
	if logbookID == "" {
		// Derived from the register so a demo instance needs no extra
		// configuration; a deployment sets it explicitly.
		logbookID = strings.TrimSuffix(register.BaseURI, "/verwerkingsactiviteiten") + "/data-processing-operations"
		slog.Warn("no LDV_LOGBOOK_ID configured; derived one from the register", "logbook_id", logbookID)
	}

	stored, err := repository.Count(context.Background())
	if err != nil {
		slog.Error("reading logboek store", "err", err)
		os.Exit(1)
	}

	if source != nil {
		go registersync.Run(context.Background(), *source, logbook, cfg.RegisterEvery)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           httpapi.NewHandler(logbook, cfg.WriteToken, cfg.ReadToken, logbookID),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	var fscReadServer *http.Server
	if cfg.FSCReadPort != "" {
		fscReadServer = &http.Server{
			Addr:              ":" + cfg.FSCReadPort,
			Handler:           httpapi.NewFSCReadHandler(logbook, logbookID),
			ReadHeaderTimeout: readHeaderTimeout,
		}
		go func() {
			slog.Info("FSC read listener", "addr", fscReadServer.Addr)
			if err := fscReadServer.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				slog.Error("serving the FSC read listener", "err", err)
				os.Exit(1)
			}
		}()
	}

	useTLS, err := cfg.tlsEnabled()
	if err != nil {
		slog.Error("TLS configuration", "err", err)
		os.Exit(1)
	}

	go func() {
		slog.Info("logboek listening",
			"addr", srv.Addr,
			"verantwoordelijke", logbook.Register().Verantwoordelijke,
			"editie", logbook.Register().Editie,
			"verwerkingsactiviteiten", len(logbook.Register().URIs()),
			"records_on_disk", stored,
			"database", cfg.DatabasePath,
			"tls", useTLS,
		)
		serveErr := srv.ListenAndServe
		if useTLS {
			serveErr = func() error { return srv.ListenAndServeTLS(cfg.TLSCertPath, cfg.TLSKeyPath) }
		}
		if err := serveErr(); !errors.Is(err, http.ErrServerClosed) {
			slog.Error("serving logboek", "err", err)
			os.Exit(1)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	stop()

	slog.Info("shutting down")
	drainCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if fscReadServer != nil {
		if err := fscReadServer.Shutdown(drainCtx); err != nil {
			_ = fscReadServer.Close()
		}
	}
	if err := srv.Shutdown(drainCtx); err != nil {
		slog.Warn("drain did not finish; closing remaining connections", "err", err)
		_ = srv.Close()
	}
}

// initialRegister gives the register a logbook starts with. With a
// REGISTER_URL it fetches the organisation's edition, retrying briefly;
// when that fails it falls back to REGISTER_PATH if set, and otherwise
// starts without a copy: every record is then refused for naming an
// unknown activity, and stays in its producer's outbox, until a refresh
// succeeds. Without a REGISTER_URL the file is the only source.
func initialRegister(cfg config) (*ldv.Register, *registersync.Source, error) {
	if cfg.RegisterURL == "" {
		if cfg.RegisterPath == "" {
			return nil, nil, errors.New("set REGISTER_URL and REGISTER_ORGANISATION, or REGISTER_PATH")
		}
		register, err := ldv.LoadRegister(cfg.RegisterPath)
		return register, nil, err
	}
	if cfg.RegisterOrganisation == "" {
		return nil, nil, errors.New("REGISTER_ORGANISATION is required with REGISTER_URL")
	}
	source := &registersync.Source{BaseURL: cfg.RegisterURL, Organisatie: cfg.RegisterOrganisation,
		HTTP: &http.Client{Timeout: 5 * time.Second}}
	var lastErr error
	for attempt := range 5 {
		if attempt > 0 {
			time.Sleep(2 * time.Second)
		}
		register, err := source.Fetch(context.Background())
		if err == nil {
			slog.Info("verwerkingsactiviteiten register fetched", "organisatie", register.Organisatie, "editie", register.Editie)
			return register, source, nil
		}
		lastErr = err
	}
	if cfg.RegisterPath != "" {
		slog.Warn("could not fetch the verwerkingsactiviteiten register; starting from REGISTER_PATH", "err", lastErr, "path", cfg.RegisterPath)
		register, err := ldv.LoadRegister(cfg.RegisterPath)
		return register, source, err
	}
	slog.Warn("could not fetch the verwerkingsactiviteiten register; refusing records until a refresh succeeds", "err", lastErr)
	return nil, source, nil
}
