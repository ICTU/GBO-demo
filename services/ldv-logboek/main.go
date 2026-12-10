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
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ldv-logboek/internal/httpapi"
	"ldv-logboek/internal/ldv"
	"ldv-logboek/internal/sqlite"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 15 * time.Second
)

type config struct {
	Port         string
	DatabasePath string
	RegisterPath string
	// Verantwoordelijke is the organisation this logbook belongs to: the
	// register's activities it accepts are those with this verantwoordelijke.
	Verantwoordelijke string
	WriteToken        string
	ReadToken         string
	// TLSCertPath and TLSKeyPath enable TLS. §3.2.1: "Het Logboek MOET TLS
	// kunnen afdwingen" — the capability is required, using it is not, which
	// is why these are optional and why a deployment behind a terminating
	// proxy leaves them empty.
	TLSCertPath string
	TLSKeyPath  string
	// LogbookID is the URI of this logbook's read API — the value a record's
	// dpl.read.nextLogbookId points at, and what the read response names
	// itself by. Required: the register is shared by every logbook, so it
	// cannot tell them apart.
	LogbookID string
	// FSCReadPort, when set, serves the read extension for the consent
	// register on a listener of its own, behind the source's Inway: no
	// bearer token, one traceId, a reduced answer (#686).
	FSCReadPort string
	// FSCListenHost is the host the FSC read listener binds to. Empty: every
	// interface. In compose it names this container on the network it shares
	// only with the source's Inway, so nothing but the Inway reaches the
	// listener (#700, docs/fsc-service-isolation.md).
	FSCListenHost string
	// APIListenHost is the host the logbook's own API (Port) binds to.
	// Empty: every interface. In compose a delivery logbook names itself on
	// its organisation's source network, so the other organisations on its
	// Inway's network do not reach the write API (#700).
	APIListenHost string
}

func loadConfig() config {
	return config{
		Port:              getEnv("PORT", "4016"),
		DatabasePath:      getEnv("DATABASE_PATH", "/data/logboek.db"),
		RegisterPath:      getEnv("REGISTER_PATH", "/config/verwerkingsactiviteiten.json"),
		Verantwoordelijke: os.Getenv("REGISTER_VERANTWOORDELIJKE"),
		WriteToken:        os.Getenv("LDV_WRITE_TOKEN"),
		ReadToken:         os.Getenv("LDV_READ_TOKEN"),
		LogbookID:         os.Getenv("LDV_LOGBOOK_ID"),
		TLSCertPath:       os.Getenv("LDV_TLS_CERT_PATH"),
		TLSKeyPath:        os.Getenv("LDV_TLS_KEY_PATH"),
		FSCReadPort:       os.Getenv("LDV_FSC_READ_PORT"),
		FSCListenHost:     os.Getenv("FSC_LISTEN_HOST"),
		APIListenHost:     os.Getenv("API_LISTEN_HOST"),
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

	shutdownTracer, err := initTracer(context.Background(), serviceName)
	if err != nil {
		slog.Error("initialising tracing", "err", err)
		os.Exit(1)
	}
	defer func() { _ = shutdownTracer(context.Background()) }()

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

	if cfg.LogbookID == "" {
		slog.Error("LDV_LOGBOOK_ID is required")
		os.Exit(1)
	}

	register, err := ldv.LoadRegister(cfg.RegisterPath, cfg.Verantwoordelijke)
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

	stored, err := repository.Count(context.Background())
	if err != nil {
		slog.Error("reading logboek store", "err", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              net.JoinHostPort(cfg.APIListenHost, cfg.Port),
		Handler:           traced(httpapi.NewHandler(logbook, cfg.WriteToken, cfg.ReadToken, logbookID)),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	var fscReadServer *http.Server
	if cfg.FSCReadPort != "" {
		fscReadServer = &http.Server{
			Addr:              net.JoinHostPort(cfg.FSCListenHost, cfg.FSCReadPort),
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
			"verantwoordelijke", register.Verantwoordelijke,
			"verwerkingsactiviteiten", len(register.URIs()),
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
