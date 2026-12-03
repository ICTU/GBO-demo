// Command verwerkingsactiviteitenregister serves the Registers van
// Verwerkingsactiviteiten of the demo's organisations, one document per
// organisation, read-only. It is the composition root: configuration,
// construction, lifecycle.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"verwerkingsactiviteitenregister/internal/httpapi"
	"verwerkingsactiviteitenregister/internal/register"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", getEnv("OTEL_SERVICE_NAME", "verwerkingsactiviteitenregister")))
	dataDir := getEnv("REGISTER_DATA_DIR", "/data")
	registry, err := register.LoadDir(dataDir)
	if err != nil {
		// A register that does not validate is not served at all: a
		// logbook keeps its last copy rather than take a broken one.
		slog.Error("loading the register", "dir", dataDir, "err", err)
		os.Exit(1)
	}
	for _, document := range registry.Organisations() {
		edition, _ := registry.Edition(document.Organisatie)
		slog.Info("organisatie loaded", "organisatie", document.Organisatie,
			"verwerkingsactiviteiten", len(document.Verwerkingsactiviteiten), "editie", edition.Editie)
	}

	server := &http.Server{
		Addr:              ":" + getEnv("PORT", "4030"),
		Handler:           httpapi.NewHandler(registry),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		slog.Info("listening", "addr", server.Addr)
		if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			slog.Error("serving", "err", err)
			os.Exit(1)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
}

func getEnv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
