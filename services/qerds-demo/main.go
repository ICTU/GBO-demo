// Command qerds-demo tries registered delivery to a business: a test
// authority that sends a formal message, and the mailbox it arrives in. See
// README.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gbo-demo/qerds-demo/internal/delivery"
	"gbo-demo/qerds-demo/internal/domibus"
	"gbo-demo/qerds-demo/internal/filestore"
	"gbo-demo/qerds-demo/internal/letter"
	"gbo-demo/qerds-demo/internal/mailbox"
	"gbo-demo/qerds-demo/internal/sender"
	"gbo-demo/qerds-demo/internal/web"
)

// How often an access point is asked for messages and whether it still runs.
const interval = 3 * time.Second

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "qerds-demo")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], log); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func run(ctx context.Context, args []string, log *slog.Logger) error {
	if len(args) != 1 {
		return errors.New("give one command: sender or mailbox")
	}
	data := env("QERDS_DATA_DIR", "/data")
	switch args[0] {
	case "sender":
		store, err := filestore.Open[sender.Sent](data)
		if err != nil {
			return err
		}
		authority, impostor := accessPoint("QERDS_AUTHORITY_URL", "authority"), accessPoint("QERDS_IMPOSTOR_URL", "authority")
		go authority.Keep(ctx, interval, log)
		go impostor.Keep(ctx, interval, log)
		decision := func(c delivery.Company, at time.Time) []byte { return letter.Decision(c.Name, c.EUID, at) }
		return serve(ctx, web.NewSender(sender.Sender{Authority: authority, Impostor: impostor, Store: store, Decision: decision, Now: time.Now}, authority.Ready, log), log)
	case "mailbox":
		store, err := filestore.Open[mailbox.Item](data)
		if err != nil {
			return err
		}
		company := accessPoint("QERDS_COMPANY_URL", "company")
		go company.Keep(ctx, interval, log)
		box := mailbox.Mailbox{AccessPoint: company, Store: store, Now: time.Now}
		go collect(ctx, box, company.Ready, log)
		return serve(ctx, web.NewMailbox(box, company.Ready, log), log)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func accessPoint(key, party string) *domibus.Setup {
	return &domibus.Setup{AccessPoint: domibus.AccessPoint{Base: os.Getenv(key), HTTP: &http.Client{Timeout: 20 * time.Second}}, Party: party}
}

func collect(ctx context.Context, box mailbox.Mailbox, ready func() bool, log *slog.Logger) {
	for ctx.Err() == nil {
		if ready() {
			items, err := box.Collect(ctx)
			for _, i := range items {
				_, known := delivery.Find(i.Recipient)
				log.Info("message received", "id", i.ID, "sender", i.Sender, "recipient", i.Recipient, "known_recipient", known)
			}
			if err != nil {
				log.Warn("collect", "error", err)
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(interval):
		}
	}
}

func serve(ctx context.Context, handler http.Handler, log *slog.Logger) error {
	srv := &http.Server{Addr: env("QERDS_LISTEN_ADDR", ":8080"), ReadHeaderTimeout: 10 * time.Second, Handler: handler}
	errs := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", srv.Addr)
		errs <- srv.ListenAndServe()
	}()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}
