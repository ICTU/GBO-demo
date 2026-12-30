// Command business-wallet-demo shows a company that gets an attestation in a
// business wallet with its EBWOID. See README.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gbo-demo/business-wallet-demo/internal/demo"
	"gbo-demo/business-wallet-demo/internal/gbo"
	"gbo-demo/business-wallet-demo/internal/kvk"
	"gbo-demo/business-wallet-demo/internal/mailbox"
	"gbo-demo/business-wallet-demo/internal/waltid"
	"gbo-demo/business-wallet-demo/internal/web"
)

const walletPort = 7006

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "business-wallet-demo")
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
	command := "serve"
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}
	set := flag.NewFlagSet(command, flag.ContinueOnError)
	switch command {
	case "provision":
		dir := set.String("dir", "", "directory of the test register's keys")
		roots := set.String("ebwoid-issuers", "", "file with the EBWOID issuers the credential issuer trusts")
		if err := set.Parse(args); err != nil {
			return err
		}
		if *dir == "" || *roots == "" {
			return errors.New("provision needs --dir and --ebwoid-issuers")
		}
		return kvk.Provision(*dir, *roots, time.Now())
	case "wallet-config":
		dir := set.String("dir", "", "directory for the wallet's configuration")
		readers := set.String("reader-roots", "", "PEM file with the roots of access certificates")
		if err := set.Parse(args); err != nil {
			return err
		}
		roots, err := os.ReadFile(*readers)
		if err != nil {
			return err
		}
		return waltid.WriteConfig(*dir, waltid.Config{
			PublicURL: fmt.Sprintf("http://localhost:%d", walletPort), Port: walletPort,
			AttesterURL: env("EBW_ATTESTER_URL", "https://wallet-provider.eudiw.dev/wallet-instance-attestation/jwk"), ReaderRoots: string(roots),
		})
	case "serve":
		return serve(ctx, log)
	}
	return fmt.Errorf("unknown command %q", command)
}

func serve(ctx context.Context, log *slog.Logger) error {
	register, err := kvk.Load(env("EBW_REGISTER_DIR", "/register"), env("EBW_STATUS_URL", "https://kvk.test")+web.StatusPath, time.Now)
	if err != nil {
		return fmt.Errorf("test register: %w", err)
	}
	issuer := os.Getenv("ISSUER_PUBLIC_URL")
	if err := forwardLocal(ctx, issuer, os.Getenv("EBW_ISSUER_ADDR"), log); err != nil {
		return fmt.Errorf("issuer on localhost: %w", err)
	}
	// The wallet asks for its attestation at a server on the internet, so a
	// step may take a while.
	client := &http.Client{Timeout: 45 * time.Second}
	wallet := waltid.Client{Base: env("EBW_WALLET_URL", fmt.Sprintf("http://localhost:%d", walletPort)), HTTP: client}
	issuance := gbo.Client{Adapter: os.Getenv("EBW_ADAPTER_URL"), Issuer: issuer, HTTP: client}
	var box web.Mailbox
	if base := os.Getenv("EBW_MAILBOX_URL"); base != "" {
		box = mailbox.Client{Base: base, HTTP: &http.Client{Timeout: 5 * time.Second}}
	}
	srv := &http.Server{Addr: env("EBW_LISTEN_ADDR", ":8080"), ReadHeaderTimeout: 10 * time.Second,
		Handler: web.New(demo.New(wallet, register, issuance), box, register.StatusList, log)}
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

// forwardLocal makes an issuer whose public URL is on the local machine
// (localhost or a loopback address) reachable at that address in this
// container's network, which the wallet shares, by passing connections on to
// target. Another URL needs nothing.
func forwardLocal(ctx context.Context, public, target string, log *slog.Logger) error {
	u, err := url.Parse(public)
	if err != nil || u.Host == "" {
		return fmt.Errorf("ISSUER_PUBLIC_URL %q is not a URL", public)
	}
	host := u.Hostname()
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() || target == "" {
		return nil
	}
	// Connections are passed on as they are, to an issuer that speaks http.
	if u.Scheme != "http" {
		return fmt.Errorf("ISSUER_PUBLIC_URL %q: use http on a local address, or a public address for %s", public, u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	l, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = l.Close() })
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				if err := pipe(in, target); err != nil {
					log.Warn("forward", "target", target, "error", err)
				}
			}()
		}
	}()
	return nil
}

func pipe(in net.Conn, target string) error {
	defer func() { _ = in.Close() }()
	out, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	go func() {
		_, _ = io.Copy(out, in)
		_ = out.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(in, out)
	return nil
}
