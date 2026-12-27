// mail-mcp: the mailbox of an agent, behind SimpleLogin and Cloudflare Email Routing.
// So far it receives: the mail-in Worker posts each mail to /mail-in, and it is kept in
// Postgres. Configuration from the environment:
//
//	LISTEN             127.0.0.1:8111
//	DATABASE_URL       host=... dbname=mail_mcp user=mail_mcp (password: PGPASSWORD)
//	MAIL_IN_KEY        the key shared with the Worker, at least 32 characters
//	MAILBOX            the agent's address, the only one mail is expected for
//	FORWARDER_DOMAINS  simplelogin.co (comma-separated: where SimpleLogin forwards from)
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
	"strings"
	"syscall"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/ingest"
	"github.com/bjerre-io/mail-mcp/internal/origin"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

var version = "dev"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func list(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, log); err != nil {
		log.Error("exit", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) error {
	rules := origin.Rules{Mailbox: os.Getenv("MAILBOX"), Domains: list(env("FORWARDER_DOMAINS", "simplelogin.co"))}
	if !strings.Contains(rules.Mailbox, "@") {
		return errors.New("MAILBOX is not set")
	}
	db, err := store.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer db.Close()
	in, err := ingest.New([]byte(os.Getenv("MAIL_IN_KEY")), rules, db, log)
	if err != nil {
		return err
	}
	go dropRaw(ctx, db, log)

	mux := http.NewServeMux()
	mux.Handle("POST /mail-in", in)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	ln, err := net.Listen("tcp", env("LISTEN", "127.0.0.1:8111"))
	if err != nil {
		return err
	}
	log.Info("listening", "addr", ln.Addr().String(), "version", version)
	return serve(ctx, srv, ln, 25*time.Second)
}

// serve answers requests until ctx ends, then lets those under way finish, for grace at most.
func serve(ctx context.Context, srv *http.Server, ln net.Listener, grace time.Duration) error {
	stopped := make(chan error, 1)
	failed := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-failed:
			return
		}
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
		defer cancel()
		stopped <- srv.Shutdown(sctx)
	}()
	// Serve returns as soon as Shutdown begins, not when it is done.
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		close(failed)
		return err
	}
	if err := <-stopped; err != nil {
		return fmt.Errorf("requests cut off at shutdown: %w", err)
	}
	return nil
}

// dropRaw deletes raw messages past their time, now and every hour.
func dropRaw(ctx context.Context, db *store.Store, log *slog.Logger) {
	for {
		if n, err := db.DropRaw(ctx); err != nil && ctx.Err() == nil {
			log.Error("deleting old raw messages", "err", err)
		} else if n > 0 {
			log.Info("deleted old raw messages", "count", n)
		}
		select {
		case <-time.After(time.Hour):
		case <-ctx.Done():
			return
		}
	}
}
