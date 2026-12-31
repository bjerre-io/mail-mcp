// mail-mcp: the mailbox of an agent, behind SimpleLogin and Cloudflare Email Routing.
// The mail-in Worker posts each mail to /mail-in, and it is kept in Postgres; the agent
// reads it over MCP (Streamable HTTP). /mail-wait tells its hook that there is
// new mail. What the agent wants to send waits in the outbox until its owner sends it from
// a page of their own. Configuration from the environment:
//
//	LISTEN             127.0.0.1:8111
//	DATABASE_URL       host=... dbname=mail_mcp user=mail_mcp (password: PGPASSWORD)
//	MAIL_IN_KEY        the key shared with the Worker, at least 32 characters
//	MAILBOX            the agent's address, the only one mail is expected for
//	FORWARDER_DOMAINS  simplelogin.co (comma-separated: where SimpleLogin forwards from)
//	OWNER_PGP_KEY      a file with the owner's public PGP key, armored: their signed mail is
//	                   marked as theirs. Off unless set
//	OWNER_PGP_FINGERPRINT  that key's whole fingerprint
//
// Reading and /mail-wait, off unless PUBLIC_URL is set; then ISSUER, ALLOWED_GROUPS and ALLOWED_SUBJECTS
// have to be there too:
//
//	PUBLIC_URL         https://api.example.com/mcp/mail (the MCP endpoint, and the tokens' audience)
//	ISSUER             https://auth.example.com/auth/v1/ (as it stands in the tokens)
//	JWKS_URL           the issuer's keys (default: ISSUER with oidc/certs, as Rauthy has it)
//	ALLOWED_GROUPS     comma-separated; one of them is needed
//	ALLOWED_SUBJECTS   comma-separated: the only people let in, by their tokens' sub
//	INSTRUCTION_LINE   the first line of a signed mail that is an instruction to the agent,
//	                   e.g. "Instruction for Agent:". None is one unless set
//	TIME_ZONE          UTC: of the days and times in instructions, e.g. Europe/Paris
//
// Sending, off unless OUTBOX_URL is set; then all of these have to be there too, and
// reading has to be on:
//
//	OUTBOX_URL           https://outbox.example.com (the page's public address)
//	OUTBOX_LISTEN        127.0.0.1:8112; only an oauth2-proxy may reach it, which signs
//	                     people in and says who it is in X-Forwarded-User. One of
//	                     ALLOWED_SUBJECTS gets in
//	SENDER               the alias that mail goes out as
//	SIMPLELOGIN_API_KEY  for the reverse aliases (SIMPLELOGIN_URL: https://app.simplelogin.io)
//	SMTP_ADDR            mail.smtp2go.com:2525, with STARTTLS
//	SMTP_USERNAME, SMTP_PASSWORD
//	SIGNING_KEY          a file with the mailbox's private PGP key: mail is signed with it,
//	                     and encrypted mail decrypted if it has a subkey for that. Armored,
//	                     without a passphrase. Mail goes out unsigned unless set
//	SIGNING_FINGERPRINT  that key's whole fingerprint
//	UNKNOWN_SENDERS      show; or hold: mail from senders the owner hasn't let in and hasn't
//	                     written to waits on the page, and the agent only learns how many
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/attach"
	"github.com/bjerre-io/mail-mcp/internal/auth"
	"github.com/bjerre-io/mail-mcp/internal/command"
	"github.com/bjerre-io/mail-mcp/internal/ingest"
	"github.com/bjerre-io/mail-mcp/internal/origin"
	"github.com/bjerre-io/mail-mcp/internal/outbox"
	"github.com/bjerre-io/mail-mcp/internal/pdftext"
	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"github.com/bjerre-io/mail-mcp/internal/smtpout"
	"github.com/bjerre-io/mail-mcp/internal/store"
	"github.com/bjerre-io/mail-mcp/internal/tools"
	"github.com/bjerre-io/mail-mcp/internal/wait"
	"github.com/golang-jwt/jwt/v5"
	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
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
	pdftext.Main() // doesn't return if this process is there to read a PDF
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
	if db.HoldUnknown, err = holdUnknown(); err != nil {
		return err
	}
	in, err := ingest.New([]byte(os.Getenv("MAIL_IN_KEY")), rules, db, log)
	if err != nil {
		return err
	}
	owner, err := ownerKey()
	if err != nil {
		return err
	}
	own, err := ownKey(log)
	if err != nil {
		return err
	}
	in.Keys = pgp.Reader{Own: own, Owner: owner}
	db.Decrypt = func(raw []byte) []byte { return in.Keys.Open(raw, time.Now()).Raw }
	if owner != nil {
		go checkOld(ctx, db, &in.Keys, log)
	}
	go dropRaw(ctx, db, log)

	mux := http.NewServeMux()
	mux.Handle("POST /mail-in", in)
	subjects := list(os.Getenv("ALLOWED_SUBJECTS"))
	out, page, err := sending(db, subjects, &in.Keys, log)
	if err != nil {
		return err
	}
	public := os.Getenv("PUBLIC_URL")
	if out != nil && public == "" {
		return errors.New("OUTBOX_URL is set, but PUBLIC_URL is not")
	}
	if public != "" {
		issuer := os.Getenv("ISSUER")
		if err := addMCP(ctx, mux, db, out, db, log, auth.Config{
			Issuer:   issuer,
			JWKSURL:  env("JWKS_URL", strings.TrimSuffix(issuer, "/")+"/oidc/certs"),
			Audience: public,
			Groups:   list(os.Getenv("ALLOWED_GROUPS")),
			Subjects: subjects,
		}, nil); err != nil {
			return err
		}
	} else {
		log.Warn("PUBLIC_URL is not set: the agent can't read")
	}
	// Longer than sending a mail takes.
	const grace = 85 * time.Second
	sites := []site{{env("LISTEN", "127.0.0.1:8111"), mux}}
	if page != nil {
		sites = append(sites, site{env("OUTBOX_LISTEN", "127.0.0.1:8112"), page})
	}
	return serveAll(ctx, sites, grace, log)
}

type site struct {
	addr    string
	handler http.Handler
}

// serveAll runs until ctx ends or one of the sites fails; then all of them stop.
func serveAll(ctx context.Context, sites []site, grace time.Duration, log *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var lns []net.Listener
	for _, s := range sites {
		ln, err := net.Listen("tcp", s.addr)
		if err != nil {
			for _, l := range lns {
				l.Close()
			}
			return err
		}
		lns = append(lns, ln)
	}
	ended := make(chan error, len(sites))
	for i, s := range sites {
		log.Info("listening", "addr", lns[i].Addr().String(), "version", version)
		go func() {
			err := serve(ctx, &http.Server{
				Handler:           s.handler,
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       time.Minute,
				IdleTimeout:       2 * time.Minute,
				MaxHeaderBytes:    32 << 10, // the proxy's headers are large
			}, lns[i], grace)
			cancel()
			ended <- err
		}()
	}
	var errs []error
	for range sites {
		errs = append(errs, <-ended)
	}
	return errors.Join(errs...)
}

// sending returns what the tools need to ask for a mail to be sent, and the page where
// the owner sends it; both nil when it is off.
func sending(db *store.Store, owners []string, keys *pgp.Reader, log *slog.Logger) (*tools.Outbox, http.Handler, error) {
	public := strings.TrimSuffix(os.Getenv("OUTBOX_URL"), "/")
	if public == "" {
		return nil, nil, nil
	}
	for _, k := range []string{"SENDER", "SIMPLELOGIN_API_KEY", "SMTP_ADDR", "SMTP_USERNAME", "SMTP_PASSWORD"} {
		if os.Getenv(k) == "" {
			return nil, nil, fmt.Errorf("OUTBOX_URL is set, but %s is not", k)
		}
	}
	if len(owners) == 0 {
		return nil, nil, errors.New("OUTBOX_URL is set, but ALLOWED_SUBJECTS is not")
	}
	contacts := &simplelogin.Client{
		URL:     env("SIMPLELOGIN_URL", "https://app.simplelogin.io"),
		Key:     os.Getenv("SIMPLELOGIN_API_KEY"),
		Mailbox: os.Getenv("MAILBOX"),
		Sender:  os.Getenv("SENDER"),
		Domains: list(env("FORWARDER_DOMAINS", "simplelogin.co")),
	}
	relay := &smtpout.Relay{
		Addr:     os.Getenv("SMTP_ADDR"),
		Username: os.Getenv("SMTP_USERNAME"),
		Password: os.Getenv("SMTP_PASSWORD"),
		From:     os.Getenv("MAILBOX"),
	}
	signed := ""
	if keys != nil && keys.Own != nil {
		relay.Signer, signed = keys.Own, keys.Own.Fingerprint
	}
	page := &outbox.Page{Signed: signed, Keys: keys, Store: db, Contacts: contacts, Relay: relay, Owners: owners, Sender: contacts.Sender, Log: log}
	return &tools.Outbox{Store: db, Contacts: contacts, URL: public, Sender: contacts.Sender}, page.Handler(), nil
}

type mailbox interface {
	tools.Mailbox
	wait.Store
}

// addMCP adds the MCP endpoint at PUBLIC_URL's path, behind the token check, /mail-wait
// on the same host, and the
// public metadata that tells a client where to sign in. keys is for tests (nil: JWKSURL).
func addMCP(ctx context.Context, mux *http.ServeMux, box mailbox, out *tools.Outbox, files attach.Store, log *slog.Logger, cfg auth.Config, keys jwt.Keyfunc) error {
	u, err := url.Parse(cfg.Audience)
	if err != nil || u.Host == "" || len(u.Path) < 2 || strings.HasSuffix(u.Path, "/") {
		return fmt.Errorf("PUBLIC_URL %q: need a URL with a path, without a / at the end", cfg.Audience)
	}
	verifier, err := auth.New(ctx, cfg, keys, log)
	if err != nil {
		return err
	}
	metadata := "/.well-known/oauth-protected-resource" + u.Path
	mux.Handle(metadata, mcpauth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:               cfg.Audience,
		AuthorizationServers:   []string{cfg.Issuer},
		ScopesSupported:        []string{"openid", "email", "groups"},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "Mailbox",
	}))
	zone, err := time.LoadLocation(env("TIME_ZONE", "UTC"))
	if err != nil {
		return fmt.Errorf("TIME_ZONE: %w", err)
	}
	form := command.Form{Line: os.Getenv("INSTRUCTION_LINE"), Zone: zone}
	server := tools.NewServer(box, u.Scheme+"://"+u.Host+wait.Path, out, form, version, log)
	server.AddReceivingMiddleware(endListens(ctx))
	// Requests come over loopback with the public host name, which the SDK's guard against
	// DNS rebinding would refuse; every request needs a token anyway.
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, DisableLocalhostProtection: true})
	mux.Handle(u.Path, verifier.Middleware(u.Scheme+"://"+u.Host+metadata)(http.MaxBytesHandler(handler, maxRequest)))
	waiting := wait.New(ctx, box, log)
	go waiting.Watch(time.Minute)
	mux.Handle("GET "+wait.Path, waiting)
	if out != nil {
		out.Upload = u.Scheme + "://" + u.Host + attach.Path
		mux.Handle("PUT "+attach.Path, attach.Handler(files, log))
	}
	return nil
}

// maxRequest is far more than a call of one of the tools needs.
const maxRequest = 1 << 20

// endListens answers the open subscriptions/listen requests when ctx ends. A client keeps
// one open for as long as it is there, so serve would wait for it in vain; other requests
// are left to finish.
func endListens(ctx context.Context) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(rctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "subscriptions/listen" {
				var cancel context.CancelFunc
				rctx, cancel = context.WithCancel(rctx)
				defer cancel()
				defer context.AfterFunc(ctx, cancel)()
			}
			return next(rctx, method, req)
		}
	}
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

// holdUnknown reports whether mail from unknown senders waits for the owner.
func holdUnknown() (bool, error) {
	switch env("UNKNOWN_SENDERS", "show") {
	case "show":
		return false, nil
	case "hold":
		if os.Getenv("OUTBOX_URL") == "" {
			return false, errors.New("UNKNOWN_SENDERS is hold, but OUTBOX_URL is not set: nobody could let a mail in")
		}
		return true, nil
	}
	return false, errors.New("UNKNOWN_SENDERS has to be hold or show")
}

// ownerKey returns the key whose signatures count, nil if there is none.
func ownerKey() (*pgp.Key, error) {
	armored, fingerprint, err := keyFile("OWNER_PGP_KEY", "OWNER_PGP_FINGERPRINT")
	if armored == nil {
		return nil, err
	}
	return pgp.ReadKey(armored, fingerprint)
}

// ownKey returns the mailbox's own key, which signs and decrypts, nil if there is none.
func ownKey(log *slog.Logger) (*pgp.Signer, error) {
	armored, fingerprint, err := keyFile("SIGNING_KEY", "SIGNING_FINGERPRINT")
	if armored == nil {
		return nil, err
	}
	s, err := pgp.ReadSigner(armored, fingerprint)
	if err == nil && !s.Until.IsZero() && time.Until(s.Until) < 60*24*time.Hour {
		log.Warn("the signing key expires soon; after that no mail is sent", "on", s.Until.Format(time.DateOnly))
	}
	return s, err
}

// keyFile reads the key in the file that one variable names; the other has its fingerprint.
func keyFile(name, print string) (armored []byte, fingerprint string, err error) {
	file, fingerprint := os.Getenv(name), os.Getenv(print)
	if file == "" && fingerprint == "" {
		return nil, "", nil
	}
	if file == "" || fingerprint == "" {
		return nil, "", fmt.Errorf("%s and %s go together: one of them is not set", name, print)
	}
	armored, err = os.ReadFile(file)
	return armored, fingerprint, err
}

// checkOld checks the mails that came before there was a key.
func checkOld(ctx context.Context, db *store.Store, keys *pgp.Reader, log *slog.Logger) {
	if n, err := db.CheckSignatures(ctx, func(raw []byte, arrived time.Time) pgp.Result { return keys.Open(raw, arrived).Signature }); err != nil && ctx.Err() == nil {
		log.Error("checking the signatures of earlier mail", "checked", n, "err", err)
	} else if n > 0 {
		log.Info("checked the signatures of earlier mail", "mails", n)
	}
}

// dropRaw deletes raw messages past their time and files no longer needed, now and every hour.
func dropRaw(ctx context.Context, db *store.Store, log *slog.Logger) {
	for {
		if n, err := db.DropRaw(ctx); err != nil && ctx.Err() == nil {
			log.Error("deleting old raw messages", "err", err)
		} else if n > 0 {
			log.Info("deleted old raw messages", "count", n)
		}
		if err := db.DropFiles(ctx); err != nil && ctx.Err() == nil {
			log.Error("deleting files that are no longer needed", "err", err)
		}
		select {
		case <-time.After(time.Hour):
		case <-ctx.Done():
			return
		}
	}
}
