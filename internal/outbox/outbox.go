// Package outbox is the page where the mailbox's owner reads what the agent wants to
// send, and sends or rejects it. It is the only caller of the sending code. An
// oauth2-proxy in front signs people in; the agent has no way to this page.
package outbox

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"github.com/bjerre-io/mail-mcp/internal/smtpout"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

type Store interface {
	Outbox(ctx context.Context, n int) ([]store.Item, error)
	Request(ctx context.Context, id int64) (*store.Item, error)
	StartSending(ctx context.Context, id int64) (*store.Item, error)
	EndSending(ctx context.Context, id int64, state, problem string) error
	Reject(ctx context.Context, id int64, note string) error
	WasSent(ctx context.Context, id int64) error
	Read(ctx context.Context, id int64, offset, n int) (*store.Full, error)
	Quarantined(ctx context.Context, n int) ([]store.Held, error)
}

type Contacts interface {
	To(ctx context.Context, real string) (simplelogin.Recipient, error)
}

type Relay interface {
	Send(ctx context.Context, to simplelogin.Recipient, m smtpout.Mail) error
}

type Page struct {
	Store    Store
	Contacts Contacts
	Relay    Relay
	Owners   []string // the people let in, by their sub
	Sender   string   // the alias, to show it
	Log      *slog.Logger

	secret [32]byte // for the forms' tokens; new at each start
}

const (
	maxRows   = 50
	maxHeld   = 10
	oldShown  = 5000 // characters of the mail that is answered
	maxNote   = 1000
	lookup    = 25 * time.Second // finding the reverse alias takes two calls
	afterward = 10 * time.Second
)

//go:embed page.html style.css
var files embed.FS

var page = template.Must(template.New("page.html").Funcs(template.FuncMap{
	"shown": mailmsg.Shown,
	"line":  mailmsg.Line,
	"runes": func(s string) []rune { return []rune(s) },
	"time":  func(t time.Time) string { return t.UTC().Format("2 Jan 2006 15:04 UTC") },
	"state": func(s string) string {
		return map[string]string{
			store.Waiting: "Waiting for you", store.Expired: "Expired, not sent", store.Sending: "Being sent", store.Sent: "Sent",
			store.Failed: "Not sent", store.Unsure: "May have been sent", store.Rejected: "Rejected", store.Replaced: "Replaced by a newer one",
		}[s]
	},
}).ParseFS(files, "page.html"))

func (p *Page) Handler() http.Handler {
	rand.Read(p.secret[:]) // never fails
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.list)
	mux.HandleFunc("GET /{id}", p.show)
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, files, "style.css") })
	mux.HandleFunc("POST /{id}/send", p.decide(p.send))
	mux.HandleFunc("POST /{id}/reject", p.decide(func(r *http.Request, id int64) error {
		note := []rune(strings.TrimSpace(mailmsg.Shown(mailmsg.Clean(r.PostFormValue("note")))))
		return p.Store.Reject(r.Context(), id, string(note[:min(len(note), maxNote)]))
	}))
	mux.HandleFunc("POST /{id}/was-sent", p.decide(func(r *http.Request, id int64) error { return p.Store.WasSent(r.Context(), id) }))
	// Refuses a POST that another site's page makes the browser send.
	sameOrigin := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		// no-transform: Cloudflare would replace every address on the page, also in the
		// mail's text, with "[email protected]", and what is shown has to be what is sent.
		h.Set("Cache-Control", "no-store, no-transform")
		// The proxy sets this header itself and drops one that a browser sends.
		if who := r.Header.Values("X-Forwarded-User"); len(who) != 1 || who[0] == "" || !slices.Contains(p.Owners, who[0]) {
			p.Log.Warn("outbox: refused", "why", "not the owner")
			http.Error(w, "This outbox isn't yours.", http.StatusForbidden)
			return
		}
		sameOrigin.ServeHTTP(w, r)
	})
}

type view struct {
	Said, Sender, Token        string
	Items                      []store.Item
	Held                       []store.Held
	Item                       *store.Item
	Letter                     *store.Full
	Open, Send, Reject, Settle bool
}

func (p *Page) render(w http.ResponseWriter, code int, v view) {
	v.Sender = p.Sender
	var b strings.Builder
	if err := page.Execute(&b, v); err != nil {
		p.Log.Error("outbox: the page", "err", err)
		http.Error(w, "The page can't be shown.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprint(w, b.String())
}

func (p *Page) away(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() == nil {
		p.Log.Error("outbox", "err", err)
	}
	http.Error(w, "The outbox can't be read right now. Try again in a minute.", http.StatusServiceUnavailable)
}

func (p *Page) list(w http.ResponseWriter, r *http.Request) {
	items, err := p.Store.Outbox(r.Context(), maxRows)
	if err != nil {
		p.away(w, r, err)
		return
	}
	held, err := p.Store.Quarantined(r.Context(), maxHeld)
	if err != nil {
		p.away(w, r, err)
		return
	}
	p.render(w, http.StatusOK, view{Items: items, Held: held})
}

func (p *Page) show(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	p.one(w, r, http.StatusOK, id, "")
}

func (p *Page) one(w http.ResponseWriter, r *http.Request, code int, id int64, said string) {
	item, err := p.Store.Request(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		p.away(w, r, err)
		return
	}
	v := view{Said: said, Item: item, Token: p.token(r, id)}
	inTime := time.Since(item.AskedAt) < 48*time.Hour
	switch item.State {
	case store.Waiting:
		v.Open, v.Send, v.Reject = true, true, true
	case store.Failed:
		v.Open, v.Send, v.Reject = true, inTime, true
	case store.Unsure:
		v.Open, v.Send, v.Settle = true, inTime, true
	}
	if item.Answers != 0 {
		v.Letter, err = p.Store.Read(r.Context(), item.Answers, 0, oldShown)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			p.away(w, r, err)
			return
		}
	}
	p.render(w, code, v)
}

// token ties a form to this person and this mail.
func (p *Page) token(r *http.Request, id int64) string {
	m := hmac.New(sha256.New, p.secret[:])
	fmt.Fprintf(m, "%d %s", id, r.Header.Get("X-Forwarded-User"))
	return hex.EncodeToString(m.Sum(nil))
}

// decide checks the form, runs f and shows the mail again.
func (p *Page) decide(f func(r *http.Request, id int64) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if !hmac.Equal([]byte(r.PostFormValue("token")), []byte(p.token(r, id))) {
			p.one(w, r, http.StatusForbidden, id, "This page was out of date, so nothing was done. Please decide again.")
			return
		}
		switch err := f(r, id); {
		case errors.Is(err, store.ErrState):
			p.one(w, r, http.StatusConflict, id, "Nothing was done: this mail is no longer waiting.")
		case errors.Is(err, store.ErrDayLimit):
			p.one(w, r, http.StatusTooManyRequests, id, "Not sent: the limit of mails for one day is reached.")
		case err != nil:
			p.away(w, r, err)
		default:
			http.Redirect(w, r, fmt.Sprintf("/%d", id), http.StatusSeeOther)
		}
	}
}

// send sends the stored mail. It goes on when the browser hangs up, so that how it ended
// is always noted.
func (p *Page) send(r *http.Request, id int64) error {
	ctx := context.WithoutCancel(r.Context())
	item, err := p.Store.StartSending(ctx, id)
	if err != nil {
		return err
	}
	state, problem := p.deliver(ctx, item)
	ctx, cancel := context.WithTimeout(ctx, afterward)
	defer cancel()
	if err := p.Store.EndSending(ctx, id, state, problem); err != nil {
		// It stays "being sent", and becomes "may have been sent" after two minutes.
		p.Log.Error("outbox: how it ended isn't noted", "id", id, "state", state, "err", err)
		return nil
	}
	p.Log.Info("outbox: sending", "id", id, "state", state)
	return nil
}

func (p *Page) deliver(ctx context.Context, item *store.Item) (state, problem string) {
	find, cancel := context.WithTimeout(ctx, lookup)
	defer cancel()
	to, err := p.Contacts.To(find, item.To)
	if err != nil {
		p.Log.Error("outbox: no reverse alias", "id", item.ID, "err", err)
		return store.Failed, "SimpleLogin gave no way to this address: " + err.Error()
	}
	err = p.Relay.Send(ctx, to, smtpout.Mail{Subject: item.Subject, Body: item.Body,
		MessageID: item.MessageID, InReplyTo: item.InReplyTo, Refs: item.Refs})
	if err == nil {
		return store.Sent, ""
	}
	// The relay's own words can hold an address: the log gets its code only.
	why := "no connection, or it broke off"
	if refused := (*textproto.Error)(nil); errors.As(err, &refused) {
		why = fmt.Sprintf("refused (%d)", refused.Code)
	}
	p.Log.Error("outbox: the relay", "id", item.ID, "why", why)
	if unsure := (*smtpout.Unsure)(nil); errors.As(err, &unsure) {
		return store.Unsure, "The sending service got the mail, but its answer didn't arrive. Ask the recipient before you send it again."
	}
	return store.Failed, "The sending service didn't take it: " + mailmsg.Line(mailmsg.Clean(err.Error()))
}
