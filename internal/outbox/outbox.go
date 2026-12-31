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
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"mime"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/files"
	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/bjerre-io/mail-mcp/internal/rich"
	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"github.com/bjerre-io/mail-mcp/internal/smtpout"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

type Store interface {
	Outbox(ctx context.Context, n int) ([]store.Item, error)
	Request(ctx context.Context, id int64) (*store.Item, error)
	StartSending(ctx context.Context, id int64, by string) (*store.Item, error)
	EndSending(ctx context.Context, id int64, state, problem string) error
	Reject(ctx context.Context, id int64, by, note string) error
	Rewrite(ctx context.Context, id int64, by, note string) error
	AskedForNews() time.Time
	WasSent(ctx context.Context, id int64) error
	Read(ctx context.Context, id int64, offset, n int) (*store.Full, error)
	Quarantined(ctx context.Context, n int) ([]store.Held, error)
	Content(ctx context.Context, request, id int64) (*store.File, []byte, error)
	DropFiles(ctx context.Context) error
	Strangers(ctx context.Context, n, chars int) ([]store.Stranger, error)
	Stranger(ctx context.Context, id int64, chars int) (*store.Stranger, error)
	ShowOnce(ctx context.Context, id int64) error
	Dismiss(ctx context.Context, id int64) error
	DecideSender(ctx context.Context, id int64, block bool) error
	Senders(ctx context.Context) ([]store.Sender, error)
	SetSender(ctx context.Context, pattern string, block bool) error
	ForgetSender(ctx context.Context, pattern string) error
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
	Owners   []string    // the people let in, by their sub
	Sender   string      // the alias, to show it
	Keys     *pgp.Reader // encrypts what goes to the owner; nil: nothing is
	Signed   string      // the fingerprint of the key that mail is signed with; "": it isn't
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
	waitsLong = 5 * time.Minute // for a new version
	asleep    = 2 * time.Minute // the agent's computer asks for news every minute at least
)

//go:embed page.html style.css
var assets embed.FS

var page = template.Must(template.New("page.html").Funcs(template.FuncMap{
	"shown": mailmsg.Shown,
	"line":  mailmsg.Line,
	"image": files.Image,
	"size": func(n int) string {
		if n < 1000 {
			return fmt.Sprintf("%d bytes", n)
		}
		return fmt.Sprintf("%.1f MB", max(0.1, float64(n)/1e6))
	},
	"runes": func(s string) []rune { return []rune(s) },
	"time":  func(t time.Time) string { return t.UTC().Format("2 Jan 2006 15:04 UTC") },
	"state": func(s string) string {
		return map[string]string{
			store.Waiting: "Waiting for you", store.Expired: "Expired, not sent", store.Sending: "Being sent", store.Sent: "Sent",
			store.Failed: "Not sent", store.Unsure: "May have been sent", store.Rejected: "Rejected", store.Replaced: "Replaced by a newer one",
			store.Rewrite: "Waiting for the new version",
		}[s]
	},
}).ParseFS(assets, "page.html"))

func (p *Page) Handler() http.Handler {
	rand.Read(p.secret[:]) // never fails
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.list)
	mux.HandleFunc("GET /{id}", p.show)
	mux.HandleFunc("GET /{id}/html", p.html)
	mux.HandleFunc("GET /{id}/file/{file}", p.file)
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, assets, "style.css") })
	mux.HandleFunc("POST /{id}/send", p.decide(p.send))
	mux.HandleFunc("POST /{id}/reject", p.decide(func(r *http.Request, id int64) error {
		return p.Store.Reject(r.Context(), id, who(r), note(r))
	}))
	mux.HandleFunc("POST /{id}/rewrite", p.decide(func(r *http.Request, id int64) error {
		if note(r) == "" {
			return errNoNote
		}
		return p.Store.Rewrite(r.Context(), id, who(r), note(r))
	}))
	mux.HandleFunc("POST /{id}/was-sent", p.decide(func(r *http.Request, id int64) error { return p.Store.WasSent(r.Context(), id) }))
	p.senders(mux)
	// Refuses a POST that another site's page makes the browser send.
	sameOrigin := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; frame-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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

var errNoNote = errors.New("nothing says what to change")

// who is the owner's sub: Handler has let nobody else in.
func who(r *http.Request) string { return r.Header.Get("X-Forwarded-User") }

func note(r *http.Request) string {
	n := []rune(strings.TrimSpace(mailmsg.Shown(mailmsg.Clean(r.PostFormValue("note")))))
	return string(n[:min(len(n), maxNote)])
}

type view struct {
	Said, Sender, Signed, Token string
	Sealed                      bool // it goes, or went, out encrypted
	Items                       []store.Item
	Strangers                   []store.Stranger
	Stranger                    *store.Stranger
	Senders                     []store.Sender
	List                        bool // the page of senders
	Held                        []store.Held
	Item                        *store.Item
	Letter                      *store.Full
	Links                       []rich.Link
	Open, Send, Reject, Settle  bool
	Before                      *store.Item // the version that this one replaces
	Files                       bool        // the two have different files
	Late                        bool        // the new version should have been there by now
	Asleep                      bool        // the agent can't be told: its computer doesn't ask for news
}

func (p *Page) render(w http.ResponseWriter, code int, v view) {
	v.Sender, v.Signed = p.Sender, p.Signed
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

func (p *Page) list(w http.ResponseWriter, r *http.Request) { p.overview(w, r, http.StatusOK, "") }

func (p *Page) overview(w http.ResponseWriter, r *http.Request, code int, said string) {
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
	strangers, err := p.Store.Strangers(r.Context(), maxRows, 0)
	if err != nil {
		p.away(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Refresh", "10") // nothing on this page can be lost
	}
	p.render(w, code, view{Said: said, Items: items, Held: held, Strangers: strangers})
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
	// The page that waited for a new version goes on to it. Asked for in any other way, the
	// old version stays readable.
	if r.Method == http.MethodGet && item.ReplacedBy != 0 && r.URL.Query().Has("next") {
		http.Redirect(w, r, fmt.Sprintf("/%d", item.ReplacedBy), http.StatusSeeOther)
		return
	}
	v := view{Said: said, Item: item, Token: p.token(r, id)}
	if item.State == store.Rewrite {
		// No script: the browser asks again. The page has no field that could be lost.
		every := 3
		if item.DecidedAt != nil && time.Since(*item.DecidedAt) > waitsLong {
			v.Late, every = true, 30
		}
		v.Asleep = item.ReportedAt == nil && time.Since(p.Store.AskedForNews()) > asleep
		w.Header().Set("Refresh", fmt.Sprintf("%d; url=/%d?next", every, id))
	}
	if item.Replaces != 0 {
		if v.Before, err = p.Store.Request(r.Context(), item.Replaces); err != nil {
			p.away(w, r, err)
			return
		}
		v.Files = !slices.EqualFunc(item.Files, v.Before.Files, func(a, b store.File) bool {
			return a.Name == b.Name && a.Type == b.Type && a.Size == b.Size
		})
	}
	inTime := time.Since(item.AskedAt) < 48*time.Hour
	switch item.State {
	case store.Waiting:
		v.Open, v.Send, v.Reject = true, true, true
	case store.Rewrite:
		v.Reject = true
	case store.Failed:
		v.Open, v.Send, v.Reject = true, inTime, true
	case store.Unsure:
		v.Open, v.Send, v.Settle = true, inTime, true
	}
	v.Sealed = p.Keys.Seals(item.To)
	if item.HTML != "" {
		if v.Links, err = rich.Links(item.HTML); err != nil {
			p.away(w, r, err)
			return
		}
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

// html shows the formatted mail for the frame on the page: the stored HTML, with its
// pictures put in. It runs and loads nothing.
func (p *Page) html(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	item, err := p.Store.Request(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || err == nil && item.HTML == "" {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		p.away(w, r, err)
		return
	}
	doc := item.HTML
	for _, f := range item.Files {
		cid := "cid:" + rich.ContentID(f.ID, p.Sender)
		if !f.Kept || !strings.Contains(doc, `"`+cid+`"`) {
			continue
		}
		_, data, err := p.Store.Content(r.Context(), id, f.ID)
		if err != nil {
			p.away(w, r, err)
			return
		}
		doc = strings.ReplaceAll(doc, `"`+cid+`"`, `"data:`+f.Type+";base64,"+base64.StdEncoding.EncodeToString(data)+`"`)
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; sandbox; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, doc)
}

// file shows a picture, or lets the owner download another file.
func (p *Page) file(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	n, err2 := strconv.ParseInt(r.PathValue("file"), 10, 64)
	if err != nil || err2 != nil {
		http.NotFound(w, r)
		return
	}
	f, data, err := p.Store.Content(r.Context(), id, n)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		p.away(w, r, err)
		return
	}
	how := "attachment"
	if files.Image(f.Type) {
		how = "inline"
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Type", f.Type)
	w.Header().Set("Content-Disposition", mime.FormatMediaType(how, map[string]string{"filename": f.Name}))
	w.Write(data)
}

// token ties a form to this person and to what it is about: a request's id, or a name for
// something else.
func (p *Page) token(r *http.Request, about any) string {
	m := hmac.New(sha256.New, p.secret[:])
	fmt.Fprintf(m, "%v %s", about, r.Header.Get("X-Forwarded-User"))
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
		case errors.Is(err, errNoNote):
			p.one(w, r, http.StatusBadRequest, id, "Nothing was done: write what should change.")
		case errors.Is(err, store.ErrDayLimit):
			p.one(w, r, http.StatusTooManyRequests, id, "Not sent: the limit of mails for one day is reached.")
		case err != nil:
			p.away(w, r, err)
		default:
			// Every hour it is done anyway.
			if err := p.Store.DropFiles(context.WithoutCancel(r.Context())); err != nil {
				p.Log.Error("outbox: files not deleted", "id", id, "err", err)
			}
			http.Redirect(w, r, fmt.Sprintf("/%d", id), http.StatusSeeOther)
		}
	}
}

// send sends the stored mail. It goes on when the browser hangs up, so that how it ended
// is always noted.
func (p *Page) send(r *http.Request, id int64) error {
	ctx := context.WithoutCancel(r.Context())
	item, err := p.Store.StartSending(ctx, id, who(r))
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
	mail := smtpout.Mail{Subject: item.Subject, Body: item.Body, HTML: item.HTML,
		MessageID: item.MessageID, InReplyTo: item.InReplyTo, Refs: item.Refs}
	if p.Keys.Seals(item.To) {
		mail.Seal = p.Keys.Seal
	}
	for _, f := range item.Files {
		_, data, err := p.Store.Content(ctx, item.ID, f.ID)
		if err != nil {
			p.Log.Error("outbox: an attachment", "id", item.ID, "file", f.ID, "err", err)
			return store.Failed, "The attachments can't be read, so nothing was sent."
		}
		file := smtpout.File{Name: f.Name, Type: f.Type, Data: data}
		if cid := rich.ContentID(f.ID, p.Sender); strings.Contains(item.HTML, `"cid:`+cid+`"`) {
			file.ID = cid
		}
		mail.Files = append(mail.Files, file)
	}
	find, cancel := context.WithTimeout(ctx, lookup)
	defer cancel()
	to, err := p.Contacts.To(find, item.To)
	if err != nil {
		p.Log.Error("outbox: no reverse alias", "id", item.ID, "err", err)
		return store.Failed, "SimpleLogin gave no way to this address: " + err.Error()
	}
	err = p.Relay.Send(ctx, to, mail)
	if err == nil {
		return store.Sent, ""
	}
	if errors.Is(err, smtpout.ErrSigning) {
		p.Log.Error("outbox: not signed, so not sent", "id", item.ID, "err", err)
		return store.Failed, "It can't be signed or encrypted, so nothing was sent. Has a key expired?"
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
