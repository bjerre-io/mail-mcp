package outbox

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

// Whose mail the agent sees: the mails that wait because of their sender, and the list.

const (
	outOfDate = "This page was out of date, so nothing was done. Please decide again."
	theList   = "senders" // what the list's forms are about
)

func (p *Page) senders(mux *http.ServeMux) {
	mux.HandleFunc("GET /waiting/mail/{id}", p.stranger)
	mux.HandleFunc("POST /waiting/mail/{id}/let-in", p.settle(func(ctx context.Context, id int64) error { return p.Store.DecideSender(ctx, id, false) }))
	mux.HandleFunc("POST /waiting/mail/{id}/block", p.settle(func(ctx context.Context, id int64) error { return p.Store.DecideSender(ctx, id, true) }))
	mux.HandleFunc("POST /waiting/mail/{id}/once", p.settle(p.Store.ShowOnce))
	mux.HandleFunc("POST /waiting/mail/{id}/dismiss", p.settle(p.Store.Dismiss))
	mux.HandleFunc("GET /senders", func(w http.ResponseWriter, r *http.Request) { p.known(w, r, http.StatusOK, "") })
	mux.HandleFunc("POST /senders/let-in", p.change(func(ctx context.Context, s string) error { return p.Store.SetSender(ctx, s, false) }))
	mux.HandleFunc("POST /senders/block", p.change(func(ctx context.Context, s string) error { return p.Store.SetSender(ctx, s, true) }))
	mux.HandleFunc("POST /senders/forget", p.change(p.Store.ForgetSender))
}

func aboutMail(id int64) string { return fmt.Sprintf("mail %d", id) }

func (p *Page) stranger(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	m, err := p.Store.Stranger(r.Context(), id, oldShown)
	if errors.Is(err, store.ErrNotFound) {
		p.overview(w, r, http.StatusNotFound, "This mail doesn't wait any more.")
		return
	}
	if err != nil {
		p.away(w, r, err)
		return
	}
	p.render(w, http.StatusOK, view{Stranger: m, Token: p.token(r, aboutMail(id))})
}

// signed reports whether the form came from a page of this person's about this.
func (p *Page) signed(w http.ResponseWriter, r *http.Request, about string) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	return hmac.Equal([]byte(r.PostFormValue("token")), []byte(p.token(r, about)))
}

// settle decides on a waiting mail and goes back to the overview.
func (p *Page) settle(f func(context.Context, int64) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if !p.signed(w, r, aboutMail(id)) {
			p.overview(w, r, http.StatusForbidden, outOfDate)
			return
		}
		switch err := f(r.Context(), id); {
		case errors.Is(err, store.ErrState):
			p.overview(w, r, http.StatusConflict, "Nothing was done: this mail doesn't wait any more.")
		case err != nil:
			p.away(w, r, err)
		default:
			http.Redirect(w, r, "/", http.StatusSeeOther)
		}
	}
}

func (p *Page) known(w http.ResponseWriter, r *http.Request, code int, said string) {
	all, err := p.Store.Senders(r.Context())
	if err != nil {
		p.away(w, r, err)
		return
	}
	p.render(w, code, view{Said: said, List: true, Senders: all, Token: p.token(r, theList)})
}

// change changes the list and shows it again.
func (p *Page) change(f func(context.Context, string) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.signed(w, r, theList) {
			p.known(w, r, http.StatusForbidden, outOfDate)
			return
		}
		sender := strings.ToLower(strings.TrimSpace(r.PostFormValue("sender")))
		// A domain is right if an address on it would be.
		if !simplelogin.Plain(sender) && !(strings.HasPrefix(sender, "@") && simplelogin.Plain("x"+sender)) {
			p.known(w, r, http.StatusBadRequest, "Nothing was done: that is neither an address nor a domain like @example.org.")
			return
		}
		switch err := f(r.Context(), sender); {
		case errors.Is(err, store.ErrState):
			p.known(w, r, http.StatusConflict, "Nothing was done: this sender isn't on the list any more.")
		case err != nil:
			p.away(w, r, err)
		default:
			http.Redirect(w, r, "/senders", http.StatusSeeOther)
		}
	}
}
