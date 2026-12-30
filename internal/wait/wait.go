// Package wait is /mail-wait: a script on the agent's computer asks whether there is new
// mail, and the request is held until there is some or its time is up.
//
//	GET /mail-wait?wait=25   X-Mail-Wait-Key: mw_...
//	200 new-mail             there is, or the owner decided on a request: wake the agent
//	204                      nothing yet: ask again
//
// The answer is only yes or no. Whoever writes a mail can't put a word into it, and the
// key opens nothing else.
package wait

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	Header = "X-Mail-Wait-Key"
	Path   = "/mail-wait"

	defaultHold = 25
	maxHold     = 50 // seconds; Cloudflare gives up after about 100, the server's ReadTimeout is 60
	parallel    = 4
	quietAfter  = 15 * time.Minute
)

type Store interface {
	CheckWaitKey(ctx context.Context, key string) (bool, error)
	HasWaitKey(ctx context.Context) (bool, error)
	Arrived() <-chan struct{}
	Announce(ctx context.Context) (news bool, again time.Duration, err error)
}

type Handler struct {
	stop  context.Context
	store Store
	log   *slog.Logger
	slots chan struct{}

	mu    sync.Mutex
	last  time.Time // when somebody last asked
	quiet bool      // it has been logged that nobody asks
}

// New returns the handler. When stop ends, it answers all who wait at once.
func New(stop context.Context, s Store, log *slog.Logger) *Handler {
	return &Handler{stop: stop, store: s, log: log, slots: make(chan struct{}, parallel), last: time.Now()}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	ok, err := h.store.CheckWaitKey(ctx, r.Header.Get(Header))
	if err != nil {
		h.failed(ctx, w, err)
		return
	}
	if !ok {
		http.Error(w, "wrong key", http.StatusUnauthorized)
		return
	}
	hold := defaultHold
	if v := r.URL.Query().Get("wait"); v != "" {
		if hold, err = strconv.Atoi(v); err != nil || hold < 0 {
			http.Error(w, "wait has to be a number of seconds", http.StatusBadRequest)
			return
		}
	}
	h.asked(time.Now())
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "too many wait already", http.StatusTooManyRequests)
		return
	}

	over := time.NewTimer(time.Duration(min(hold, maxHold)) * time.Second)
	defer over.Stop()
	for {
		arrived := h.store.Arrived() // before looking, so that nothing falls in between
		news, again, err := h.store.Announce(ctx)
		if err != nil {
			h.failed(ctx, w, err)
			return
		}
		if news {
			h.log.Info("mail-wait: there is news")
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "new-mail")
			return
		}
		var early <-chan time.Time
		if again > 0 {
			early = time.After(again)
		}
		select {
		case <-arrived:
		case <-early:
		case <-over.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-h.stop.Done():
			w.WriteHeader(http.StatusNoContent)
			return
		case <-ctx.Done(): // the caller has gone
			return
		}
	}
}

func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, err error) {
	if ctx.Err() == nil {
		h.log.Error("mail-wait", "err", err)
	}
	http.Error(w, "try again", http.StatusServiceUnavailable)
}

func (h *Handler) asked(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.quiet {
		h.log.Info("mail-wait: somebody asks for new mail again")
	}
	h.last, h.quiet = now, false
}

// Watch logs once when nobody has asked for a while although there is a key: then the
// agent hears of new mail only when it looks by itself.
func (h *Handler) Watch(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case now := <-t.C:
			h.check(now)
		case <-h.stop.Done():
			return
		}
	}
}

func (h *Handler) check(now time.Time) {
	if has, err := h.store.HasWaitKey(h.stop); err != nil || !has {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.quiet && now.Sub(h.last) >= quietAfter {
		h.quiet = true
		h.log.Warn("mail-wait: nobody has asked for new mail", "minutes", int(quietAfter.Minutes()))
	}
}
