package wait

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fake struct {
	mu      sync.Mutex
	arrived chan struct{}
	news    bool
	again   time.Duration
	err     error
	hasKey  bool
}

func (f *fake) CheckWaitKey(_ context.Context, key string) (bool, error) { return key == "right", nil }
func (f *fake) HasWaitKey(context.Context) (bool, error)                 { return f.hasKey, nil }
func (f *fake) Arrived() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.arrived
}

func (f *fake) Announce(context.Context) (bool, time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.again > 0 {
		again := f.again
		f.again = 0
		return false, again, nil
	}
	news := f.news
	f.news = false
	return news, 0, f.err
}

func (f *fake) deliver() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.news = true
	close(f.arrived)
	f.arrived = make(chan struct{})
}

func ask(h http.Handler, ctx context.Context, key, query string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", Path+query, nil).WithContext(ctx)
	r.Header.Set(Header, key)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func setup(t *testing.T) (*fake, *Handler, *bytes.Buffer, context.CancelFunc) {
	var log bytes.Buffer
	f := &fake{arrived: make(chan struct{})}
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	return f, New(ctx, f, slog.New(slog.NewTextHandler(&log, nil))), &log, stop
}

func TestAnswers(t *testing.T) {
	f, h, _, _ := setup(t)
	f.news = true
	for _, key := range []string{"", "wrong"} {
		if w := ask(h, t.Context(), key, "?wait=0"); w.Code != 401 {
			t.Errorf("key %q: %d", key, w.Code)
		}
	}
	for _, q := range []string{"?wait=x", "?wait=-1", "?wait=1.5"} {
		if w := ask(h, t.Context(), "right", q); w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	if w := ask(h, t.Context(), "right", ""); w.Code != 200 || w.Body.String() != "new-mail" {
		t.Errorf("news: %d %q", w.Code, w.Body)
	}
	begin := time.Now()
	if w := ask(h, t.Context(), "right", "?wait=1"); w.Code != 204 || w.Body.Len() != 0 || time.Since(begin) < 900*time.Millisecond {
		t.Errorf("nothing: %d %q after %v", w.Code, w.Body, time.Since(begin))
	}
	f.err = errors.New("database down")
	if w := ask(h, t.Context(), "right", "?wait=1"); w.Code != 503 || strings.Contains(w.Body.String(), "database") {
		t.Errorf("failure: %d %q", w.Code, w.Body)
	}
}

func TestWaiting(t *testing.T) {
	f, h, _, stop := setup(t)
	answers := make(chan *httptest.ResponseRecorder, parallel)
	start := func(ctx context.Context) {
		go func() { answers <- ask(h, ctx, "right", "?wait=50") }()
	}
	full := func(n int) {
		t.Helper()
		for i := 0; len(h.slots) != n; i++ {
			if i == 200 {
				t.Fatalf("%d wait, want %d", len(h.slots), n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	got := func(what string, code int) {
		t.Helper()
		select {
		case w := <-answers:
			if w.Code != code {
				t.Errorf("%s: %d", what, w.Code)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s: no answer within a second", what)
		}
	}

	start(t.Context())
	full(1)
	f.deliver()
	got("a mail arrives", 200)

	f.again = 100 * time.Millisecond
	f.news = true
	start(t.Context())
	got("too early at first", 200)

	callers, hangUp := context.WithCancel(t.Context())
	for range parallel {
		start(callers)
	}
	full(parallel)
	if w := ask(h, t.Context(), "right", "?wait=50"); w.Code != 429 {
		t.Errorf("one too many: %d", w.Code)
	}
	hangUp()
	full(0)
	for range parallel {
		<-answers
	}

	start(t.Context())
	full(1)
	stop()
	got("shutdown", 204)
}

func TestNobodyAsks(t *testing.T) {
	f, h, log, _ := setup(t)
	now := time.Now()
	h.check(now.Add(time.Hour))
	if log.Len() > 0 {
		t.Errorf("there is no key, but: %s", log)
	}
	f.hasKey = true
	h.check(now.Add(10 * time.Minute))
	if log.Len() > 0 {
		t.Errorf("too early: %s", log)
	}
	h.check(now.Add(16 * time.Minute))
	h.check(now.Add(20 * time.Minute))
	if n := strings.Count(log.String(), "nobody"); n != 1 {
		t.Errorf("logged %d times: %s", n, log)
	}
	ask(h, t.Context(), "right", "?wait=0")
	ask(h, t.Context(), "right", "?wait=0")
	if n := strings.Count(log.String(), "again"); n != 1 {
		t.Errorf("logged %d times: %s", n, log)
	}
}
