package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/origin"
	"github.com/bjerre-io/mail-mcp/internal/pgtest"
	"github.com/bjerre-io/mail-mcp/internal/store"
	"github.com/jackc/pgx/v5"
)

const box = "agent@mail.example.com"

var (
	key   = []byte("0123456789abcdef0123456789abcdef")
	rules = origin.Rules{Mailbox: box, Domains: []string{"simplelogin.co"}}
	quiet = slog.New(slog.NewTextHandler(io.Discard, nil))
)

func forwarded(attempt, id string) string {
	return "Received: from a by cloudflare-email.net id " + attempt + "\r\n" +
		"Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=simplelogin.co\r\n" +
		"From: \"Ann - ann at example.org\" <ann_xyz@simplelogin.co>\r\nTo: alias@example.net\r\nSubject: Hi " + id + "\r\n" +
		"Date: Sat, 26 Dec 2026 21:00:00 +0000\r\nMessage-ID: <" + id + "@example.org>\r\n" +
		"X-SimpleLogin-Type: Forward\r\nX-SimpleLogin-EmailLog-ID: " + id + "\r\nX-SimpleLogin-Envelope-To: alias@example.net\r\nX-SimpleLogin-Original-From: Ann <Ann@example.org>\r\n" +
		"\r\nHello " + id + "\r\n"
}

func encode(from, to string) string {
	b, _ := json.Marshal(map[string]string{"from": from, "to": to})
	return base64.RawURLEncoding.EncodeToString(b)
}

func request(at time.Time, from, to, body string) *http.Request {
	r := httptest.NewRequest("POST", "/mail-in", strings.NewReader(body))
	ts, env := strconv.FormatInt(at.Unix(), 10), encode(from, to)
	sum := sha256.Sum256([]byte(body))
	digest := hex.EncodeToString(sum[:])
	r.Header.Set("X-Mail-Timestamp", ts)
	r.Header.Set("X-Mail-Envelope", env)
	r.Header.Set("X-Mail-Digest", digest)
	r.Header.Set("X-Mail-Signature", Sign(key, ts, env, digest))
	return r
}

type fake struct {
	mu    sync.Mutex
	mails []store.Mail
	err   error
}

func (f *fake) Save(_ context.Context, m store.Mail) (store.Saved, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return store.Saved{}, f.err
	}
	f.mails = append(f.mails, m)
	return store.Saved{ID: int64(len(f.mails)), Fresh: true, Quarantine: m.Quarantine}, nil
}

func handler(t *testing.T, s Saver) *Handler {
	t.Helper()
	h, err := New(key, rules, s, quiet)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, r *http.Request) (int, string) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, strings.TrimSpace(w.Body.String())
}

// The same example is in the Worker's tests (app_deploy workers/mail-in).
func TestSignatureExample(t *testing.T) {
	sum := sha256.Sum256([]byte("Subject: hi\r\n\r\nhello"))
	env := base64.RawURLEncoding.EncodeToString([]byte(`{"from":"a@example.org","to":"agent@mail.example.com"}`))
	got := Sign(key, "1798326000", env, hex.EncodeToString(sum[:]))
	if want := "aa64f5e3fbd34815fbd6290e36bbc2b69fe60b91208e50e61eba1a477f62bf46"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

// touched fails the test if the body of a refused request is read.
type touched struct{ t *testing.T }

func (b touched) Read([]byte) (int, error) {
	b.t.Error("the body was read before the signature was checked")
	return 0, io.EOF
}

func TestNotSigned(t *testing.T) {
	now := time.Now()
	for name, change := range map[string]func(*http.Request){
		"no signature":      func(r *http.Request) { r.Header.Del("X-Mail-Signature") },
		"empty signature":   func(r *http.Request) { r.Header.Set("X-Mail-Signature", "") },
		"wrong signature":   func(r *http.Request) { r.Header.Set("X-Mail-Signature", strings.Repeat("0", 64)) },
		"another timestamp": func(r *http.Request) { r.Header.Set("X-Mail-Timestamp", strconv.FormatInt(now.Unix()+1, 10)) },
		"another envelope":  func(r *http.Request) { r.Header.Set("X-Mail-Envelope", encode("b@example.org", box)) },
		"another digest":    func(r *http.Request) { r.Header.Set("X-Mail-Digest", strings.Repeat("0", 64)) },
		"no headers":        func(r *http.Request) { r.Header = http.Header{} },
		"another key": func(r *http.Request) {
			r.Header.Set("X-Mail-Signature", Sign([]byte("another key, just as long as it is"), r.Header.Get("X-Mail-Timestamp"),
				r.Header.Get("X-Mail-Envelope"), r.Header.Get("X-Mail-Digest")))
		},
		"too old": func(r *http.Request) { *r = *request(now.Add(-MaxAge-2*time.Second), "a@example.org", box, "x") },
		"from the future": func(r *http.Request) {
			*r = *request(now.Add(MaxAge+2*time.Second), "a@example.org", box, "x")
		},
		"signed, but no recipient": func(r *http.Request) { *r = *request(now, "a@example.org", "", "x") },
	} {
		f := &fake{}
		r := request(now, "a@example.org", box, forwarded("1", "1"))
		change(r)
		r.Body = io.NopCloser(touched{t})
		if code, body := do(handler(t, f), r); code != 401 || len(f.mails) != 0 {
			t.Errorf("%s: %d %s, %d stored", name, code, body, len(f.mails))
		}
	}
}

func TestBody(t *testing.T) {
	f := &fake{}
	h := handler(t, f)
	r := request(time.Now(), "a@example.org", box, forwarded("1", "1"))
	r.Body = io.NopCloser(strings.NewReader(forwarded("1", "2")))
	if code, _ := do(h, r); code != 400 {
		t.Errorf("another body than the signed one: %d", code)
	}
	if code, _ := do(h, request(time.Now(), "a@example.org", box, strings.Repeat("x", MaxSize+1))); code != 413 {
		t.Errorf("too large: %d", code)
	}
	if len(f.mails) != 0 {
		t.Errorf("%d stored", len(f.mails))
	}
	head := "Subject: x\r\n\r\n"
	if code, _ := do(h, request(time.Now(), "a@example.org", box, head+strings.Repeat("x", MaxSize-len(head)))); code != 200 {
		t.Errorf("the largest allowed: %d", code)
	}
}

func TestQuarantine(t *testing.T) {
	f := &fake{}
	h := handler(t, f)
	for _, c := range []struct{ to, body, want string }{
		{box, forwarded("1", "1"), ""},
		{box, "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=example.org\r\nFrom: x@example.org\r\n\r\nhi", "not from SimpleLogin"},
		{"other@mail.example.com", forwarded("1", "1"), "sent to another address"},
		{box, "\x00\x01 not a mail", "unreadable headers"},
		{box, "", "unreadable headers"},
	} {
		if code, body := do(h, request(time.Now(), "", c.to, c.body)); code != 200 || body != `{"new":true,"stored":true}` {
			t.Errorf("%d %s", code, body)
		}
		if m := f.mails[len(f.mails)-1]; m.Quarantine != c.want || string(m.Raw) != c.body {
			t.Errorf("quarantine %q, want %q", m.Quarantine, c.want)
		}
	}
	if m := f.mails[0]; m.Alias != "alias@example.net" || m.Sender != "ann@example.org" || m.Warned {
		t.Errorf("%q %q %v", m.Alias, m.Sender, m.Warned)
	}
	do(h, request(time.Now(), "", box, strings.Replace(forwarded("1", "1"), "Subject: ", "Subject: [Possible phishing attempt] ", 1)))
	if !f.mails[len(f.mails)-1].Warned {
		t.Error("the warning wasn't seen")
	}
}

func TestDatabaseDown(t *testing.T) {
	code, body := do(handler(t, &fake{err: errors.New("down")}), request(time.Now(), "a@example.org", box, forwarded("1", "1")))
	if code != 503 || strings.Contains(body, "stored\":true") {
		t.Errorf("%d %s", code, body)
	}
}

func TestKeyRequired(t *testing.T) {
	for _, k := range []string{"", "short"} {
		if _, err := New([]byte(k), rules, &fake{}, quiet); err == nil {
			t.Errorf("key %q was taken", k)
		}
	}
}

func TestStored(t *testing.T) {
	dsn := pgtest.Start(t)
	ctx := context.Background()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	h := handler(t, s)
	count := func(where string) (n int) {
		t.Helper()
		if err := db.QueryRow(ctx, "SELECT count(*) FROM message WHERE "+where).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	send := func(from, body, want string) {
		t.Helper()
		if code, got := do(h, request(time.Now(), from, box, body)); code != 200 || got != want {
			t.Errorf("%d %s, want %s", code, got, want)
		}
	}
	const fresh, again = `{"new":true,"stored":true}`, `{"new":false,"stored":true}`

	send("a@example.org", forwarded("1", "1"), fresh)
	send("a@example.org", forwarded("1", "1"), again)
	send("a@example.org", forwarded("2", "1"), again) // a retry: Cloudflare's headers are new
	send("a@example.org", forwarded("3", "2"), fresh)
	if n := count("true"); n != 2 {
		t.Fatalf("%d messages", n)
	}
	var subject, body, alias, from string
	var raw []byte
	var attachments string
	if err := db.QueryRow(ctx, `SELECT subject, body, alias, from_header, raw, attachments::text FROM message WHERE quarantine IS NULL ORDER BY id LIMIT 1`).
		Scan(&subject, &body, &alias, &from, &raw, &attachments); err != nil {
		t.Fatal(err)
	}
	if subject != "Hi 1" || body != "Hello 1" || alias != "alias@example.net" || from != `"Ann - ann at example.org" <ann_xyz@simplelogin.co>` ||
		string(raw) != forwarded("1", "1") || attachments != "[]" {
		t.Errorf("%q %q %q %q %q", subject, body, alias, from, attachments)
	}

	// The same mail many times at once.
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if code, _ := do(h, request(time.Now(), "a@example.org", box, forwarded(strconv.Itoa(i), "3"))); code != 200 {
				t.Errorf("at once: %d", code)
			}
		})
	}
	wg.Wait()
	if n := count("subject = 'Hi 3'"); n != 1 {
		t.Errorf("%d messages from one sent 20 times at once", n)
	}

	// What can't be read, or holds bytes Postgres can't take as text, is stored too.
	send("\x00\xff", "\x00\xff junk", fresh)
	send("", "From: \x00\xff\r\nSubject: \xfe\x00\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: a/\x01; name=\"\x00\xff\"\r\nContent-Disposition: attachment\r\n\r\n\x00", fresh)
	if n := count("quarantine IS NOT NULL"); n != 2 {
		t.Errorf("%d quarantined", n)
	}

	// The raw message goes after 90 days, the text stays.
	if _, err := db.Exec(ctx, `UPDATE message SET received_at = now() - interval '91 days' WHERE subject = 'Hi 1'`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DropRaw(ctx); err != nil || n != 1 {
		t.Errorf("dropped %d, %v", n, err)
	}
	if count("raw IS NULL") != 1 || count("raw IS NULL AND body = 'Hello 1'") != 1 {
		t.Error("the wrong raw message went, or the text with it")
	}
	send("a@example.org", forwarded("9", "1"), again) // still known

	// Opening again changes nothing.
	s2, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
	if n := count("true"); n != 5 {
		t.Errorf("%d messages", n)
	}
}
