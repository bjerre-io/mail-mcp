package outbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/pgtest"
	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"github.com/bjerre-io/mail-mcp/internal/smtpout"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

type world struct {
	mu       sync.Mutex
	asked    []string
	sent     []smtpout.Mail
	noAlias  error
	notTaken error
}

func (w *world) To(_ context.Context, real string) (simplelogin.Recipient, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, real)
	return simplelogin.Recipient{}, w.noAlias
}

func (w *world) Send(_ context.Context, _ simplelogin.Recipient, m smtpout.Mail) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sent = append(w.sent, m)
	return w.notTaken
}

type site struct {
	page *Page
	t    *testing.T
	h    http.Handler
	db   *store.Store
	w    *world
	log  bytes.Buffer
}

func start(t *testing.T) *site {
	t.Helper()
	db, err := store.Open(t.Context(), pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	s := &site{t: t, db: db, w: &world{}}
	s.page = &Page{Store: db, Contacts: s.w, Relay: s.w, Owners: []string{"owner"}, Sender: "agent@example.net",
		Log: slog.New(slog.NewTextHandler(&s.log, nil))}
	s.h = s.page.Handler()
	return s
}

func (s *site) ask(r store.Request) string {
	s.t.Helper()
	if r.To == "" {
		r.To = "ann@example.org"
	}
	id, err := s.db.Ask(s.t.Context(), r)
	if err != nil {
		s.t.Fatal(err)
	}
	return "/" + itoa(id)
}

func itoa(n int64) string { return string(rune('0' + n)) } // the tests have fewer than ten

func (s *site) do(method, path string, form url.Values, headers ...string) (int, string) {
	s.t.Helper()
	r := httptest.NewRequest(method, "https://outbox.example.com"+path, strings.NewReader(form.Encode()))
	r.Header.Set("X-Forwarded-User", "owner")
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Del(headers[i])
		if headers[i+1] != "" {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Body)
	return w.Code, string(b)
}

var tokens = regexp.MustCompile(`name="token" value="([0-9a-f]{64})"`)

func (s *site) token(path string) url.Values {
	s.t.Helper()
	_, body := s.do("GET", path, nil)
	m := tokens.FindStringSubmatch(body)
	if m == nil {
		s.t.Fatalf("no form: %s", body)
	}
	return url.Values{"token": {m[1]}}
}

func (s *site) state(path, want string) string {
	s.t.Helper()
	code, body := s.do("GET", path, nil)
	if code != 200 || !strings.Contains(body, "<h1>"+want+"</h1>") {
		s.t.Fatalf("want %s: %d %s", want, code, body)
	}
	return body
}

func TestSend(t *testing.T) {
	s := start(t)
	one := s.ask(store.Request{Subject: "Lunch <b>", Body: "Friday?\n<script>alert(1)</script>", MessageID: "<1@example.net>"})
	body := s.state(one, "Waiting for you")
	for _, want := range []string{"ann@example.org", "Lunch &lt;b&gt;", "Friday?\n&lt;script&gt;", "First mail to this address", "agent@example.net"} {
		if !strings.Contains(body, want) {
			t.Errorf("not shown: %s", want)
		}
	}
	form := s.token(one)
	if len(s.w.sent)+len(s.w.asked) != 0 {
		t.Fatal("looking at it did something")
	}
	// Two clicks at once.
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { s.do("POST", one+"/send", form) })
	}
	wg.Wait()
	if len(s.w.sent) != 1 || s.w.asked[0] != "ann@example.org" || !reflect.DeepEqual(s.w.sent[0], smtpout.Mail{Subject: "Lunch <b>",
		Body: "Friday?\n<script>alert(1)</script>", MessageID: "<1@example.net>"}) {
		t.Fatalf("sent %v to %v", s.w.sent, s.w.asked)
	}
	if body := s.state(one, "Sent"); strings.Contains(body, "<form") {
		t.Error("a sent mail still has buttons")
	}
	if code, _ := s.do("POST", one+"/send", form); code != 409 || len(s.w.sent) != 1 {
		t.Errorf("sent again: %d", code)
	}
	if log := s.log.String(); strings.Contains(log, "ann@") || strings.Contains(log, "Lunch") || strings.Contains(log, "Friday") {
		t.Errorf("the log: %s", log)
	}
}

func TestWhoAndHow(t *testing.T) {
	s := start(t)
	one, two := s.ask(store.Request{Subject: "One"}), s.ask(store.Request{Subject: "Two"})
	good := s.token(one)
	for name, c := range map[string]struct {
		path string
		form url.Values
		head []string
		want int
	}{
		"nobody":            {one + "/send", good, []string{"X-Forwarded-User", ""}, 403},
		"another person":    {one + "/send", good, []string{"X-Forwarded-User", "other"}, 403},
		"no token":          {one + "/send", nil, nil, 403},
		"a wrong token":     {one + "/send", url.Values{"token": {strings.Repeat("0", 64)}}, nil, 403},
		"the other's token": {two + "/send", good, nil, 403},
		"another site":      {one + "/send", good, []string{"Sec-Fetch-Site", "cross-site"}, 403},
		"a sister site":     {one + "/send", good, []string{"Sec-Fetch-Site", "same-site"}, 403},
		"old browser":       {one + "/send", good, []string{"Sec-Fetch-Site", "", "Origin", "https://evil.example.com"}, 403},
		"reject, no token":  {one + "/reject", nil, nil, 403},
		"sent, no token":    {one + "/was-sent", nil, nil, 403},
	} {
		if code, _ := s.do("POST", c.path, c.form, c.head...); code != c.want {
			t.Errorf("%s: %d", name, code)
		}
	}
	for path, want := range map[string]int{one + "/send": 405, "/99": 404, "/x": 404, "/": 200} {
		if code, _ := s.do("GET", path+"?token="+good.Get("token"), nil); code != want {
			t.Errorf("GET %s: %d", path, code)
		}
	}
	if code, body := s.do("GET", one, nil, "X-Forwarded-User", "other"); code != 403 || strings.Contains(body, "One") {
		t.Errorf("another person reads: %d", code)
	}
	s.state(one, "Waiting for you")
	s.state(two, "Waiting for you")
	if len(s.w.sent)+len(s.w.asked) != 0 {
		t.Errorf("sent: %v", s.w.sent)
	}

	form := s.token(one)
	form.Set("note", "Shorter,\u202e please <b>")
	if code, _ := s.do("POST", one+"/reject", form); code != 303 {
		t.Errorf("reject: %d", code)
	}
	if body := s.state(one, "Rejected"); !strings.Contains(body, "Shorter, please &lt;b&gt;") {
		t.Error("the note isn't there")
	}
	if code, _ := s.do("POST", one+"/send", form); code != 409 || len(s.w.sent) != 0 {
		t.Error("a rejected mail was sent")
	}
}

// Nothing on the way may change what the owner reads.
func TestUnchanged(t *testing.T) {
	s := start(t)
	one := s.ask(store.Request{Subject: "One"})
	for _, path := range []string{"/", one, "/99"} {
		r := httptest.NewRequest("GET", "https://outbox.example.com"+path, nil)
		r.Header.Set("X-Forwarded-User", "owner")
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, r)
		if got := w.Header().Get("Cache-Control"); got != "no-store, no-transform" {
			t.Errorf("%s: %q", path, got)
		}
	}
}

func TestTrouble(t *testing.T) {
	s := start(t)
	one := s.ask(store.Request{Subject: "One"})
	s.w.noAlias = errors.New("simplelogin: refused (403)")
	s.do("POST", one+"/send", s.token(one))
	if body := s.state(one, "Not sent"); !strings.Contains(body, "refused (403)") || len(s.w.sent) != 0 {
		t.Error("sent without a reverse alias, or no reason")
	}
	s.w.noAlias, s.w.notTaken = nil, &textproto.Error{Code: 550, Msg: "no ann@example.org"}
	s.do("POST", one+"/send", s.token(one))
	s.state(one, "Not sent")
	s.w.notTaken = unsure(t)
	s.do("POST", one+"/send", s.token(one))
	if body := s.state(one, "May have been sent"); !strings.Contains(body, "Send again") || strings.Contains(body, "/reject") {
		t.Error("the wrong buttons")
	}
	s.do("POST", one+"/was-sent", s.token(one))
	s.state(one, "Sent")
	if strings.Contains(s.log.String(), "ann@") {
		t.Errorf("the log: %s", s.log.String())
	}
}

// unsure is what the sending code says when the relay hangs up after the mail.
func unsure(t *testing.T) error {
	t.Helper()
	return fmt.Errorf("x: %w", &smtpout.Unsure{Err: io.ErrUnexpectedEOF})
}

func TestLetterAndHeld(t *testing.T) {
	s := start(t)
	save := func(subject, body, quarantine string) int64 {
		p, err := mailmsg.Parse([]byte("From: Eve <e_1@simplelogin.co>\r\nSubject: " + subject + "\r\n\r\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		id, _, err := s.db.Save(t.Context(), store.Mail{Quarantine: quarantine, Parsed: p, Raw: []byte(subject)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	old := save("Question", "What <i>time</i>?"+strings.Repeat("y", oldShown), "")
	save("Blocked <u>", "", "not a forwarded mail")
	one := s.ask(store.Request{Subject: "Re: Question", Answers: old})
	if body := s.state(one, "Waiting for you"); !strings.Contains(body, "What &lt;i&gt;time") || !strings.Contains(body, "…") {
		t.Error("the answered mail isn't there, or not escaped")
	}
	if _, body := s.do("GET", "/", nil); !strings.Contains(body, "Blocked &lt;u&gt;") || !strings.Contains(body, "not a forwarded mail") || !strings.Contains(body, "Re: Question") {
		t.Errorf("the list: %s", body)
	}
}
