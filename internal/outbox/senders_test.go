package outbox

import (
	"net/url"
	"strings"
	"testing"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

func TestSenders(t *testing.T) {
	s := start(t)
	s.db.HoldUnknown = true
	save := func(from, subject string, warned bool) string {
		m, err := s.db.Save(t.Context(), store.Mail{Sender: from, Warned: warned, Raw: []byte(subject),
			Parsed: &mailmsg.Message{From: "Boss <b_1@simplelogin.co>", Subject: subject, Text: "Hello <img src=x>"}})
		if err != nil {
			t.Fatal(err)
		}
		return "/waiting/mail/" + itoa(m.ID)
	}
	post := func(path string, form url.Values, want int, headers ...string) string {
		t.Helper()
		code, body := s.do("POST", path, form, headers...)
		if code != want {
			t.Errorf("%s: %d, want %d: %s", path, code, want, body)
		}
		return body
	}
	overview := func() string { _, b := s.do("GET", "/", nil); return b }
	waiting := func() (n int) { n, _ = s.db.Waiting(t.Context()); return n }

	ann := save("ann@example.org", "One <u>", false)
	if b := overview(); !strings.Contains(b, "Waiting: unknown senders") || !strings.Contains(b, "One &lt;u&gt;") || !strings.Contains(b, "ann@example.org") ||
		strings.Contains(b, "Held back") {
		t.Errorf("the overview: %s", b)
	}
	code, body := s.do("GET", ann, nil)
	if code != 200 || !strings.Contains(body, "Hello &lt;img src=x&gt;") || !strings.Contains(body, `<dd class="to">ann@example.org</dd>`) || !strings.Contains(body, "Let this sender in") {
		t.Errorf("%d %s", code, body)
	}

	// Who may decide, and with which form.
	token := s.token(ann)
	post(ann+"/let-in", nil, 403)
	post(ann+"/let-in", token, 403, "X-Forwarded-User", "somebody")
	post(ann+"/let-in", token, 403, "Sec-Fetch-Site", "cross-site")
	bob := save("bob@example.org", "Two", false)
	post(bob+"/let-in", token, 403)
	post("/senders/forget", url.Values{"token": token["token"], "sender": {"ann@example.org"}}, 403)
	if waiting() != 2 {
		t.Fatal("something was decided")
	}
	post(ann+"/let-in", token, 303)
	if b := post(ann+"/block", token, 409); !strings.Contains(b, "doesn&#39;t wait") {
		t.Error(b)
	}
	if code, b := s.do("GET", ann, nil); code != 404 || strings.Contains(b, "Hello") {
		t.Error("a mail that doesn't wait is shown", code)
	}
	post(bob+"/once", s.token(bob), 303)
	cat := save("cat@example.org", "Three", false)
	post(cat+"/block", s.token(cat), 303)

	// One that may be forged says nothing about the address.
	fake := save("ann@example.org", "Four", true)
	if _, b := s.do("GET", fake, nil); strings.Contains(b, "/let-in") || strings.Contains(b, "/block") || !strings.Contains(b, "Possible forgery") {
		t.Error(b)
	}
	post(fake+"/let-in", s.token(fake), 409)
	post(fake+"/dismiss", s.token(fake), 303)
	if waiting() != 0 {
		t.Error("something still waits")
	}

	// The list.
	list := s.token("/senders")
	with := func(sender string) url.Values { return url.Values{"token": list["token"], "sender": {sender}} }
	post("/senders/let-in", with(" @Example.NET "), 303)
	for _, bad := range []string{"", "@", "example.net", "a b@example.net", "@example", "a@example.net, b@example.net", "%"} {
		post("/senders/let-in", with(bad), 400)
	}
	_, b := s.do("GET", "/senders", nil)
	if strings.Count(b, `class="sender"`) != 3 || !strings.Contains(b, "<b>@example.net</b>") || !strings.Contains(b, "<b>cat@example.org</b><br><small>Blocked") {
		t.Error(b)
	}
	post("/senders/forget", with("cat@example.org"), 303)
	post("/senders/forget", with("cat@example.org"), 409)
	if waiting() != 1 {
		t.Error("a mail that was blocked doesn't wait again")
	}
	if strings.Contains(s.log.String(), "example") {
		t.Error("an address in the log")
	}
}
