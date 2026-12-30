package tools

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

type book struct {
	simplelogin.Client // for Theirs
	asked              []string
	err                error
}

func (b *book) Behind(_ context.Context, alias, reverse string) (string, error) {
	b.asked = append(b.asked, alias+" "+reverse)
	return "Ann@example.org", b.err
}

func TestSendingTools(t *testing.T) {
	db := mailbox(t)
	b := &book{Client: simplelogin.Client{Domains: []string{"simplelogin.co"}}}
	s := connectOut(t, db, &Outbox{Store: db, Contacts: b, URL: "https://outbox.example.com", Sender: "agent@example.net"})
	tools, err := s.c.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range tools.Tools {
		names = append(names, x.Name)
	}
	if got := strings.Join(names, ","); got != "mail_attach,mail_attachment,mail_list,mail_read,mail_request_send,mail_search,mail_seen,mail_wait_key,outbox_status" {
		t.Error(got)
	}
	if a, _ := s.call("outbox_status", nil); a != "The outbox is empty." {
		t.Error(a)
	}

	// A new mail. Characters nobody would see are gone from what is stored.
	a, failed := s.call("mail_request_send", map[string]any{"to": " Bob@Example.org ", "subject": "Hello\r\nBcc: x@example.com", "text": "Dear\u202e Bob,\r\n\U000E0041bye\n"})
	if failed || !strings.Contains(a, "Nothing has been sent") || !strings.Contains(a, "https://outbox.example.com/1") {
		t.Fatal(a)
	}
	i, err := db.Request(t.Context(), 1)
	if err != nil || i.State != store.Waiting || i.To != "bob@example.org" || i.Subject != "Hello Bcc: x@example.com" || i.Body != "Dear Bob,\nbye" ||
		!strings.HasSuffix(i.MessageID, "@example.net>") {
		t.Fatalf("%+v, %v", i, err)
	}

	// An answer goes to who is behind the reverse alias, whatever the mail says.
	from := save(t, db, letter{subject: "Question", body: "?", alias: "shop@example.net"})
	replyTo := save(t, db, letter{subject: "RE: More", from: "\"A\" <ann_xyz@simplelogin.co>\r\nReply-To: \"L\" <list_1@simplelogin.co>\r\nMessage-ID: <m@example.org>\r\nReferences: <l@example.org> rubbish"})
	odd := save(t, db, letter{subject: "Odd", from: "<ann@example.org>"})
	hidden := save(t, db, letter{subject: "Hidden", quarantine: "x"})
	for _, id := range []int64{from, replyTo} {
		if a, failed := s.call("mail_request_send", map[string]any{"answers": id, "text": "Yes"}); failed {
			t.Fatal(a)
		}
	}
	if got := strings.Join(b.asked, ","); got != "shop@example.net ann_xyz@simplelogin.co,shop@example.net list_1@simplelogin.co" {
		t.Error(got)
	}
	i, _ = db.Request(t.Context(), 2)
	if i.To != "ann@example.org" || i.Subject != "Re: Question" || i.Answers != from {
		t.Errorf("%+v", i)
	}
	i, _ = db.Request(t.Context(), 3)
	if i.Subject != "RE: More" || i.InReplyTo != "<m@example.org>" || i.Refs != "<l@example.org> <m@example.org>" {
		t.Errorf("%+v", i)
	}

	for name, args := range map[string]map[string]any{
		"nobody":          {"subject": "s", "text": "t"},
		"both":            {"answers": from, "to": "a@example.org", "text": "t"},
		"no text":         {"to": "a@example.org", "subject": "s", "text": "\u200b \n"},
		"no subject":      {"to": "a@example.org", "text": "t"},
		"two":             {"to": "a@example.org, b@example.org", "subject": "s", "text": "t"},
		"a name":          {"to": "A <a@example.org>", "subject": "s", "text": "t"},
		"a reverse alias": {"to": "a_1@simplelogin.co", "subject": "s", "text": "t"},
		"too long":        {"to": "a@example.org", "subject": "s", "text": strings.Repeat("x", maxBody+1)},
		"a long subject":  {"to": "a@example.org", "subject": strings.Repeat("x", maxSubject+1), "text": "t"},
		"unknown mail":    {"answers": 99, "text": "t"},
		"hidden mail":     {"answers": hidden, "text": "t"},
		"odd sender":      {"answers": odd, "text": "t"},
		"unknown request": {"to": "a@example.org", "subject": "s", "text": "t", "replaces": 99},
	} {
		if a, failed := s.call("mail_request_send", args); !failed {
			t.Errorf("%s: %s", name, a)
		}
	}
	for _, err := range []error{simplelogin.ErrUnknown, errors.New("simplelogin: refused (500)")} {
		b.err = err
		if a, failed := s.call("mail_request_send", map[string]any{"answers": from, "text": "t"}); !failed {
			t.Errorf("%v: %s", err, a)
		}
	}

	if err := db.Reject(t.Context(), 1, "too short"); err != nil {
		t.Fatal(err)
	}
	if a, failed := s.call("mail_request_send", map[string]any{"to": "bob@example.org", "subject": "Hello", "text": "Longer", "replaces": 1}); failed {
		t.Error(a)
	}
	a, _ = s.call("outbox_status", nil)
	for _, want := range []string{"Request 1,", "replaced", `note: "too short"`, "answers mail", "Request 4,", "https://outbox.example.com/4"} {
		if !strings.Contains(a, want) {
			t.Errorf("no %s in %s", want, a)
		}
	}
	if strings.Contains(a, "Question") {
		t.Error("a sender's subject stands there as ours")
	}
	for _, word := range []string{"bob", "ann", "Hello", "Question", "Dear"} {
		if strings.Contains(s.log.String(), word) {
			t.Errorf("%s is in the log", word)
		}
	}
}
