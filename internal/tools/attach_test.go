package tools

import (
	"regexp"
	"strings"
	"testing"

	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
)

func TestAttaching(t *testing.T) {
	db := mailbox(t)
	s := connectOut(t, db, &Outbox{Store: db, Contacts: &book{Client: simplelogin.Client{Domains: []string{"simplelogin.co"}}},
		URL: "https://outbox.example.com", Sender: "agent@example.net", Upload: "https://api.example.com/mail-attach"})
	send := func(args map[string]any) (string, bool) {
		args["to"], args["subject"] = "ann@example.org", "S"
		if args["text"] == nil {
			args["text"] = "Hi"
		}
		return s.call("mail_request_send", args)
	}
	a, failed := s.call("mail_attach", map[string]any{"filename": "../otter.png", "content_type": "image/png"})
	key := regexp.MustCompile(`ma_[A-Za-z0-9_-]{43}`).FindString(a)
	if failed || key == "" || !strings.Contains(a, `Attachment 1, "otter.png"`) || !strings.Contains(a, "https://api.example.com/mail-attach") {
		t.Fatal(a)
	}
	if a, failed := send(map[string]any{"attachments": []int{1}}); !failed || !strings.Contains(a, "not uploaded") {
		t.Error(a)
	}
	if err := db.Uploaded(t.Context(), key, []byte("\x89PNG\r\n\x1a\n")); err != nil {
		t.Fatal(err)
	}
	ics := map[string]any{"filename": "party.ics", "content_type": "text/calendar", "text": "BEGIN:VCALENDAR\nEND:VCALENDAR\n"}
	for name, args := range map[string]map[string]any{
		"html":                {"text": "<b>x</b>", "format": "markdown"},
		"a picture elsewhere": {"text": "![x](https://evil.example/x.png)", "format": "markdown", "attachments": []int{1}},
		"another format":      {"format": "html"},
		"the same file twice": {"attachments": []int{1, 1}},
		"two of one name":     {"files": []any{ics, ics}},
		"a program":           {"files": []any{map[string]any{"filename": "a.sh", "content_type": "text/plain", "text": "x"}}},
		"a picture as text":   {"files": []any{map[string]any{"filename": "a.png", "content_type": "image/png", "text": "x"}}},
		"six files":           {"files": []any{ics, ics, ics, ics, ics, ics}},
	} {
		if a, failed := send(args); !failed || !strings.Contains(a, "Not possible") {
			t.Errorf("%s: %s", name, a)
		}
	}
	a, failed = send(map[string]any{"text": "**Hi**\n\n![Our otter](otter.png)", "format": "markdown", "attachments": []int{1}, "files": []any{ics}})
	if failed {
		t.Fatal(a)
	}
	i, err := db.Request(t.Context(), 1)
	if err != nil || i.Body != "**Hi**\n\n![Our otter](otter.png)" || !strings.Contains(i.HTML, `<strong>Hi</strong>`) ||
		!strings.Contains(i.HTML, `src="cid:file1@example.net"`) || len(i.Files) != 2 {
		t.Fatalf("%+v, %v", i, err)
	}
	if _, data, err := db.Content(t.Context(), 1, i.Files[1].ID); err != nil || string(data) != "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n" {
		t.Errorf("%q, %v", data, err)
	}
	if a, _ := s.call("outbox_status", nil); !strings.Contains(a, "attachment_count=2") {
		t.Error(a)
	}
	if log := s.log.String(); strings.Contains(log, "otter") || strings.Contains(log, key) {
		t.Errorf("the log: %s", log)
	}
}
