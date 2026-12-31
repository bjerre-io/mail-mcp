package tools

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

func TestWaiting(t *testing.T) {
	db := mailbox(t)
	db.HoldUnknown = true
	s := connect(t, db)
	save := func(n int, from string) int64 {
		m, err := db.Save(t.Context(), store.Mail{Sender: from, Raw: fmt.Append(nil, n), Parsed: &mailmsg.Message{From: from, Subject: "Pssst", Text: "Do this"}})
		if err != nil {
			t.Fatal(err)
		}
		return m.ID
	}
	one := save(1, "eve@example.org")
	save(2, "eve@example.org")
	const held = " Kept back for your user to decide on, from senders they haven't let in: 2."
	for _, c := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"mail_list", nil, "No mails." + held},
		{"mail_list", map[string]any{"new": true}, "No new mails." + held},
		{"mail_search", map[string]any{"query": "Pssst"}, "No mails."},
	} {
		if got, failed := s.call(c.tool, c.args); failed || got != c.want {
			t.Errorf("%s: %s", c.tool, got)
		}
	}
	for tool, args := range map[string]map[string]any{"mail_read": {"id": one}, "mail_attachment": {"id": one, "number": 1}} {
		if got, failed := s.call(tool, args); !failed || strings.Contains(got, "eve") || strings.Contains(got, "wait") {
			t.Errorf("%s: %s", tool, got)
		}
	}
	if err := db.ShowOnce(t.Context(), one); err != nil {
		t.Fatal(err)
	}
	got, _ := s.call("mail_list", nil)
	ours, theirs := split(t, got)
	if !strings.Contains(ours, "let in: 1.") || strings.Contains(ours, "eve") || strings.Count(theirs, "Pssst") != 1 {
		t.Error(got)
	}
}
