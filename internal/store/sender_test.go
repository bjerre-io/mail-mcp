package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/bjerre-io/mail-mcp/internal/pgtest"
)

func opened(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func (s *Store) from(t *testing.T, m Mail) Saved {
	t.Helper()
	m.EnvelopeTo, m.Raw = "a@example.com", fmt.Appendf(nil, "Subject: %d\r\n\r\n", letters.Add(1))
	if m.Parsed == nil {
		m.Parsed = &mailmsg.Message{Text: "secret"}
	}
	r, err := s.Save(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUnknownSender(t *testing.T) {
	s := opened(t)
	ctx := t.Context()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	saved := func(m Mail, want string) int64 {
		t.Helper()
		r := s.from(t, m)
		if r.Quarantine != want {
			t.Errorf("%s: %q, want %q", m.Sender, r.Quarantine, want)
		}
		return r.ID
	}
	reason := func(id int64, want string) {
		t.Helper()
		var got string
		ok(s.pool.QueryRow(ctx, `SELECT coalesce(quarantine, '') FROM message WHERE id = $1`, id).Scan(&got))
		if got != want {
			t.Errorf("mail %d: %q, want %q", id, got, want)
		}
		if _, err := s.Read(ctx, id, 0, 10); (want == "") != (err == nil) {
			t.Errorf("mail %d (%s) for the agent: %v", id, want, err)
		}
	}

	// Off: as before, but a block counts.
	saved(Mail{Sender: "x@example.org"}, "")
	ok(s.SetSender(ctx, "Bad@example.org", true))
	saved(Mail{Sender: "bad@example.org"}, blocked)

	s.HoldUnknown = true
	ann := saved(Mail{Sender: "ann@example.org"}, Unknown)
	ann2 := saved(Mail{Sender: "ann@example.org"}, Unknown)
	bob := saved(Mail{Sender: "bob@example.org"}, Unknown)
	nobody := saved(Mail{}, Unknown)
	fake := saved(Mail{Sender: "ann@example.org", Warned: true}, Warned)
	saved(Mail{Sender: "ann@example.org", Quarantine: "not from SimpleLogin"}, "not from SimpleLogin")
	if n, err := s.Waiting(ctx); n != 5 || err != nil {
		t.Errorf("%d wait, %v", n, err)
	}
	if news, _, err := s.Announce(ctx); err != nil || !news { // the first one above
		t.Fatal(news, err)
	}
	s.do(t, `DELETE FROM wake`)
	if news, _, _ := s.Announce(ctx); news {
		t.Error("a waiting mail wakes the agent")
	}

	// One mail only, and that is news.
	bell := s.Arrived()
	ok(s.ShowOnce(ctx, bob))
	reason(bob, "")
	select {
	case <-bell:
	default:
		t.Error("the bell didn't ring")
	}
	if news, _, _ := s.Announce(ctx); !news {
		t.Error("a mail that was let through is no news")
	}
	saved(Mail{Sender: "bob@example.org"}, Unknown)

	// The sender, with all that waits, but not what may be forged.
	ok(s.DecideSender(ctx, ann, false))
	reason(ann, "")
	reason(ann2, "")
	reason(fake, Warned)
	saved(Mail{Sender: "ann@example.org"}, "")
	saved(Mail{Sender: "ann@example.org", Warned: true}, Warned)
	for _, id := range []int64{ann, fake, nobody, 999} {
		if err := s.DecideSender(ctx, id, true); !errors.Is(err, ErrState) {
			t.Errorf("mail %d decided on: %v", id, err)
		}
	}
	ok(s.Dismiss(ctx, nobody))
	reason(nobody, dismissed)
	if err := s.ShowOnce(ctx, nobody); !errors.Is(err, ErrState) {
		t.Error(err)
	}

	// Blocked, and unblocked again.
	cat := saved(Mail{Sender: "cat@example.net"}, Unknown)
	ok(s.DecideSender(ctx, cat, true))
	reason(cat, blocked)
	cat2 := saved(Mail{Sender: "cat@example.net", Warned: true}, blocked)
	ok(s.ForgetSender(ctx, "cat@example.net"))
	reason(cat, Unknown)
	reason(cat2, Warned)
	if err := s.ForgetSender(ctx, "cat@example.net"); !errors.Is(err, ErrState) {
		t.Error(err)
	}

	// A domain; an address on it counts more, and one below it isn't on it.
	ok(s.SetSender(ctx, "@example.net", false))
	reason(cat, "")
	reason(cat2, Warned)
	saved(Mail{Sender: "dog@example.net"}, "")
	saved(Mail{Sender: "dog@sub.example.net"}, Unknown)
	saved(Mail{Sender: "dog@notexample.net"}, Unknown)
	ok(s.SetSender(ctx, "dog@example.net", true))
	saved(Mail{Sender: "dog@example.net"}, blocked)
	saved(Mail{Sender: "cat@example.net"}, "")

	// The owner's signature, from anywhere, but only once and not from a blocked address.
	sig := func(d string) pgp.Result {
		return pgp.Result{Verdict: pgp.Owner, SignedAt: time.Now(), Digest: []byte(d)}
	}
	saved(Mail{Sender: "new@example.com", Signature: sig("1")}, "")
	saved(Mail{Sender: "eve@example.com", Signature: sig("1")}, Unknown)
	saved(Mail{Sender: "dog@example.net", Signature: sig("2")}, blocked)
	saved(Mail{Sender: "eve@example.com", Signature: pgp.Result{Verdict: "unknown"}}, Unknown)

	// The owner sees what waits, and not twice.
	mails, err := s.Strangers(ctx, 50, 3)
	ok(err)
	for _, m := range mails {
		if m.Reason != Unknown && m.Reason != Warned || m.Text != "sec" || m.Length != 6 {
			t.Errorf("%+v", m)
		}
	}
	held, err := s.Quarantined(ctx, 50)
	ok(err)
	if len(held) != 1 || held[0].Reason != "not from SimpleLogin" {
		t.Errorf("held: %+v", held)
	}

	// No list, no mail: nothing slips through.
	s.do(t, `ALTER TABLE sender RENAME TO gone`)
	if r, err := s.Save(ctx, Mail{EnvelopeTo: "a@example.com", Sender: "ann@example.org", Parsed: &mailmsg.Message{}, Raw: []byte("y")}); err == nil {
		t.Errorf("stored without the list: %+v", r)
	}
}

func TestWrittenTo(t *testing.T) {
	s := opened(t)
	s.HoldUnknown = true
	ctx := t.Context()
	early := s.from(t, Mail{Sender: "ann@example.org"}).ID
	for _, c := range []struct{ to, state string }{{"Ann@Example.org", Sent}, {"bob@example.org", Failed}, {"cat@example.org", Unsure}} {
		id, err := s.Ask(ctx, Request{To: c.to})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.StartSending(ctx, id, "owner"); err != nil {
			t.Fatal(err)
		}
		if err := s.EndSending(ctx, id, c.state, ""); err != nil {
			t.Fatal(err)
		}
		if err := s.EndSending(ctx, id, c.state, ""); !errors.Is(err, ErrState) {
			t.Error("ended twice", err)
		}
		if got := s.from(t, Mail{Sender: strings.ToLower(c.to)}).Quarantine; (got == "") != (c.state == Sent) {
			t.Errorf("%s: %q", c.state, got)
		}
		if c.state == Unsure {
			if err := s.WasSent(ctx, id); err != nil {
				t.Fatal(err)
			}
			if got := s.from(t, Mail{Sender: c.to}).Quarantine; got != "" {
				t.Errorf("it was sent: %q", got)
			}
		}
	}
	if _, err := s.Read(ctx, early, 0, 1); err != nil {
		t.Error("what waited from them isn't shown:", err)
	}
}

// Mail from before senders were kept.
func TestFillSenders(t *testing.T) {
	dsn := pgtest.Start(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	old := func(from, quarantine string) {
		s.from(t, Mail{Quarantine: quarantine, Parsed: &mailmsg.Message{HeaderText: "Subject: x\r\nX-SimpleLogin-Original-From: A <" + from + ">\r\n"}})
	}
	old("Ann@example.org", "")
	old("ann@example.org", "")
	old("bad@example.org", "not from SimpleLogin")
	s.from(t, Mail{Parsed: &mailmsg.Message{HeaderText: "junk"}})
	s.do(t, `UPDATE message SET sender = NULL`)
	s.from(t, Mail{Sender: "late@example.org"})
	s.Close()
	for range 2 { // the second time there is nothing to do
		if s, err = Open(ctx, dsn); err != nil {
			t.Fatal(err)
		}
		all, err := s.Senders(ctx)
		if err != nil || len(all) != 1 || all[0].Pattern != "ann@example.org" || all[0].How != "before" || all[0].Blocked {
			t.Errorf("%+v %v", all, err)
		}
		if err := s.SetSender(ctx, "ann@example.org", false); err != nil {
			t.Fatal(err)
		}
		s.do(t, `UPDATE sender SET how = 'before'`)
		s.Close()
	}
}
