package store

import (
	"errors"
	"sync"
	"testing"
)

func (s *Store) ask(t *testing.T, to string, replaces int64) int64 {
	t.Helper()
	id, err := s.Ask(t.Context(), Request{To: to, Subject: "S", Body: "B", MessageID: "<1@example.com>", Replaces: replaces})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (s *Store) state(t *testing.T, id int64, want string) *Item {
	t.Helper()
	i, err := s.Request(t.Context(), id)
	if err != nil || i.State != want {
		t.Fatalf("request %d is %+v, want %s (%v)", id, i, want, err)
	}
	return i
}

func fails(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: %v, want %v", what, got, want)
	}
}

func TestOutbox(t *testing.T) {
	s, ctx := open(t), t.Context()
	start := func(id int64) error { _, err := s.StartSending(ctx, id, "owner"); return err }

	// Sent once, however often and however quickly it is clicked.
	one := s.ask(t, "ann@example.org", 0)
	if !s.state(t, one, Waiting).FirstTime {
		t.Error("the first mail to an address isn't marked")
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for range 8 {
		wg.Go(func() {
			if err := start(one); err == nil {
				mu.Lock()
				won++
				mu.Unlock()
			} else if !errors.Is(err, ErrState) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if won != 1 {
		t.Errorf("%d clicks send it", won)
	}
	fails(t, "rejected while sending", s.Reject(ctx, one, "owner", ""), ErrState)
	fails(t, "settled while sending", s.WasSent(ctx, one), ErrState)
	fails(t, "sent", s.EndSending(ctx, one, Sent, ""), nil)
	fails(t, "sent again", start(one), ErrState)
	fails(t, "a second end", s.EndSending(ctx, one, Failed, ""), ErrState)
	s.state(t, one, Sent)
	if s.state(t, s.ask(t, "ann@example.org", 0), Waiting).FirstTime {
		t.Error("the second mail to an address is marked as the first")
	}

	// Failed: may be tried again or rejected.
	two := s.ask(t, "bob@example.org", 0)
	fails(t, "two", start(two), nil)
	fails(t, "two", s.EndSending(ctx, two, Failed, "refused"), nil)
	if s.state(t, two, Failed).Problem != "refused" {
		t.Error("the problem isn't kept")
	}
	fails(t, "try again", start(two), nil)
	// Cut off: after a while it isn't known whether it was sent.
	s.do(t, "UPDATE outbox SET tried_at = tried_at - interval '3 minutes' WHERE state = 'sending'")
	s.state(t, two, Unsure)
	fails(t, "reject what may be sent", s.Reject(ctx, two, "owner", ""), ErrState)
	fails(t, "replace what may be sent", func() error { _, err := s.Ask(ctx, Request{To: "x", Replaces: two}); return err }(), ErrState)
	fails(t, "it was", s.WasSent(ctx, two), nil)
	s.state(t, two, Sent)

	// Rejected, replaced, expired: never sent.
	three := s.ask(t, "c@example.org", 0)
	fails(t, "reject", s.Reject(ctx, three, "owner", "too long"), nil)
	if s.state(t, three, Rejected).Note != "too long" {
		t.Error("the note isn't kept")
	}
	four := s.ask(t, "c@example.org", three)
	five := s.ask(t, "c@example.org", four)
	s.state(t, three, Replaced)
	s.state(t, four, Replaced)
	six := s.ask(t, "c@example.org", 0)
	s.do(t, "UPDATE outbox SET asked_at = asked_at - interval '49 hours' WHERE id = (SELECT max(id) FROM outbox)")
	s.state(t, six, Expired)
	for _, id := range []int64{three, four, six, 999} {
		fails(t, "send", start(id), ErrState)
	}
	fails(t, "five", start(five), nil)
	fails(t, "five", s.EndSending(ctx, five, Failed, ""), nil)
	s.do(t, "UPDATE outbox SET asked_at = asked_at - interval '49 hours' WHERE state = 'failed'")
	fails(t, "failed long ago", start(five), ErrState)
	if _, err := s.Request(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

func TestOutboxLimits(t *testing.T) {
	s, ctx := open(t), t.Context()
	var last int64
	for range waitingMax {
		last = s.ask(t, "a@example.org", 0)
	}
	_, err := s.Ask(ctx, Request{To: "a@example.org"})
	fails(t, "a flood", err, ErrFull)
	last = s.ask(t, "a@example.org", last) // takes the other's place

	items, err := s.Outbox(ctx, waitingMax)
	if err != nil || len(items) != waitingMax || items[0].ID != last {
		t.Fatalf("%d, %v", len(items), err)
	}
	for _, i := range items {
		if i.State != Waiting {
			t.Error("one that is settled stands before one that waits")
		}
	}
	s.do(t, "INSERT INTO outbox (recipient, subject, body, message_id, in_reply_to, refs, state, tried_at) "+
		"SELECT 'b@example.org', '', '', '', '', '', 'sent', now() - interval '23 hours' FROM generate_series(1, 50)")
	_, err = s.StartSending(ctx, last, "owner")
	fails(t, "the 51st of a day", err, ErrDayLimit)
	s.state(t, last, Waiting)
	s.do(t, "UPDATE outbox SET tried_at = tried_at - interval '2 hours'")
	_, err = s.StartSending(ctx, last, "owner")
	fails(t, "a day later", err, nil)
}

func TestLetterAndQuarantined(t *testing.T) {
	s, ctx := open(t), t.Context()
	seen, hidden := s.put(t, ""), s.put(t, "a notice")
	if _, err := s.Letter(ctx, seen); err != nil {
		t.Error(err)
	}
	_, err := s.Letter(ctx, hidden)
	fails(t, "a quarantined mail", err, ErrNotFound)
	held, err := s.Quarantined(ctx, 10)
	if err != nil || len(held) != 1 || held[0].Reason != "a notice" {
		t.Errorf("%v, %v", held, err)
	}
}
