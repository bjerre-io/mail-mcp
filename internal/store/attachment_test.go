package store

import (
	"testing"

	"github.com/bjerre-io/mail-mcp/internal/files"
)

func (s *Store) upload(t *testing.T, name string, size int) int64 {
	t.Helper()
	id, key, err := s.NewUpload(t.Context(), name, "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Uploaded(t.Context(), key, make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAttachments(t *testing.T) {
	s, ctx := open(t), t.Context()
	ask := func(r Request) (int64, error) { r.To = "ann@example.org"; return s.Ask(ctx, r) }
	kept := func(what string, request int64, want bool) {
		t.Helper()
		if err := s.DropFiles(ctx); err != nil {
			t.Fatal(err)
		}
		i, err := s.Request(ctx, request)
		if err != nil || len(i.Files) == 0 {
			t.Fatalf("%s: %+v, %v", what, i, err)
		}
		for _, f := range i.Files {
			if _, _, err := s.Content(ctx, request, f.ID); f.Kept != want || (err == nil) != want {
				t.Errorf("%s: %+v, %v", what, f, err)
			}
		}
	}

	// A key works once.
	id, key, err := s.NewUpload(ctx, "a.txt", "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Files(ctx, []int64{id}); err != ErrFiles {
		t.Errorf("used before it is there: %v", err)
	}
	fails(t, "the first upload", s.Uploaded(ctx, key, []byte("one")), nil)
	fails(t, "the second upload", s.Uploaded(ctx, key, []byte("two")), ErrKey)
	_, err = s.Upload(ctx, key)
	fails(t, "a used key", err, ErrKey)
	_, err = s.Upload(ctx, "")
	fails(t, "no key", err, ErrKey)

	// One request takes it; another can't, nor look at it.
	one, err := ask(Request{Attach: []int64{id}, Files: []NewFile{{"b.txt", "text/plain", []byte("three")}}, HTML: "<p>"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ask(Request{Attach: []int64{id}})
	fails(t, "a file for two mails", err, ErrFiles)
	other, err := ask(Request{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Content(ctx, other, id); err != ErrNotFound {
		t.Errorf("another request's file: %v", err)
	}
	if f, data, err := s.Content(ctx, one, id); err != nil || string(data) != "one" || f.Name != "a.txt" || f.Size != 3 || len(f.Hash) != 64 {
		t.Errorf("%+v %q %v", f, data, err)
	}

	// The content stays while it may be needed, and no longer.
	kept("waiting", one, true)
	two, err := ask(Request{Replaces: one, Attach: []int64{s.upload(t, "c.txt", 5)}})
	if err != nil {
		t.Fatal(err)
	}
	kept("replaced", one, false)
	start := func() {
		if _, err := s.StartSending(ctx, two, "owner"); err != nil {
			t.Fatal(err)
		}
	}
	start()
	kept("being sent", two, true)
	fails(t, "end", s.EndSending(ctx, two, Failed, "x"), nil)
	kept("failed", two, true)
	start()
	fails(t, "end", s.EndSending(ctx, two, Sent, ""), nil)
	kept("sent", two, false)
	three, _ := ask(Request{Attach: []int64{s.upload(t, "d.txt", 5)}})
	fails(t, "reject", s.Reject(ctx, three, "owner", ""), nil)
	kept("rejected", three, false)
	four, _ := ask(Request{Attach: []int64{s.upload(t, "e.txt", 5)}})
	s.do(t, "UPDATE outbox SET asked_at = asked_at - interval '49 hours'")
	kept("expired", four, false)

	// Limits; a refused request leaves nothing behind.
	big := []int64{s.upload(t, "f.txt", files.MaxTotal/2), s.upload(t, "g.txt", files.MaxTotal/2+1)}
	_, err = ask(Request{Attach: big})
	fails(t, "too much together", err, ErrFiles)
	if _, err := s.Files(ctx, big); err != nil {
		t.Errorf("a refused request took the files: %v", err)
	}
	s.do(t, "UPDATE attachment SET made_at = made_at - interval '2 hours'")
	_, err = s.Files(ctx, big)
	fails(t, "after an hour", err, ErrFiles)
	for range unusedMax {
		if _, key, err = s.NewUpload(ctx, "h.txt", "text/plain"); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err = s.NewUpload(ctx, "h.txt", "text/plain")
	fails(t, "too many", err, ErrFull)
	s.do(t, "UPDATE attachment SET made_at = made_at - interval '11 minutes'")
	fails(t, "a key after ten minutes", s.Uploaded(ctx, key, []byte("x")), ErrKey)
}
