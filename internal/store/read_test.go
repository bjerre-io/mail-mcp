package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

// Searches that take forever are ended, and mail is stored while they run.
func TestSlowReads(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	const n = 2 * readers
	started, ended := make(chan struct{}, n+1), make(chan error, n)
	for range n {
		go func() {
			ended <- s.read(ctx, func(ctx context.Context, tx pgx.Tx) error {
				started <- struct{}{}
				_, err := tx.Exec(ctx, "SELECT pg_sleep(60)")
				return err
			})
		}()
	}
	for range readers {
		<-started
	}
	go s.small(ctx, func(ctx context.Context) error {
		started <- struct{}{}
		_, err := s.pool.Exec(ctx, "SELECT pg_sleep(3)")
		return err
	})
	<-started
	sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, fresh, err := s.Save(sctx, Mail{EnvelopeTo: "a@example.com", Parsed: &mailmsg.Message{}, Raw: []byte("x")}); err != nil || !fresh {
		t.Errorf("not stored while searches run: %v", err)
	}
	for range n {
		select {
		case err := <-ended:
			if !errors.Is(err, ErrTooSlow) {
				t.Errorf("a slow read ended with %v", err)
			}
		case <-time.After(3 * readTime):
			t.Fatal("a slow read isn't ended")
		}
	}
	if heads, _, err := s.List(ctx, Query{Limit: 5}); err != nil || len(heads) != 1 {
		t.Errorf("afterwards: %d mails, %v", len(heads), err)
	}
}

func TestReadsCannotWrite(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.read(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM message")
		return err
	}); err == nil {
		t.Error("a read deleted mail")
	}
}
