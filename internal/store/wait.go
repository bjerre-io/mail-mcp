package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// Between two wake-ups, and how many a day: whoever knows an alias could otherwise
	// keep the agent busy at its owner's cost.
	wakeGap     = 2 * time.Minute
	wakesPerDay = 60
	// A mail is announced once more if it isn't marked as handled by then.
	announceAgain = 10 * time.Minute
	announceMax   = 2
	// How long a waiting key is believed without asking the database.
	keyFor = time.Minute
)

// bell tells everybody who waits that there may be new mail.
type bell struct {
	mu sync.Mutex
	c  chan struct{}
}

func (b *bell) next() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		b.c = make(chan struct{})
	}
	return b.c
}

func (b *bell) ring() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil {
		close(b.c)
		b.c = nil
	}
}

// Arrived is closed when the next mail is stored that the agent may see, or the owner decides
// on a request.
func (s *Store) Arrived() <-chan struct{} { return s.bell.next() }

// small runs f alone among the short statements of this file, so that together with the
// reads they always leave a connection for storing mail.
func (s *Store) small(ctx context.Context, f func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, readTime)
	defer cancel()
	select {
	case s.one <- struct{}{}:
		defer func() { <-s.one }()
		return f(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Announce reports whether the agent should be woken now, for new mail or because the owner
// decided on a request, and notes that it was. If it is only too early for the next wake-up, again says when to ask next.
func (s *Store) Announce(ctx context.Context) (news bool, again time.Duration, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			var wakes int
			var ago *float64
			if err := tx.QueryRow(ctx, `SELECT count(*), extract(epoch FROM now() - max(at))::float8
				FROM wake WHERE at > now() - interval '1 day'`).Scan(&wakes, &ago); err != nil {
				return err
			}
			if ago != nil {
				again = max(0, wakeGap-time.Duration(*ago*float64(time.Second)))
			}
			if again > 0 {
				// The owner is on the page and waits for another version: that is told at once.
				var waits bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox
					WHERE state = 'rewrite' AND reported_at IS NULL AND announced = 0)`).Scan(&waits); err != nil || !waits {
					return err
				}
				again = 0
			}
			// The day's limit is for mail, which anybody can send. Only the owner decides.
			t, err := tx.Exec(ctx, `UPDATE outbox SET announced = announced + 1, announced_at = now()
				WHERE state IN ('sent', 'rejected', 'rewrite') AND reported_at IS NULL AND announced < $1
				  AND (announced = 0 OR announced_at < now() - $2::interval)`, announceMax, announceAgain)
			if err != nil {
				return err
			}
			changed := t.RowsAffected()
			t, err = tx.Exec(ctx, `UPDATE message SET announced = announced + 1, announced_at = now()
				WHERE `+visible+` AND seen_at IS NULL AND announced < $1
				  AND (announced = 0 OR announced_at < now() - $2::interval) AND $3`, announceMax, announceAgain, wakes < wakesPerDay)
			if err != nil || changed+t.RowsAffected() == 0 {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO wake DEFAULT VALUES`); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM wake WHERE at < now() - interval '2 days'`); err != nil {
				return err
			}
			news = true
			return nil
		})
	})
	if err != nil {
		return false, 0, err
	}
	return news, again, nil
}

// MarkSeen marks mails as handled and returns the ids of those that exist for the agent.
func (s *Store) MarkSeen(ctx context.Context, ids []int64) (marked []int64, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `UPDATE message SET seen_at = coalesce(seen_at, now())
			WHERE `+visible+` AND id = ANY($1::bigint[]) RETURNING id`, ids)
		if err != nil {
			return err
		}
		marked, err = pgx.CollectRows(rows, pgx.RowTo[int64])
		return err
	})
	return marked, err
}

var keyForm = regexp.MustCompile(`^mw_[A-Za-z0-9_-]{43}$`)

// NewWaitKey makes a waiting key; the one before stops working. Only its hash is kept.
func (s *Store) NewWaitKey(ctx context.Context) (string, error) {
	b := make([]byte, 32)
	rand.Read(b) // never fails
	key := "mw_" + base64.RawURLEncoding.EncodeToString(b)
	hash := sha256.Sum256([]byte(key))
	err := s.small(ctx, func(ctx context.Context) error {
		// Forgotten first: if the answer gets lost, the next check asks the database.
		s.believe(nil, false)
		if _, err := s.pool.Exec(ctx, `INSERT INTO wait_key (hash) VALUES ($1)
			ON CONFLICT (one) DO UPDATE SET hash = excluded.hash, made_at = now()`, hash[:]); err != nil {
			return err
		}
		s.believe(hash[:], true)
		return nil
	})
	if err != nil {
		return "", err
	}
	return key, nil
}

// CheckWaitKey reports whether key is the valid one.
func (s *Store) CheckWaitKey(ctx context.Context, key string) (bool, error) {
	if !keyForm.MatchString(key) {
		return false, nil
	}
	want, err := s.waitKey(ctx)
	got := sha256.Sum256([]byte(key))
	ok := err == nil && subtle.ConstantTimeCompare(got[:], want) == 1
	if ok {
		s.asked.Store(time.Now().Unix())
	}
	return ok, err
}

// AskedForNews is when the agent's computer last asked with the right key, or when this
// process started if it hasn't since.
func (s *Store) AskedForNews() time.Time { return time.Unix(s.asked.Load(), 0) }

// HasWaitKey reports whether there is a valid key at all.
func (s *Store) HasWaitKey(ctx context.Context) (bool, error) {
	hash, err := s.waitKey(ctx)
	return hash != nil, err
}

// waitKey returns the valid key's hash, nil if there is none. The database is asked once
// in keyFor at most, whoever calls and however often.
func (s *Store) waitKey(ctx context.Context) ([]byte, error) {
	if hash, ok := s.believed(); ok {
		return hash, nil
	}
	var hash []byte
	err := s.small(ctx, func(ctx context.Context) error {
		var ok bool
		if hash, ok = s.believed(); ok { // somebody else asked while this one waited
			return nil
		}
		err := s.pool.QueryRow(ctx, `SELECT hash FROM wait_key`).Scan(&hash)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		s.believe(hash, true)
		return nil
	})
	return hash, err
}

func (s *Store) believed() (hash []byte, ok bool) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return s.keyHash, time.Now().Before(s.keyUntil)
}

func (s *Store) believe(hash []byte, ok bool) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	s.keyHash, s.keyUntil = hash, time.Time{}
	if ok {
		s.keyUntil = time.Now().Add(keyFor)
	}
}
