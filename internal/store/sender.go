package store

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/origin"
	"github.com/jackc/pgx/v5"
)

// Why a forwarded mail is kept from the agent, as it stands in message.quarantine. The
// first two wait for the owner.
const (
	Unknown   = "unknown sender"
	Warned    = "SimpleLogin warns about it"
	blocked   = "blocked sender"
	dismissed = "dismissed"
)

const waits = `quarantine IN ('` + Unknown + `', '` + Warned + `')`

// ruleFor is whether the sender is blocked, NULL if nothing is known about it. What is said
// about an address counts more than what is said about its domain.
func ruleFor(sender string) string {
	return `(SELECT s.blocked FROM sender AS s WHERE ` + sender + ` <> ''
		AND s.pattern IN (` + sender + `, '@' || split_part(` + sender + `, '@', 2)) ORDER BY s.pattern LIKE '@%' LIMIT 1)`
}

// judge gives every mail that is kept from the agent because of its sender the reason that
// holds now, NULL if none does. pattern is what has just changed.
const judge = `UPDATE message SET quarantine = CASE coalesce(rule::text, '')
		WHEN 'true' THEN '` + blocked + `'
		WHEN 'false' THEN CASE WHEN warned THEN '` + Warned + `' END
		ELSE CASE WHEN warned THEN '` + Warned + `' ELSE '` + Unknown + `' END END
	FROM (SELECT id AS mail, `

var judgeSQL = judge + ruleFor("sender") + ` AS rule FROM message
		WHERE quarantine IN ('` + Unknown + `', '` + Warned + `', '` + blocked + `')
		  AND (sender = $1 OR '@' || split_part(sender, '@', 2) = $1)) AS now
	WHERE id = mail`

// Stranger is a mail that waits for the owner because of its sender.
type Stranger struct {
	ID            int64
	ReceivedAt    time.Time
	Sender        string // the real address; "": unknown
	From, Subject string
	Alias         string
	Reason        string // Unknown or Warned
	Text          string // the beginning
	Length        int    // characters
	Attachments   int
}

const strangerColumns = `id, received_at, coalesce(sender, ''), left(from_header, 200), left(subject, 200),
	left(coalesce(alias, ''), 200), quarantine, left(body, $1), char_length(body), jsonb_array_length(attachments)`

// Strangers returns the newest n waiting mails with chars characters of text.
func (s *Store) Strangers(ctx context.Context, n, chars int) (mails []Stranger, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `SELECT `+strangerColumns+` FROM message WHERE `+waits+` ORDER BY id DESC LIMIT $2`, chars, n)
		if err != nil {
			return err
		}
		mails, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Stranger])
		return err
	})
	return mails, err
}

// Stranger returns one waiting mail, or ErrNotFound.
func (s *Store) Stranger(ctx context.Context, id int64, chars int) (m *Stranger, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `SELECT `+strangerColumns+` FROM message WHERE `+waits+` AND id = $2`, chars, id)
		if err != nil {
			return err
		}
		m, err = pgx.CollectExactlyOneRow(rows, pgx.RowToAddrOfStructByPos[Stranger])
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return m, err
}

// Waiting is how many mails wait for the owner. It is all the agent may know of them.
func (s *Store) Waiting(ctx context.Context) (n int, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		return s.pool.QueryRow(ctx, `SELECT count(*) FROM message WHERE `+waits).Scan(&n)
	})
	return n, err
}

// The owner's decisions follow. ErrState: the mail doesn't wait any more.

// ShowOnce lets the agent see one waiting mail; its sender stays unknown.
func (s *Store) ShowOnce(ctx context.Context, id int64) error {
	return s.decided(s.change(ctx, `UPDATE message SET quarantine = NULL WHERE id = $1 AND `+waits, id))
}

// Dismiss takes one mail off the page. The agent never sees it.
func (s *Store) Dismiss(ctx context.Context, id int64) error {
	return s.change(ctx, `UPDATE message SET quarantine = '`+dismissed+`' WHERE id = $1 AND `+waits, id)
}

// DecideSender lets in or blocks whoever wrote a waiting mail, with all else of theirs that
// waits. Not for a mail with a warning: it may not be from them.
func (s *Store) DecideSender(ctx context.Context, id int64, block bool) error {
	return s.rules(ctx, func(tx pgx.Tx) (pattern string, err error) {
		err = tx.QueryRow(ctx, `SELECT sender FROM message WHERE id = $1 AND quarantine = '`+Unknown+`' AND sender <> '' FOR UPDATE`, id).Scan(&pattern)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrState
		}
		if err != nil {
			return "", err
		}
		return pattern, setRule(ctx, tx, pattern, block)
	})
}

// SetSender lets in or blocks an address, or with @ in front a domain. It has to be one:
// this isn't checked here.
func (s *Store) SetSender(ctx context.Context, pattern string, block bool) error {
	pattern = strings.ToLower(pattern)
	return s.rules(ctx, func(tx pgx.Tx) (string, error) { return pattern, setRule(ctx, tx, pattern, block) })
}

func setRule(ctx context.Context, tx pgx.Tx, pattern string, block bool) error {
	_, err := tx.Exec(ctx, `INSERT INTO sender (pattern, blocked, how) VALUES ($1, $2, 'owner')
		ON CONFLICT (pattern) DO UPDATE SET blocked = excluded.blocked, how = 'owner', added_at = now()`, pattern, block)
	return err
}

// ForgetSender makes a sender unknown again. Its mail that was kept back by a block waits
// again; what the agent has seen stays.
func (s *Store) ForgetSender(ctx context.Context, pattern string) error {
	return s.rules(ctx, func(tx pgx.Tx) (string, error) {
		t, err := tx.Exec(ctx, `DELETE FROM sender WHERE pattern = $1`, pattern)
		if err == nil && t.RowsAffected() == 0 {
			err = ErrState
		}
		return pattern, err
	})
}

// rules runs f, which changes what is known about a sender, and judges their mail again.
func (s *Store) rules(ctx context.Context, f func(pgx.Tx) (pattern string, err error)) error {
	return s.decided(s.small(ctx, func(ctx context.Context) error {
		return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			pattern, err := f(tx)
			if err == nil {
				_, err = tx.Exec(ctx, judgeSQL, pattern)
			}
			return err
		})
	}))
}

// Sender is what is known about an address or a domain.
type Sender struct {
	Pattern string // an address, or @ and a domain
	Blocked bool
	How     string // before, sent or owner
	AddedAt time.Time
}

// Senders returns all of them, the blocked ones last.
func (s *Store) Senders(ctx context.Context) (all []Sender, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `SELECT pattern, blocked, how, added_at FROM sender ORDER BY blocked, pattern`)
		if err != nil {
			return err
		}
		all, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Sender])
		return err
	})
	return all, err
}

// fillSenders notes who wrote the mails that are there from before senders were kept.
// Whoever wrote one that the agent could see is known.
func (s *Store) fillSenders(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		type old struct {
			ID      int64
			Headers string
			Visible bool
		}
		rows, err := tx.Query(ctx, `SELECT id, headers, `+visible+` FROM message WHERE sender IS NULL FOR UPDATE`)
		if err != nil {
			return err
		}
		mails, err := pgx.CollectRows(rows, pgx.RowToStructByPos[old])
		if err != nil {
			return err
		}
		for _, o := range mails {
			from := ""
			if m, err := mail.ReadMessage(strings.NewReader(strings.TrimRight(o.Headers, "\r\n") + "\r\n\r\n")); err == nil {
				from = origin.Sender(m.Header)
			}
			if _, err := tx.Exec(ctx, `UPDATE message SET sender = $2 WHERE id = $1`, o.ID, from); err != nil {
				return err
			}
			if from == "" || !o.Visible {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO sender (pattern, blocked, how) VALUES ($1, false, 'before') ON CONFLICT DO NOTHING`, from); err != nil {
				return err
			}
		}
		return nil
	})
}
