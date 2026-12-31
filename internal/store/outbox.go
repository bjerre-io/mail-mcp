package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// Requests waiting at a time, so that nobody has to dig through a flood of them.
	waitingMax = 20
	// Mails sent in 24 hours, as a backstop.
	sendsPerDay = 50
)

// States of a request, as they count now.
const (
	Waiting  = "waiting"
	Expired  = "expired" // nobody decided in time
	Sending  = "sending"
	Sent     = "sent"
	Failed   = "failed" // it was certainly not sent
	Unsure   = "unsure" // it may have been sent
	Rejected = "rejected"
	Replaced = "replaced" // by a later request of the agent's
	Rewrite  = "rewrite"  // the owner asked for another version, and it isn't there yet
)

var (
	// ErrState: the request isn't in a state that allows this.
	ErrState = errors.New("the request is not waiting")
	// ErrFull: too many requests are waiting.
	ErrFull = errors.New("too many requests are waiting")
	// ErrDayLimit: too many mails were sent in the last 24 hours.
	ErrDayLimit = errors.New("too many mails today")
)

// stateNow: a request can be approved for 48 hours, and 2 minutes are far longer than
// sending takes. Nothing has to run for a request to expire, or for a sending that was cut
// off (a crash, the database gone) to be known as one.
const stateNow = `(CASE
	WHEN state = 'waiting' AND asked_at < now() - interval '48 hours' THEN 'expired'
	WHEN state = 'sending' AND tried_at < now() - interval '2 minutes' THEN 'unsure'
	ELSE state END)`

// Request is a mail the agent wants to send.
type Request struct {
	To, Subject, Body          string
	Answers                    int64 // the mail it answers; 0: none
	MessageID, InReplyTo, Refs string
	Replaces                   int64     // an earlier request that this one takes the place of; 0: none
	HTML                       string    // Body, formatted; "": plain text only
	Attach                     []int64   // uploaded files
	Files                      []NewFile // others
}

// Ask puts a request in the outbox and returns its id. Nothing is sent.
func (s *Store) Ask(ctx context.Context, r Request) (id int64, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if r.Replaces != 0 {
				t, err := tx.Exec(ctx, `UPDATE outbox SET state = 'replaced'
					WHERE id = $1 AND `+stateNow+` IN ('waiting', 'expired', 'rejected', 'failed', 'rewrite')`, r.Replaces)
				if err != nil {
					return err
				}
				if t.RowsAffected() == 0 {
					return ErrState
				}
			}
			var waiting int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE `+stateNow+` = 'waiting'`).Scan(&waiting); err != nil {
				return err
			}
			if waiting >= waitingMax {
				return ErrFull
			}
			if err := tx.QueryRow(ctx, `INSERT INTO outbox (recipient, subject, body, answers, message_id, in_reply_to, refs, html)
				VALUES ($1, $2, $3, NULLIF($4::bigint, 0), $5, $6, $7, $8) RETURNING id`,
				r.To, r.Subject, r.Body, r.Answers, r.MessageID, r.InReplyTo, r.Refs, r.HTML).Scan(&id); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE outbox SET replaced_by = $1 WHERE id = $2`, id, r.Replaces); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, dropEnded); err != nil { // those of the replaced one
				return err
			}
			return attach(ctx, tx, id, r.Attach, r.Files)
		})
	})
	return id, err
}

// Item is a request with what became of it.
type Item struct {
	ID                         int64
	AskedAt                    time.Time
	To, Subject, Body          string
	Answers                    int64
	MessageID, InReplyTo, Refs string
	State, Note, Problem       string
	DecidedAt                  *time.Time
	FirstTime                  bool // nothing was sent to this address before
	HTML                       string
	Files                      []File
	ReplacedBy, Replaces       int64      // the next and the previous version; 0: none
	ReportedAt                 *time.Time // when the agent was shown the decision
	// The owner's last decision, made at DecidedAt; Note goes with it. It stays when the
	// request is replaced.
	Action     string // send, reject or rewrite; "": none
	DecisionID string // another for each decision; "": made before ids were kept
	DecidedBy  string // the sub the owner was signed in with; "" as for DecisionID
}

const itemColumns = `id, asked_at, recipient, subject, body, coalesce(answers, 0), message_id, in_reply_to, refs,
	` + stateNow + `, note, problem, decided_at,
	NOT EXISTS (SELECT 1 FROM outbox AS o WHERE o.recipient = outbox.recipient AND o.state = 'sent' AND o.id <> outbox.id),
	html, coalesce((SELECT jsonb_agg(` + fileJSON + ` ORDER BY a.id) FROM attachment AS a WHERE a.request = outbox.id), '[]'),
	coalesce(replaced_by, 0), coalesce((SELECT o.id FROM outbox AS o WHERE o.replaced_by = outbox.id), 0), reported_at,
	action, coalesce(decision_id::text, ''), decided_by`

// Outbox returns the newest n requests, those that somebody has to look at first.
func (s *Store) Outbox(ctx context.Context, n int) (items []Item, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `SELECT `+itemColumns+` FROM outbox
			ORDER BY `+stateNow+` IN ('waiting', 'failed', 'unsure', 'sending', 'rewrite') DESC, id DESC LIMIT $1`, n)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Item])
		return err
	})
	return items, err
}

// Request returns one request, or ErrNotFound.
func (s *Store) Request(ctx context.Context, id int64) (*Item, error) {
	return s.item(ctx, `SELECT `+itemColumns+` FROM outbox WHERE id = $1`, ErrNotFound, id)
}

func (s *Store) item(ctx context.Context, sql string, none error, args ...any) (item *Item, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		item, err = pgx.CollectExactlyOneRow(rows, pgx.RowToAddrOfStructByPos[Item])
		if errors.Is(err, pgx.ErrNoRows) {
			return none
		}
		return err
	})
	return item, err
}

// The owner's decisions follow; by is the sub they were signed in with.

// StartSending notes that the request is being sent, before anything is, and returns what
// to send. Only one caller gets it: a second click finds the request in another state.
func (s *Store) StartSending(ctx context.Context, id int64, by string) (*Item, error) {
	var today int
	if err := s.small(ctx, func(ctx context.Context) error {
		return s.pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tried_at > now() - interval '1 day'`).Scan(&today)
	}); err != nil {
		return nil, err
	}
	if today >= sendsPerDay {
		return nil, ErrDayLimit
	}
	return s.item(ctx, `UPDATE outbox SET state = 'sending', tried_at = now(), problem = '',
		action = 'send', decision_id = gen_random_uuid(), decided_by = $2, decided_at = now()
		WHERE id = $1 AND `+stateNow+` IN ('waiting', 'failed', 'unsure') AND asked_at > now() - interval '48 hours'
		RETURNING `+itemColumns, ErrState, id, by)
}

// Sending has ended: state is Sent, Failed or Unsure.
func (s *Store) EndSending(ctx context.Context, id int64, state, problem string) error {
	return s.ended(ctx, `UPDATE outbox SET state = $2, problem = $3 WHERE id = $1 AND state = 'sending' RETURNING recipient, state = 'sent'`, id, state, problem)
}

// ended makes a change that may say that a mail was sent. Whoever the owner wrote to is
// known from then on, unless they are blocked.
func (s *Store) ended(ctx context.Context, sql string, args ...any) error {
	return s.rules(ctx, func(tx pgx.Tx) (to string, err error) {
		var sent bool
		err = tx.QueryRow(ctx, sql, args...).Scan(&to, &sent)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrState
		}
		to = strings.ToLower(to)
		if err == nil && sent {
			_, err = tx.Exec(ctx, `INSERT INTO sender (pattern, blocked, how) VALUES ($1, false, 'sent') ON CONFLICT DO NOTHING`, to)
		}
		return to, err
	})
}

// Reject keeps the request from being sent; the agent can read the note.
func (s *Store) Reject(ctx context.Context, id int64, by, note string) error {
	return s.decided(s.change(ctx, `UPDATE outbox SET state = 'rejected', note = CASE WHEN $2 = '' THEN note ELSE $2 END,
		action = 'reject', decision_id = gen_random_uuid(), decided_by = $3, decided_at = now(), reported_at = NULL, announced = 0
		WHERE id = $1 AND `+stateNow+` IN ('waiting', 'failed', 'rewrite')`, id, note, by))
}

// Rewrite asks the agent for another version, which is a new request that replaces this one.
func (s *Store) Rewrite(ctx context.Context, id int64, by, note string) error {
	return s.decided(s.change(ctx, `UPDATE outbox SET state = 'rewrite', note = $2,
		action = 'rewrite', decision_id = gen_random_uuid(), decided_by = $3, decided_at = now()
		WHERE id = $1 AND `+stateNow+` IN ('waiting', 'failed', 'expired')`, id, note, by))
}

// WasSent settles a request of which nobody knew whether it was sent.
func (s *Store) WasSent(ctx context.Context, id int64) error {
	return s.ended(ctx, `UPDATE outbox SET state = 'sent' WHERE id = $1 AND `+stateNow+` = 'unsure' RETURNING recipient, true`, id)
}

// decided wakes who waits for news, if the change was made. Announce finds out whether
// there is anything to tell.
func (s *Store) decided(err error) error {
	if err == nil {
		s.bell.ring()
	}
	return err
}

// Reported notes that the agent has been shown how these requests ended.
func (s *Store) Reported(ctx context.Context, ids []int64) error {
	return s.small(ctx, func(ctx context.Context) error {
		_, err := s.pool.Exec(ctx, `UPDATE outbox SET reported_at = now()
			WHERE id = ANY($1::bigint[]) AND state IN ('sent', 'rejected', 'rewrite') AND reported_at IS NULL`, ids)
		return err
	})
}

func (s *Store) change(ctx context.Context, sql string, args ...any) error {
	return s.small(ctx, func(ctx context.Context) error {
		t, err := s.pool.Exec(ctx, sql, args...)
		if err == nil && t.RowsAffected() == 0 {
			return ErrState
		}
		return err
	})
}

// Letter is what an answer to a mail needs from it. All of it is the sender's words.
type Letter struct {
	Alias, From, Subject, Headers, MessageID, Refs string
}

// Letter returns ErrNotFound for a mail the agent may not see.
func (s *Store) Letter(ctx context.Context, id int64) (*Letter, error) {
	var l Letter
	err := s.read(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT coalesce(alias, ''), from_header, subject, headers, message_id, refs
			FROM message WHERE `+visible+` AND id = $1`, id).Scan(&l.Alias, &l.From, &l.Subject, &l.Headers, &l.MessageID, &l.Refs)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return &l, nil
}

// Held is a quarantined mail, for the owner.
type Held struct {
	ReceivedAt            time.Time
	From, Subject, Reason string
}

// Quarantined returns the last week's quarantined mails, n at most, without those that are
// kept back because of their sender: SimpleLogin's notice
// that it blocked a mail of the agent's is one of them.
func (s *Store) Quarantined(ctx context.Context, n int) (held []Held, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `SELECT received_at, left(from_header, 200), left(subject, 200), quarantine
			FROM message WHERE quarantine IS NOT NULL AND quarantine NOT IN ('`+Unknown+`', '`+Warned+`', '`+blocked+`', '`+dismissed+`') AND received_at > now() - interval '7 days'
			ORDER BY id DESC LIMIT $1`, n)
		if err != nil {
			return err
		}
		held, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Held])
		return err
	})
	return held, err
}
