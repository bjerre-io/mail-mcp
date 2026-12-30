package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// visible is what the agent may see. Every query for the agent has it.
const visible = `quarantine IS NULL`

const (
	readTime = 5 * time.Second
	// Reads at the same time: fewer than the pool has connections, so that storing mail
	// never waits for a search.
	readers = 2
	// Longest header shown, in characters; a sender can make one of megabytes.
	headerMax = 1000
	shortMax  = 200
)

var (
	// ErrNotFound: there is no such mail, or the agent may not know that there is.
	ErrNotFound = errors.New("no such mail")
	// ErrTooSlow: the query was ended after readTime.
	ErrTooSlow = errors.New("the query took too long")
)

// Head is a mail in a list. From, Alias and Subject are the sender's words, shortened.
type Head struct {
	ID          int64
	ReceivedAt  time.Time
	Alias       string // the address it was written to
	From        string
	Subject     string
	Attachments int
	Length      int  // characters of text
	New         bool // not marked as handled
	Signature
}

type Query struct {
	Before int64    // only mails with a lower id; 0: from the newest
	Alias  string   // only mails written to this address; "": any
	Words  []string // each has to be somewhere in the mail, capitals or not
	New    bool     // only mails not marked as handled
	Limit  int
}

// List returns the newest mails first, and whether there are more.
func (s *Store) List(ctx context.Context, q Query) (heads []Head, more bool, err error) {
	words := q.Words
	if words == nil {
		words = []string{}
	}
	err = s.read(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// The collation is named so that Ä and ä are the same letter whatever the
		// database's own is.
		rows, err := tx.Query(ctx, `
			SELECT id, received_at, left(coalesce(alias, ''), $5), left(from_header, $5), left(subject, $5),
			       jsonb_array_length(attachments), char_length(body), seen_at IS NULL,
			       `+signatureColumns+`
			FROM message
			WHERE `+visible+` AND ($1::bigint = 0 OR id < $1::bigint) AND ($2 = '' OR alias = lower($2))
			  AND (NOT $6 OR seen_at IS NULL)
			  AND NOT EXISTS (
				SELECT 1 FROM unnest($3::text[]) AS w (word)
				WHERE strpos(lower(concat_ws(E'\n', from_header, alias, to_header, cc_header, subject, body,
				                             jsonb_path_query_array(attachments, '$[*].name')::text) COLLATE "pg_c_utf8"),
				             lower(word COLLATE "pg_c_utf8")) = 0)
			ORDER BY id DESC
			LIMIT $4`, q.Before, q.Alias, words, q.Limit+1, shortMax, q.New)
		if err != nil {
			return err
		}
		heads, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Head])
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if len(heads) > q.Limit {
		return heads[:q.Limit], true, nil
	}
	return heads, false, nil
}

// Full is one mail. All but the id, the time it was received and the counts are the
// sender's words.
type Full struct {
	ID                           int64
	ReceivedAt                   time.Time
	SentAt                       *time.Time // what the sender says
	Alias, From, To, Cc, Subject string
	Attachments                  []mailmsg.Attachment
	Text                         string // from Offset on
	Offset, Length               int    // characters
	Signature                    Signature
	Encryption                   string // one of package pgp's
}

// Read returns a mail with at most n characters of its text, from offset on.
func (s *Store) Read(ctx context.Context, id int64, offset, n int) (*Full, error) {
	m := Full{ID: id, Offset: offset}
	err := s.read(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT received_at, sent_at, left(coalesce(alias, ''), $4), left(from_header, $4), left(to_header, $4),
			       left(cc_header, $4), left(subject, $4), attachments, substr(body, $2 + 1, $3), char_length(body), encryption,
			       `+signatureColumns+`
			FROM message
			WHERE `+visible+` AND id = $1`, id, offset, n, headerMax).
			Scan(&m.ReceivedAt, &m.SentAt, &m.Alias, &m.From, &m.To, &m.Cc, &m.Subject, &m.Attachments, &m.Text, &m.Length, &m.Encryption,
				&m.Signature.Verdict, &m.Signature.SignedAt, &m.Signature.Repeated)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// read runs f in a transaction that can't write and that the database ends after readTime.
func (s *Store) read(ctx context.Context, f func(context.Context, pgx.Tx) error) error {
	// A little longer than the database's own limit, which gives the clearer error.
	ctx, cancel := context.WithTimeout(ctx, 2*readTime)
	defer cancel()
	select {
	case s.readers <- struct{}{}:
		defer func() { <-s.readers }()
	case <-ctx.Done():
		return ErrTooSlow
	}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", readTime.Milliseconds())); err != nil {
			return err
		}
		return f(ctx, tx)
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "57014" || errors.Is(err, context.DeadlineExceeded) {
		return ErrTooSlow
	}
	return err
}

// Raw returns a mail as it came but decrypted, nil if that is deleted already, and its signature.
func (s *Store) Raw(ctx context.Context, id int64) (raw []byte, sig Signature, err error) {
	err = s.read(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT raw, `+signatureColumns+` FROM message WHERE `+visible+` AND id = $1`, id).
			Scan(&raw, &sig.Verdict, &sig.SignedAt, &sig.Repeated)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if raw != nil && s.Decrypt != nil {
		raw = s.Decrypt(raw)
	}
	return raw, sig, err
}
