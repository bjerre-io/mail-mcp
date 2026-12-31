package store

import (
	"context"
	"errors"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/jackc/pgx/v5"
)

// Signature is what is known about who signed a mail.
type Signature struct {
	Verdict  string // one of package pgp's; "": not checked
	SignedAt *time.Time
	Repeats  int64 // the first mail with the same signed content, if that is another: somebody may have sent it again
	Digest   []byte
	By, With string // the fingerprints of the primary key, and of the key that signed
	Name     string
}

const signatureColumns = `coalesce(signature, ''), signed_at,
	coalesce((SELECT min(e.id) FROM message AS e WHERE e.signed_digest = message.signed_digest AND e.id < message.id), 0),
	signed_digest, signed_by, signed_with, signed_name`

// to is where signatureColumns are read into.
func (s *Signature) to() []any {
	return []any{&s.Verdict, &s.SignedAt, &s.Repeats, &s.Digest, &s.By, &s.With, &s.Name}
}

// signed returns the values for a check's result, NULL where there is none.
func signed(r pgp.Result) (verdict *string, at *time.Time, digest []byte) {
	if r.Verdict == "" {
		return nil, nil, nil
	}
	if r.Verdict != pgp.Owner {
		return &r.Verdict, nil, nil
	}
	return &r.Verdict, &r.SignedAt, r.Digest
}

// CheckSignatures checks the mails that were stored before there was a key to check with,
// and returns how many there were.
func (s *Store) CheckSignatures(ctx context.Context, check func(raw []byte, arrived time.Time) pgp.Result) (n int, err error) {
	for {
		var id int64
		var arrived time.Time
		var raw []byte
		// One at a time: they can be 10 MB each.
		err := s.pool.QueryRow(ctx, `SELECT id, received_at, raw FROM message
			WHERE signature IS NULL AND raw IS NOT NULL ORDER BY id LIMIT 1`).Scan(&id, &arrived, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		r := check(raw, arrived)
		verdict, at, digest := signed(r)
		if verdict == nil {
			return n, errors.New("the check gave no result")
		}
		if _, err := s.pool.Exec(ctx, `UPDATE message SET signature = $2, signed_at = $3, signed_digest = $4,
			signed_by = $5, signed_with = $6, signed_name = $7 WHERE id = $1`, id, verdict, at, digest, r.By, r.With, r.Name); err != nil {
			return n, err
		}
		n++
	}
}
