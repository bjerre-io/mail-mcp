// Package store keeps the mail in Postgres and applies the schema (goose, embedded).
package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrations embed.FS

// RawFor is how long the raw message is kept; the text stays.
const RawFor = 90 * 24 * time.Hour

type Store struct {
	pool    *pgxpool.Pool
	readers chan struct{}
	one     chan struct{} // see small
	bell    bell

	// Decrypt returns a raw mail with its content decrypted if it was encrypted and can be;
	// nil: raw mails are read as they came. Set before anything is read.
	Decrypt func(raw []byte) []byte

	keyMu    sync.Mutex
	keyHash  []byte // the waiting key's, as the database had it; nil: there is none
	keyUntil time.Time

	asked atomic.Int64 // when the agent's computer last asked for news, in Unix seconds
}

// Open connects and migrates to the latest schema.
func Open(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("database URL: %w", err)
	}
	cfg.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	s := &Store{pool: pool, readers: make(chan struct{}, readers), one: make(chan struct{}, 1)}
	s.asked.Store(time.Now().Unix()) // not known yet
	return s, nil
}

func (s *Store) Close() { s.pool.Close() }

func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	goose.SetBaseFS(migrations)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	if err := goose.UpContext(ctx, db, "migrations"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return nil
}

type Mail struct {
	EnvelopeFrom, EnvelopeTo string
	Quarantine               string // why the agent may not see it; "": it may
	Alias                    string // the address it was written to, if known
	Parsed                   *mailmsg.Message
	Raw                      []byte
	Signature                pgp.Result // empty: not checked
	Encryption               string     // one of package pgp's; "": it wasn't
}

// Save stores the mail and returns its id. fresh is false if it was there already: then
// nothing changes.
func (s *Store) Save(ctx context.Context, m Mail) (id int64, fresh bool, err error) {
	key := mailmsg.Key(m.EnvelopeFrom, m.EnvelopeTo, m.Raw)
	p := m.Parsed
	attachments := p.Attachments
	if attachments == nil {
		attachments = []mailmsg.Attachment{}
	}
	att, err := json.Marshal(attachments)
	if err != nil {
		return 0, false, err
	}
	verdict, signedAt, digest := signed(m.Signature)
	err = s.pool.QueryRow(ctx, `
		INSERT INTO message (key, quarantine, envelope_from, envelope_to, alias, from_header, to_header,
			cc_header, subject, sent_at, message_id, in_reply_to, refs, headers, body, attachments, size, raw,
			signature, signed_at, signed_digest, encryption, signed_by, signed_with, signed_name)
		VALUES ($1, NULLIF($2, ''), $3, $4, NULLIF($5, ''), $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, coalesce(NULLIF($22, ''), 'no'), $23, $24, $25)
		ON CONFLICT (key) DO NOTHING
		RETURNING id`,
		key, m.Quarantine, mailmsg.Clean(m.EnvelopeFrom), mailmsg.Clean(m.EnvelopeTo), mailmsg.Clean(m.Alias),
		p.From, p.To, p.Cc, p.Subject, p.Date, p.MessageID, p.InReplyTo, p.References, p.HeaderText, p.Text,
		string(att), len(m.Raw), m.Raw, verdict, signedAt, digest, m.Encryption,
		m.Signature.By, m.Signature.With, m.Signature.Name).Scan(&id)
	if err == nil {
		if m.Quarantine == "" {
			s.bell.ring()
		}
		return id, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, err
	}
	err = s.pool.QueryRow(ctx, `SELECT id FROM message WHERE key = $1`, key).Scan(&id)
	return id, false, err
}

// DropRaw deletes the raw messages older than RawFor and returns how many there were.
func (s *Store) DropRaw(ctx context.Context) (int64, error) {
	t, err := s.pool.Exec(ctx, `UPDATE message SET raw = NULL WHERE raw IS NOT NULL AND received_at < now() - $1::interval`,
		RawFor)
	return t.RowsAffected(), err
}
