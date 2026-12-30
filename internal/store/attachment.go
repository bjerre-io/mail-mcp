package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/files"
	"github.com/jackc/pgx/v5"
)

const (
	uploadFor = 10 * time.Minute // an upload key is valid
	unusedFor = time.Hour        // a file may wait for its request
	unusedMax = 10
	filesTime = 20 * time.Second // storing or reading 10 MB
)

var (
	// ErrKey: there is no such upload key, or not any more.
	ErrKey = errors.New("no such upload key")
	// ErrFiles: a file isn't there, belongs to a request already, or they are too large.
	ErrFiles = errors.New("a file can't be used")
)

// File is what is known about a file without its content.
type File struct {
	ID         int64  `json:"id"`
	Name, Type string // of the allowed ones (package files)
	Size       int    `json:"size"`
	Hash       string `json:"hash"` // SHA-256
	Kept       bool   `json:"kept"` // the content is still there
}

// NewFile is a file that comes with its request.
type NewFile struct {
	Name, Type string
	Data       []byte
}

const fileJSON = `jsonb_build_object('id', a.id, 'Name', a.name, 'Type', a.type, 'size', a.size,
	'hash', coalesce(encode(a.sha256, 'hex'), ''), 'kept', a.content IS NOT NULL)`

// NewUpload announces a file and returns the key it can be uploaded with, once.
func (s *Store) NewUpload(ctx context.Context, name, ctype string) (id int64, key string, err error) {
	b := make([]byte, 32)
	rand.Read(b) // never fails
	key = "ma_" + base64.RawURLEncoding.EncodeToString(b)
	hash := sha256.Sum256([]byte(key))
	err = s.small(ctx, func(ctx context.Context) error {
		if _, err := s.pool.Exec(ctx, dropUnused, unusedFor); err != nil {
			return err
		}
		var n int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM attachment WHERE request IS NULL`).Scan(&n); err != nil {
			return err
		}
		if n >= unusedMax {
			return ErrFull
		}
		return s.pool.QueryRow(ctx, `INSERT INTO attachment (name, type, key_hash) VALUES ($1, $2, $3) RETURNING id`,
			name, ctype, hash[:]).Scan(&id)
	})
	return id, key, err
}

// Upload returns the file that key is for.
func (s *Store) Upload(ctx context.Context, key string) (*File, error) {
	hash := sha256.Sum256([]byte(key))
	var f File
	err := s.small(ctx, func(ctx context.Context) error {
		err := s.pool.QueryRow(ctx, `SELECT id, name, type FROM attachment
			WHERE key_hash = $1 AND made_at > now() - $2::interval`, hash[:], uploadFor).Scan(&f.ID, &f.Name, &f.Type)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrKey
		}
		return err
	})
	return &f, err
}

// Uploaded stores the content; the key is used up.
func (s *Store) Uploaded(ctx context.Context, key string, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, filesTime)
	defer cancel()
	hash, sum := sha256.Sum256([]byte(key)), sha256.Sum256(data)
	t, err := s.pool.Exec(ctx, `UPDATE attachment SET content = $2, size = $3, sha256 = $4, key_hash = NULL
		WHERE key_hash = $1 AND made_at > now() - $5::interval`, hash[:], data, len(data), sum[:], uploadFor)
	if err == nil && t.RowsAffected() == 0 {
		return ErrKey
	}
	return err
}

// Files returns the files with these ids that no request has yet, in this order, or ErrFiles.
func (s *Store) Files(ctx context.Context, ids []int64) (out []File, err error) {
	err = s.small(ctx, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `SELECT `+fileJSON+` FROM unnest($1::bigint[]) WITH ORDINALITY AS w (id, n)
			JOIN attachment AS a ON a.id = w.id
			WHERE a.request IS NULL AND a.content IS NOT NULL AND a.made_at > now() - $2::interval ORDER BY w.n`, ids, unusedFor)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[File])
		if err == nil && len(out) != len(ids) {
			return ErrFiles
		}
		return err
	})
	return out, err
}

// attach gives a new request its files.
func attach(ctx context.Context, tx pgx.Tx, request int64, ids []int64, more []NewFile) error {
	if len(ids)+len(more) == 0 {
		return nil
	}
	t, err := tx.Exec(ctx, `UPDATE attachment SET request = $1 WHERE id = ANY($2::bigint[]) AND request IS NULL
		AND content IS NOT NULL AND made_at > now() - $3::interval`, request, ids, unusedFor)
	if err != nil {
		return err
	}
	if int(t.RowsAffected()) != len(ids) {
		return ErrFiles
	}
	for _, f := range more {
		sum := sha256.Sum256(f.Data)
		if _, err := tx.Exec(ctx, `INSERT INTO attachment (request, name, type, size, sha256, content) VALUES ($1, $2, $3, $4, $5, $6)`,
			request, f.Name, f.Type, len(f.Data), sum[:], f.Data); err != nil {
			return err
		}
	}
	var n, size int
	if err := tx.QueryRow(ctx, `SELECT count(*), sum(size) FROM attachment WHERE request = $1`, request).Scan(&n, &size); err != nil {
		return err
	}
	if n > files.MaxFiles || size > files.MaxTotal {
		return ErrFiles
	}
	return nil
}

// Content returns a file of a request, or ErrNotFound.
func (s *Store) Content(ctx context.Context, request, id int64) (*File, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, filesTime)
	defer cancel()
	var f File
	var data []byte
	err := s.pool.QueryRow(ctx, `SELECT `+fileJSON+`, a.content FROM attachment AS a
		WHERE a.id = $1 AND a.request = $2 AND a.content IS NOT NULL`, id, request).Scan(&f, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	return &f, data, err
}

const (
	// Files that no request took.
	dropUnused = `DELETE FROM attachment WHERE request IS NULL AND made_at < now() - $1::interval`
	// The content of files whose request has ended. What failed or may have been sent can
	// be sent again until its time is over.
	dropEnded = `UPDATE attachment SET content = NULL FROM outbox
		WHERE outbox.id = attachment.request AND content IS NOT NULL
		  AND (state IN ('sent', 'rejected', 'replaced', 'rewrite') OR asked_at < now() - interval '48 hours' AND ` + stateNow + ` <> 'sending')`
)

// DropFiles deletes the content that is no longer needed. It also runs every hour, for
// requests that expire.
func (s *Store) DropFiles(ctx context.Context) error {
	return s.small(ctx, func(ctx context.Context) error {
		if _, err := s.pool.Exec(ctx, dropUnused, unusedFor); err != nil {
			return err
		}
		_, err := s.pool.Exec(ctx, dropEnded)
		return err
	})
}
