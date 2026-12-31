// Package ingest is /mail-in: where the mail-in Worker hands over each mail Cloudflare
// received. A request counts only with the Worker's signature; the Worker accepts the
// mail only on the answer {"stored": true}, so nothing is acknowledged before it is in
// the database.
//
//	X-Mail-Timestamp  Unix seconds
//	X-Mail-Envelope   base64url (no padding) of {"from": "...", "to": "..."}
//	X-Mail-Digest     SHA-256 of the body, hex
//	X-Mail-Signature  HMAC-SHA256 with the shared key over
//	                  "mail-in.v1." timestamp "." envelope "." digest, hex
//
// The signature covers the body through its digest, so a caller without the key is
// refused before the body is read.
package ingest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/origin"
	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

const (
	MaxAge  = 5 * time.Minute
	MaxSize = 10 << 20 // the Worker refuses larger mail before it gets here
	// Mails handled at the same time, each in memory several times over.
	parallel = 2
	saveTime = 20 * time.Second
)

type Saver interface {
	Save(context.Context, store.Mail) (store.Saved, error)
}

type Handler struct {
	Keys pgp.Reader // decrypts, and knows whose signature to look for

	key   []byte
	rules origin.Rules
	store Saver
	log   *slog.Logger
	now   func() time.Time
	slots chan struct{}
}

func New(key []byte, rules origin.Rules, s Saver, log *slog.Logger) (*Handler, error) {
	if len(key) < 32 {
		return nil, errors.New("the /mail-in key is missing or shorter than 32 characters")
	}
	return &Handler{key: key, rules: rules, store: s, log: log, now: time.Now, slots: make(chan struct{}, parallel)}, nil
}

type envelope struct {
	From string `json:"from"` // empty for a bounce
	To   string `json:"to"`
}

// Sign returns the signature of a request.
func Sign(key []byte, timestamp, envelope, digest string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("mail-in.v1." + timestamp + "." + envelope + "." + digest))
	return hex.EncodeToString(m.Sum(nil))
}

// signed checks the signature and the age, and returns the envelope and the body's digest.
func (h *Handler) signed(r *http.Request) (env envelope, digest []byte, ok bool) {
	ts, e, d := r.Header.Get("X-Mail-Timestamp"), r.Header.Get("X-Mail-Envelope"), r.Header.Get("X-Mail-Digest")
	want := Sign(h.key, ts, e, d)
	if subtle.ConstantTimeCompare([]byte(want), []byte(r.Header.Get("X-Mail-Signature"))) != 1 {
		return env, nil, false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return env, nil, false
	}
	if age := h.now().Sub(time.Unix(sec, 0)); age > MaxAge || age < -MaxAge {
		return env, nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(e)
	if err != nil || json.Unmarshal(b, &env) != nil || env.To == "" {
		return env, nil, false
	}
	digest, err = hex.DecodeString(d)
	return env, digest, err == nil && len(digest) == sha256.Size
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	env, digest, ok := h.signed(r)
	if !ok {
		answer(w, http.StatusUnauthorized, map[string]any{"error": "not signed"})
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-r.Context().Done():
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxSize))
	if err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			answer(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "too large"})
			return
		}
		answer(w, http.StatusBadRequest, map[string]any{"error": "the body was cut off"})
		return
	}
	if sum := sha256.Sum256(raw); subtle.ConstantTimeCompare(sum[:], digest) != 1 {
		answer(w, http.StatusBadRequest, map[string]any{"error": "the body is not the signed one"})
		return
	}

	m := store.Mail{EnvelopeFrom: env.From, EnvelopeTo: env.To, Raw: raw}
	opened := h.Keys.Open(raw, h.now())
	m.Encryption, m.Signature = opened.Encryption, opened.Signature
	// Its headers are the mail's own, whatever was encrypted.
	if m.Parsed, err = mailmsg.Parse(opened.Raw); err != nil {
		// Kept all the same: refusing it would only make the sender try again.
		m.Parsed, m.Quarantine = &mailmsg.Message{}, "unreadable headers"
	} else {
		m.Quarantine = h.rules.Judge(env.To, m.Parsed.Header)
		m.Alias = origin.Alias(m.Parsed.Header)
		m.Sender, m.Warned = origin.Sender(m.Parsed.Header), origin.Warned(m.Parsed.Subject)
	}

	// Not the request's own context: once it is this far, a mail is stored even if the
	// Worker has stopped waiting; its retry then finds it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), saveTime)
	defer cancel()
	saved, err := h.store.Save(ctx, m)
	if err != nil {
		h.log.Error("mail-in: not stored", "bytes", len(raw), "err", err)
		answer(w, http.StatusServiceUnavailable, map[string]any{"error": "not stored"})
		return
	}
	// No addresses and nothing of the content.
	h.log.Info("mail-in: stored", "id", saved.ID, "new", saved.Fresh, "bytes", len(raw), "quarantine", saved.Quarantine, "signature", m.Signature.Verdict, "encrypted", m.Encryption)
	answer(w, http.StatusOK, map[string]any{"stored": true, "new": saved.Fresh})
}

func answer(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
