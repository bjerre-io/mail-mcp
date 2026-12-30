// Package attach is /mail-attach: a script on the agent's computer uploads a file that the
// agent wants to send, since an agent can't write out a picture in a tool's arguments.
//
//	PUT /mail-attach   X-Mail-Attach-Key: ma_...   the file
//	200                it is there
//
// The key comes from the tool mail_attach, works once and for one file, and opens nothing
// else. The file waits for a request in the outbox; nothing is sent from here.
package attach

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/bjerre-io/mail-mcp/internal/files"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

const (
	Header   = "X-Mail-Attach-Key"
	Path     = "/mail-attach"
	parallel = 2 // each in memory
)

type Store interface {
	Upload(ctx context.Context, key string) (*store.File, error)
	Uploaded(ctx context.Context, key string, data []byte) error
}

func Handler(s Store, log *slog.Logger) http.Handler {
	slots := make(chan struct{}, parallel)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		key := r.Header.Get(Header)
		f, err := s.Upload(r.Context(), key) // before the body is read
		if err != nil {
			failed(w, r, log, err)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "too many uploads at a time, try again", http.StatusTooManyRequests)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, files.MaxTotal))
		if big := (*http.MaxBytesError)(nil); errors.As(err, &big) {
			http.Error(w, fmt.Sprintf("the file is larger than %d MB", files.MaxTotal>>20), http.StatusRequestEntityTooLarge)
			return
		}
		if err != nil {
			http.Error(w, "the file was cut off", http.StatusBadRequest)
			return
		}
		if err := files.Check(f.Type, data); err != nil {
			log.Info("mail-attach: refused", "id", f.ID, "type", f.Type, "bytes", len(data))
			http.Error(w, err.Error(), http.StatusUnprocessableEntity) // the key still works
			return
		}
		if err := s.Uploaded(r.Context(), key, data); err != nil {
			failed(w, r, log, err)
			return
		}
		log.Info("mail-attach: stored", "id", f.ID, "type", f.Type, "bytes", len(data))
		fmt.Fprintf(w, "Attachment %d is there, %d bytes.\n", f.ID, len(data))
	})
}

func failed(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	if errors.Is(err, store.ErrKey) {
		http.Error(w, "this key doesn't work, or no longer", http.StatusUnauthorized)
		return
	}
	if r.Context().Err() == nil {
		log.Error("mail-attach", "err", err)
	}
	http.Error(w, "try again", http.StatusServiceUnavailable)
}
