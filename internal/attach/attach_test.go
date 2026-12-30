package attach

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bjerre-io/mail-mcp/internal/files"
	"github.com/bjerre-io/mail-mcp/internal/pgtest"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

func TestUpload(t *testing.T) {
	db, err := store.Open(t.Context(), pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var log bytes.Buffer
	h := Handler(db, slog.New(slog.NewTextHandler(&log, nil)))
	put := func(key, body string) (int, string) {
		r := httptest.NewRequest("PUT", Path, strings.NewReader(body))
		r.Header.Set(Header, key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	id, key, err := db.NewUpload(t.Context(), "secret-name.png", "image/png")
	if err != nil {
		t.Fatal(err)
	}
	const png = "\x89PNG\r\n\x1a\n0000"
	for _, c := range []struct {
		name, key, body string
		want            int
	}{
		{"no key", "", png, 401},
		{"a wrong key", key + "x", png, 401},
		{"a program", key, "MZ\x90\x00", 422},
		{"too large", key, png + strings.Repeat("0", files.MaxTotal), 413},
		{"the picture", key, png, 200}, // the refused ones didn't use the key up
		{"again", key, png, 401},
	} {
		if code, body := put(c.key, c.body); code != c.want {
			t.Errorf("%s: %d %s", c.name, code, body)
		}
	}
	if f, err := db.Files(t.Context(), []int64{id}); err != nil || f[0].Size != len(png) {
		t.Errorf("%+v, %v", f, err)
	}
	if strings.Contains(log.String(), "secret-name") || strings.Contains(log.String(), key) {
		t.Errorf("the log: %s", log.String())
	}
}
