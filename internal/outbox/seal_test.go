package outbox

import (
	"bytes"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

func TestOnlyTheOwnersMailIsEncrypted(t *testing.T) {
	s := start(t)
	e, err := openpgp.NewEntity("Owner", "", "me@example.org", nil)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	w, _ := armor.Encode(&b, openpgp.PublicKeyType, nil)
	e.Serialize(w)
	w.Close()
	k, err := pgp.ReadKey(b.Bytes(), hex.EncodeToString(e.PrimaryKey.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	s.h = (&Page{Store: s.db, Contacts: s.w, Relay: s.w, Owners: []string{"owner"}, Sender: "agent@example.net", Keys: &pgp.Reader{Owner: k},
		Log: slog.New(slog.NewTextHandler(&s.log, nil))}).Handler()
	for i, c := range []struct {
		to, shown string
		sealed    bool
	}{{"me@example.org", "encrypted to your key", true}, {"ann@example.org", "None: only mail to your own address", false}} {
		page := s.ask(store.Request{To: c.to, Subject: "S", Body: "B"})
		if body := s.state(page, "Waiting for you"); !strings.Contains(body, c.shown) {
			t.Errorf("%s: %s", c.to, body)
		}
		if code, _ := s.do("POST", page+"/send", s.token(page)); code != 303 {
			t.Fatal(code)
		}
		if got := s.w.sent[i].Seal != nil; got != c.sealed {
			t.Errorf("%s: encrypted: %v", c.to, got)
		}
	}
}
