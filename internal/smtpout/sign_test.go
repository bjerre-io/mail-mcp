package smtpout

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"encoding/hex"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/bjerre-io/mail-mcp/internal/pgp"
)

type broken struct{}

func (broken) Sign([]byte, time.Time) ([]byte, error) { return nil, errors.New("no") }

func TestSigned(t *testing.T) {
	e, err := openpgp.NewEntity("Agent", "", "a@example.net", nil)
	if err != nil {
		t.Fatal(err)
	}
	var public, private bytes.Buffer
	w, _ := armor.Encode(&public, openpgp.PublicKeyType, nil)
	e.Serialize(w)
	w.Close()
	w, _ = armor.Encode(&private, openpgp.PrivateKeyType, nil)
	e.SerializePrivate(w, nil)
	w.Close()
	fp := hex.EncodeToString(e.PrimaryKey.Fingerprint)
	signer, err := pgp.ReadSigner(private.Bytes(), fp)
	if err != nil {
		t.Fatal(err)
	}
	check, err := pgp.ReadKey(public.Bytes(), fp)
	if err != nil {
		t.Fatal(err)
	}
	r := &Relay{From: "agent@mail.example.com", Signer: signer}
	png := File{Name: "Otter für Ann.png", Type: "image/png", ID: "1@example.net", Data: bytes.Repeat([]byte{0, 255, 10, 13}, 500)}
	for name, m := range map[string]Mail{
		"plain":     {Body: "Grüße \n\nFrom here on\n.\ntrailing  \t\n"},
		"formatted": {Body: "Hi", HTML: "<p>Hi\nFrom me</p>", Files: []File{png, {Name: "a.pdf", Type: "application/pdf", Data: []byte("%PDF-")}}},
	} {
		raw, err := r.message("ann_1@simplelogin.co", m, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if got := check.Check(raw, time.Now()); got.Verdict != pgp.Owner {
			t.Errorf("%s: %s", name, got.Verdict)
		}
		head, signed, _ := strings.Cut(string(raw), "\r\n\r\n")
		if !strings.Contains(head, "multipart/signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"") {
			t.Errorf("%s: %s", name, head)
		}
		if strings.Contains(signed, r.From) || strings.Contains(signed, "\r\nFrom ") {
			t.Errorf("%s: the signed part has the mailbox's address or a line that may be changed", name)
		}
		for i, c := range signed {
			if c > 126 {
				t.Fatalf("%s: not ASCII at %d", name, i)
			}
		}
	}
	// Not signed: not sent. Nothing listens at that address, and it isn't even tried.
	err = (&Relay{Addr: "127.0.0.1:1", From: "agent@mail.example.com", Signer: broken{}}).Send(t.Context(), recipient(t), letter)
	if !errors.Is(err, ErrSigning) {
		t.Errorf("a mail that can't be signed: %v", err)
	}
}
