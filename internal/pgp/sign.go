package pgp

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Signer signs mail with the mailbox's own key.
type Signer struct {
	key *openpgp.Entity
	// Until is when the key expires; zero: never.
	Until time.Time
	// Fingerprint is the whole one, in groups of four.
	Fingerprint string
}

// ReadSigner reads an armored private key without a passphrase. fingerprint has to be its own.
func ReadSigner(armored []byte, fingerprint string) (*Signer, error) {
	ring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil {
		return nil, fmt.Errorf("the signing key: %w", err)
	}
	if len(ring) != 1 || ring[0].PrivateKey == nil || ring[0].PrivateKey.Encrypted {
		return nil, errors.New("the signing key: want one private key without a passphrase")
	}
	e := ring[0]
	fp := hex.EncodeToString(e.PrimaryKey.Fingerprint)
	if fp != strings.ToLower(strings.ReplaceAll(fingerprint, " ", "")) {
		return nil, errors.New("the signing key doesn't have the configured fingerprint")
	}
	s := &Signer{key: e}
	for i := 0; i < len(fp); i += 4 {
		s.Fingerprint += " " + strings.ToUpper(fp[i:min(i+4, len(fp))])
	}
	s.Fingerprint = s.Fingerprint[1:]
	if id := e.PrimaryIdentity(); id != nil && id.SelfSignature != nil && id.SelfSignature.KeyLifetimeSecs != nil && *id.SelfSignature.KeyLifetimeSecs > 0 {
		s.Until = e.PrimaryKey.CreationTime.Add(time.Duration(*id.SelfSignature.KeyLifetimeSecs) * time.Second)
	}
	if _, err := s.Sign([]byte("x"), time.Now()); err != nil {
		return nil, fmt.Errorf("the signing key: %w", err)
	}
	return s, nil
}

// Sign returns the armored signature of a MIME part, whose lines have to end in CR LF. An
// expired key signs nothing.
func (s *Signer) Sign(part []byte, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	conf := &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return now }}
	if err := openpgp.ArmoredDetachSign(&b, s.key, bytes.NewReader(part), conf); err != nil {
		return nil, err
	}
	return append(bytes.TrimRight(crlf(b.Bytes()), "\r\n"), '\r', '\n'), nil
}
