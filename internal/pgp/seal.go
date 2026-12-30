package pgp

import (
	"bytes"
	"crypto"
	"errors"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Seals says whether mail to this address is encrypted: it is one that the owner's key
// names. The key was compared by its fingerprint, so its names are the owner's.
func (r *Reader) Seals(address string) bool {
	if r == nil || r.Owner == nil {
		return false
	}
	for _, id := range r.Owner.ring[0].Identities {
		if id.UserId != nil && id.UserId.Email != "" && strings.EqualFold(id.UserId.Email, strings.TrimSpace(address)) {
			return true
		}
	}
	return false
}

// Seal encrypts a MIME part to the owner and signs it with the mailbox's own key, in one
// message: nobody on the way can see or remove the signature.
func (r *Reader) Seal(part []byte, now time.Time) ([]byte, error) {
	if r.Owner == nil {
		return nil, errors.New("there is no key to encrypt with")
	}
	var own *openpgp.Entity
	if r.Own != nil {
		own = r.Own.key
	}
	conf := &packet.Config{DefaultHash: crypto.SHA256, DefaultCipher: packet.CipherAES256, Time: func() time.Time { return now }}
	var b bytes.Buffer
	a, err := armor.Encode(&b, "PGP MESSAGE", nil)
	if err != nil {
		return nil, err
	}
	w, err := openpgp.Encrypt(a, r.Owner.ring, own, &openpgp.FileHints{IsBinary: true}, conf)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(part); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := a.Close(); err != nil {
		return nil, err
	}
	return append(bytes.TrimRight(crlf(b.Bytes()), "\r\n"), '\r', '\n'), nil
}
