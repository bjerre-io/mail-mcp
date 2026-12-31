// Package pgp checks whether the mailbox's owner signed a mail (PGP/MIME, RFC 3156).
//
// Only one key counts, and it comes from the configuration, never from a mail: anybody can
// attach a key with the owner's name on it. A signature covers the text and what is
// attached, not From, Subject, To or Date.
package pgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"reflect"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
)

// What a check can come to.
const (
	None    = "none"    // not signed
	Owner   = "owner"   // the owner's key signed all of the text and attachments
	Unknown = "unknown" // some other key, so it isn't known whether it is valid
	Bad     = "bad"     // changed on the way, forged, or not signed the way it looks
)

// A signature may be this much younger than the mail's arrival: clocks differ.
const ahead = 10 * time.Minute

type Result struct {
	Verdict string
	// For Owner only:
	SignedAt time.Time
	Digest   []byte // the same for the same signed content and time, in whatever mail it comes
	By, With string // the fingerprints of the primary key, and of the key that signed
	Name     string // on the key
}

// Key is the owner's public key.
type Key struct{ ring openpgp.EntityList }

// ReadKey reads an armored public key. fingerprint is the whole one, 40 hex digits or
// more, and has to be the key's: it is what a person compared.
func ReadKey(armored []byte, fingerprint string) (*Key, error) {
	ring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil {
		return nil, fmt.Errorf("the owner's key: %w", err)
	}
	if len(ring) != 1 {
		return nil, fmt.Errorf("the owner's key: %d keys in it, want one", len(ring))
	}
	if ring[0].PrivateKey != nil {
		return nil, errors.New("the owner's key: this is a private key; only the public one belongs here")
	}
	want := strings.ToLower(strings.ReplaceAll(fingerprint, " ", ""))
	if len(want) < 40 || hex.EncodeToString(ring[0].PrimaryKey.Fingerprint) != want {
		return nil, errors.New("the owner's key doesn't have the configured fingerprint")
	}
	return &Key{ring}, nil
}

// Check says who signed a raw mail that arrived at the given time. A signature counts only
// if it is around the whole mail and covers all that Parse shows of it.
func (k *Key) Check(raw []byte, arrived time.Time) Result {
	m, err := mailmsg.Parse(raw)
	if err != nil {
		return Result{Verdict: None}
	}
	ctype, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || ctype != "multipart/signed" || !strings.EqualFold(params["protocol"], "application/pgp-signature") {
		return Result{Verdict: None}
	}
	bad := Result{Verdict: Bad}
	parts := split(body(raw), params["boundary"])
	if len(parts) != 2 {
		return bad // a third part would be shown, but not signed
	}
	signed := parts[0]
	inner, err := mailmsg.Parse(signed)
	sigPart, err2 := mailmsg.Parse(parts[1])
	if err != nil || err2 != nil {
		return bad
	}
	if t, _, err := mime.ParseMediaType(sigPart.Header.Get("Content-Type")); err != nil || t != "application/pgp-signature" {
		return bad
	}
	// What is shown was read from the whole mail. If the signed part alone reads otherwise,
	// something is shown that nobody signed.
	if n := len(m.Attachments) - 1; m.Text != inner.Text || m.First != inner.First || n != len(inner.Attachments) ||
		n > 0 && !reflect.DeepEqual(m.Attachments[:n], inner.Attachments) {
		return bad
	}
	packets, err := signature(parts[1])
	if err != nil {
		return bad
	}
	conf := &packet.Config{Time: func() time.Time { return arrived.Add(ahead) }}
	sig, signer, err := openpgp.VerifyDetachedSignature(k.ring, bytes.NewReader(signed), bytes.NewReader(packets), conf)
	if errors.Is(err, pgperrors.ErrUnknownIssuer) {
		return Result{Verdict: Unknown}
	}
	if err != nil || sig == nil || signer == nil {
		return bad
	}
	h := sha256.New()
	binary.Write(h, binary.BigEndian, sig.CreationTime.Unix())
	h.Write(signed)
	return owned(sig, signer, h.Sum(nil))
}

// owned is the result for a signature that was found valid. If it isn't clear which of the
// owner's keys made it, it doesn't count.
func owned(sig *packet.Signature, signer *openpgp.Entity, digest []byte) Result {
	if sig.IssuerKeyId == nil {
		return Result{Verdict: Bad}
	}
	r := Result{Verdict: Owner, SignedAt: sig.CreationTime, Digest: digest, By: print(signer.PrimaryKey)}
	if id := signer.PrimaryIdentity(); id != nil {
		r.Name = mailmsg.Clean(id.Name)
	}
	if signer.PrimaryKey.KeyId == *sig.IssuerKeyId {
		r.With = r.By
	}
	for _, k := range signer.Subkeys {
		if k.PublicKey.KeyId == *sig.IssuerKeyId {
			r.With = print(k.PublicKey)
		}
	}
	if r.With == "" {
		return Result{Verdict: Bad}
	}
	return r
}

func print(k *packet.PublicKey) string { return strings.ToUpper(hex.EncodeToString(k.Fingerprint)) }

// signature returns the packets in the armored signature part.
func signature(part []byte) ([]byte, error) {
	b := body(part)
	if i := bytes.Index(b, []byte("-----BEGIN PGP SIGNATURE-----")); i >= 0 {
		b = b[i:]
	}
	block, err := armor.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	if block.Type != openpgp.SignatureType {
		return nil, errors.New("not a signature")
	}
	return io.ReadAll(block.Body)
}

// crlf ends every line with CR LF, the form that is signed.
func crlf(b []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
}

// body returns what follows the empty line that ends the headers.
func body(raw []byte) []byte {
	raw = crlf(raw)
	if bytes.HasPrefix(raw, []byte("\r\n")) {
		return raw[2:]
	}
	_, b, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	return b
}

// split returns the parts of a multipart body, byte for byte: mime/multipart gives a part's
// headers only after reading them. The line break before a boundary belongs to the boundary.
// A body that isn't closed has no parts.
func split(b []byte, boundary string) [][]byte {
	if boundary == "" {
		return nil
	}
	var parts [][]byte
	start := -1
	for at := 0; at < len(b); {
		end := bytes.Index(b[at:], []byte("\r\n"))
		next := len(b)
		line := b[at:]
		if end >= 0 {
			line, next = b[at:at+end], at+end+2
		}
		if rest, ok := bytes.CutPrefix(line, []byte("--"+boundary)); ok {
			rest = bytes.TrimRight(rest, " \t")
			last := string(rest) == "--"
			if last || len(rest) == 0 {
				if start >= 0 {
					parts = append(parts, b[start:max(start, at-2)])
				}
				if last {
					return parts
				}
				start = next
			}
		}
		at = next
	}
	return nil
}
