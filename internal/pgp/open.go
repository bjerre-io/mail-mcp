package pgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
)

// Whether a mail was encrypted (PGP/MIME).
const (
	Plain  = "no"
	Sealed = "yes"    // and it is decrypted
	Locked = "failed" // for another key, damaged, too large, or there is no key
)

const maxPlain = 16 << 20 // bytes of a decrypted mail; packed, a small one can hold gigabytes

// Reader opens mails with the keys there are; either may be nil.
type Reader struct {
	Own   *Signer // the mailbox's own key: decrypts
	Owner *Key    // whose signatures count
}

type Opened struct {
	// Raw is the mail as if it had never been encrypted: its own headers, with the
	// decrypted content.
	Raw        []byte
	Encryption string
	Signature  Result // empty without the owner's key
}

// Open decrypts a raw mail that arrived at the given time, if need be, and says who signed it.
func (r *Reader) Open(raw []byte, arrived time.Time) Opened {
	o := Opened{Raw: raw, Encryption: Plain}
	message, encrypted := ciphertext(raw)
	var within Result // the signature inside the encryption
	if encrypted {
		o.Encryption = Locked
		if content, sig, err := r.decrypt(message, arrived); err == nil {
			o.Raw, o.Encryption, within = join(raw, content), Sealed, sig
		}
	}
	if r.Owner != nil {
		// Signed first and then encrypted, or both in one.
		if o.Signature = r.Owner.Check(o.Raw, arrived); o.Signature.Verdict == None && within.Verdict != "" {
			o.Signature = within
		}
	}
	return o
}

// ciphertext returns what is encrypted in a mail, and whether it is an encrypted one.
func ciphertext(raw []byte) (message []byte, encrypted bool) {
	m, err := mailmsg.Parse(raw)
	if err != nil {
		return nil, false
	}
	ctype, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || ctype != "multipart/encrypted" || !strings.EqualFold(params["protocol"], "application/pgp-encrypted") {
		return nil, false
	}
	parts := split(body(raw), params["boundary"])
	if len(parts) != 2 {
		return nil, true
	}
	_, data, _ := mailmsg.Open(parts[1], 1)
	if i := bytes.Index(data, []byte("-----BEGIN PGP MESSAGE-----")); i > 0 {
		data = data[i:]
	}
	return data, true
}

var errLocked = errors.New("it can't be decrypted")

func (r *Reader) decrypt(message []byte, arrived time.Time) (content []byte, sig Result, err error) {
	if r.Own == nil {
		return nil, sig, errLocked
	}
	block, err := armor.Decode(bytes.NewReader(message))
	if err != nil || block.Type != "PGP MESSAGE" {
		return nil, sig, errLocked
	}
	ring := openpgp.EntityList{r.Own.key}
	if r.Owner != nil {
		ring = append(ring, r.Owner.ring...)
	}
	limit := int64(maxPlain)
	conf := &packet.Config{Time: func() time.Time { return arrived.Add(ahead) }, MaxDecompressedMessageSize: &limit}
	md, err := openpgp.ReadMessage(block.Body, ring, nil, conf)
	if err != nil || !md.IsEncrypted {
		return nil, sig, errLocked
	}
	// Nothing is used before all of it has been read: only then it is known that nobody
	// changed it on the way.
	content, err = io.ReadAll(io.LimitReader(md.UnverifiedBody, maxPlain+1))
	if err != nil || len(content) > maxPlain {
		return nil, sig, errLocked
	}
	switch {
	case !md.IsSigned:
		sig.Verdict = None
	case md.SignedBy == nil || r.Owner == nil || !bytes.Equal(md.SignedBy.Entity.PrimaryKey.Fingerprint, r.Owner.ring[0].PrimaryKey.Fingerprint) || errors.Is(md.SignatureError, pgperrors.ErrUnknownIssuer):
		sig.Verdict = Unknown
	case md.SignatureError != nil || md.Signature == nil:
		sig.Verdict = Bad
	default:
		h := sha256.New()
		binary.Write(h, binary.BigEndian, md.Signature.CreationTime.Unix())
		h.Write(content)
		sig = Result{Verdict: Owner, SignedAt: md.Signature.CreationTime, Digest: h.Sum(nil)}
	}
	return content, sig, nil
}

// join puts decrypted content under a mail's headers. Of the headers only those about the
// content are taken from the inside, and none of them from the outside.
func join(raw, content []byte) []byte {
	outside, _ := fields(raw)
	inside, rest := fields(content)
	var b bytes.Buffer
	for _, f := range outside {
		if !aboutContent(f) {
			b.Write(f)
		}
	}
	for _, f := range inside {
		if aboutContent(f) {
			b.Write(f)
		}
	}
	b.WriteString("\r\n")
	b.Write(rest)
	return b.Bytes()
}

func aboutContent(field []byte) bool {
	name, _, _ := bytes.Cut(field, []byte(":"))
	return bytes.HasPrefix(bytes.ToLower(bytes.TrimSpace(name)), []byte("content-"))
}

// fields returns the header fields, each with its line ends, and what follows them.
func fields(raw []byte) (out [][]byte, rest []byte) {
	for len(raw) > 0 {
		n := bytes.IndexByte(raw, '\n') + 1
		if n == 0 {
			n = len(raw)
		}
		line := raw[:n]
		raw = raw[n:]
		switch {
		case len(bytes.TrimRight(line, "\r\n")) == 0:
			return out, raw
		case (line[0] == ' ' || line[0] == '\t') && len(out) > 0:
			out[len(out)-1] = append(bytes.Clone(out[len(out)-1]), line...)
		default:
			out = append(out, line)
		}
	}
	return out, nil
}
