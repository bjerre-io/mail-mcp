package tools

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/command"
	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

// readAnswer is what mail_read says about a mail as data. The text of the answer has the
// same facts, as some clients pass on only one of the two.
type readAnswer struct {
	ID          int64        `json:"mail_id"`
	ReceivedAt  string       `json:"received_at"`
	ReadAt      string       `json:"read_at" jsonschema:"the time now"`
	Encrypted   bool         `json:"encrypted" jsonschema:"whether it came encrypted"`
	Decrypted   bool         `json:"decrypted" jsonschema:"whether it could be decrypted"`
	Signature   signer       `json:"signature"`
	Instruction *instruction `json:"instruction,omitempty" jsonschema:"left out for the later parts of a long text"`
	Mail        string       `json:"mail" jsonschema:"the mail's headers and text, between untrusted-content markers. The signed instruction isn't repeated in it"`
	NextOffset  int          `json:"next_offset,omitempty" jsonschema:"where a long text goes on"`
}

type signer struct {
	Status      string   `json:"status" jsonschema:"valid: your user's key, over all of signed_parts; unknown_key: some other key, not checked; invalid: changed on the way or forged; none: not signed; not_checked"`
	Verified    bool     `json:"verified" jsonschema:"true for valid only"`
	Fingerprint string   `json:"signer_fingerprint,omitempty" jsonschema:"the primary key's, for valid only"`
	Signing     string   `json:"signing_key_fingerprint,omitempty" jsonschema:"that of the key or subkey that signed"`
	Name        string   `json:"signer_user_id,omitempty"`
	SignedAt    string   `json:"signed_at,omitempty" jsonschema:"by the signature itself"`
	ID          string   `json:"signature_id,omitempty" jsonschema:"the same for the same signed content and time, in whatever mail it comes"`
	Repeats     int64    `json:"repeats_mail_id,omitempty" jsonschema:"an earlier mail with the same signature_id: anybody who has a signed mail can send it again"`
	Signed      []string `json:"signed_parts,omitempty"`
	Unsigned    []string `json:"unsigned_parts,omitempty"`
}

type instruction struct {
	Present  bool   `json:"present" jsonschema:"true only if the signature is valid, this isn't a repeat, and the first line of the signed text is the one that starts an instruction"`
	Reason   string `json:"reason,omitempty" jsonschema:"why there is none, if the first line is there: repeat"`
	Text     string `json:"text,omitempty" jsonschema:"your user's own words, without what they quote"`
	Until    string `json:"valid_until,omitempty"`
	Validity string `json:"validity,omitempty" jsonschema:"declared: see valid_until; none: the text doesn't say; unreadable: it says something this server doesn't understand"`
	More     bool   `json:"followed_by_other_text,omitempty" jsonschema:"text that isn't part of it, such as a quote, stands in mail"`
}

func describe(s store.Signature) signer {
	out := signer{Status: "not_checked"}
	switch s.Verdict {
	case pgp.Owner:
		out = signer{Status: "valid", Verified: true, Fingerprint: s.By, Signing: s.With, Name: s.Name, SignedAt: exact(*s.SignedAt),
			ID: hex.EncodeToString(s.Digest), Repeats: s.Repeats,
			Signed: []string{"text", "attachments"}, Unsigned: []string{"from", "to", "subject", "date"}}
	case pgp.Unknown:
		out.Status = "unknown_key"
	case pgp.Bad:
		out.Status = "invalid"
	case pgp.None:
		out.Status = "none"
	}
	return out
}

func (s signer) String() string {
	out := fmt.Sprintf("signature=%s, signer_fingerprint=%s, signing_key_fingerprint=%s, signer_user_id=%q, signed_at=%s, signature_id=%s, signed_parts=%s, unsigned_parts=%s",
		s.Status, s.Fingerprint, s.Signing, s.Name, s.SignedAt, s.ID, strings.Join(s.Signed, ","), strings.Join(s.Unsigned, ","))
	if s.Repeats != 0 {
		out += fmt.Sprintf(", repeats_mail_id=%d", s.Repeats)
	}
	return out
}

func (i *instruction) String() string {
	out := fmt.Sprintf("instruction present=%t", i.Present)
	if i.Reason != "" {
		out += ", reason=" + i.Reason
	}
	if i.Present {
		out += ", validity=" + i.Validity
		if i.Until != "" {
			out += ", valid_until=" + i.Until
		}
		out += fmt.Sprintf(", followed_by_other_text=%t, text=%q", i.More, i.Text)
	}
	return out
}

// instruction looks for one in a mail. It is read from the mail as it came: the text that
// is kept for reading has lost what tells the owner's words from those they quote.
func (t *tools) instruction(ctx context.Context, id int64) (*instruction, error) {
	raw, sig, err := t.box.Raw(ctx, id)
	if err != nil {
		return nil, err
	}
	none := &instruction{}
	if raw == nil || sig.Verdict != pgp.Owner || sig.SignedAt == nil {
		return none, nil
	}
	m, err := mailmsg.Parse(raw)
	if err != nil {
		return none, nil
	}
	c := t.form.Find(shown(m.First), *sig.SignedAt)
	if c == nil {
		return none, nil
	}
	if sig.Repeats != 0 {
		return &instruction{Reason: "repeat"}, nil
	}
	i := &instruction{Present: true, Text: c.Text, Validity: c.Validity, More: c.More}
	if c.Validity == command.Declared {
		i.Until = c.Until.Format(time.RFC3339)
	}
	return i, nil
}
