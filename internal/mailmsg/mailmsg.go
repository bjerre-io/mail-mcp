// Package mailmsg reads a raw mail: its headers, its text and what is attached. Mail comes
// from anybody, so nothing here fails on a strange one: what can't be read is left out,
// and the raw message is kept next to the result.
package mailmsg

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/htmlindex"
)

// Limits on how a mail may be nested, far above what mail programs make.
const (
	maxDepth = 20
	maxParts = 500
)

type Attachment struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Size int    `json:"size"` // bytes, decoded
}

type Message struct {
	// Header holds the fields as they came, in order per name.
	Header mail.Header
	// HeaderText is the whole header block, for people to look at.
	HeaderText string

	From, To, Cc, Subject string // decoded
	MessageID             string
	InReplyTo, References string
	Date                  *time.Time // nil: missing or unreadable

	Text        string // text/plain, or the HTML as plain text
	Attachments []Attachment

	// First is the first piece of text alone, up to where its HTML quotes something. Text
	// has all pieces, and doesn't show where a quote in HTML begins.
	First string
}

// ErrUnreadable: the headers can't be read, so nothing is known about the mail.
var ErrUnreadable = errors.New("unreadable headers")

func Parse(raw []byte) (*Message, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, ErrUnreadable
	}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		return nil, ErrUnreadable
	}
	h := m.Header
	out := &Message{
		Header:     h,
		HeaderText: Clean(string(raw[:len(raw)-len(body)])),
		From:       decodeHeader(h.Get("From")),
		To:         decodeHeader(strings.Join(h["To"], ", ")),
		Cc:         decodeHeader(strings.Join(h["Cc"], ", ")),
		Subject:    decodeHeader(h.Get("Subject")),
		MessageID:  Clean(h.Get("Message-Id")),
		InReplyTo:  Clean(h.Get("In-Reply-To")),
		References: Clean(h.Get("References")),
	}
	// Years Postgres and people can't use are as good as none.
	if d, err := h.Date(); err == nil && d.Year() >= 1970 && d.Year() < 10000 {
		out.Date = &d
	}
	r := reader{}
	p := r.part(textproto.MIMEHeader(h), body, 0)
	out.Text = strings.TrimSpace(Clean(p.text))
	out.Attachments = p.attachments
	out.First = strings.TrimSpace(Clean(r.first))
	return out, nil
}

// part is what one MIME part, with everything under it, comes to.
type part struct {
	text        string
	plain       bool // text was written as plain text, not made from HTML
	attachments []Attachment
}

type reader struct {
	parts int
	files int // attachments so far
	want  int // keep the content of this one; 0: of none
	found *found
	first string
}

func (r *reader) part(h textproto.MIMEHeader, body []byte, depth int) part {
	r.parts++
	if depth > maxDepth || r.parts > maxParts {
		return part{}
	}
	ctype, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if ctype == "" || (err != nil && !errors.Is(err, mime.ErrInvalidMediaParameter)) {
		ctype, params = "text/plain", nil
	}
	disp, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))

	if strings.HasPrefix(ctype, "multipart/") && params["boundary"] != "" {
		return r.multi(ctype, params["boundary"], body, depth)
	}

	data := decodeTransfer(h.Get("Content-Transfer-Encoding"), body)
	name := decodeHeader(dparams["filename"])
	if name == "" {
		name = decodeHeader(params["name"])
	}
	inline := disp != "attachment" && name == ""
	switch {
	case ctype == "text/plain" && inline:
		text := newlines(decodeCharset(params["charset"], data))
		r.begins(text)
		return part{text: text, plain: true}
	case ctype == "text/html" && inline:
		text := decodeCharset(params["charset"], data)
		own := text
		if at := quote.FindStringIndex(text); at != nil {
			own = text[:at[0]]
		}
		r.begins(htmlText(own))
		return part{text: htmlText(text)}
	}
	if r.files++; r.files == r.want {
		r.found = &found{data, params["charset"]}
	}
	return part{attachments: []Attachment{{Name: name, Type: Clean(ctype), Size: len(data)}}}
}

// quote finds where HTML starts to quote another mail.
var quote = regexp.MustCompile(`(?i)<blockquote|<[a-z][^>]*(?:class|id|type)\s*=[^>]*(?:quote|cite|fwd|forward|replymsg|appendonsend)`)

func (r *reader) begins(text string) {
	if strings.TrimSpace(r.first) == "" {
		r.first = text
	}
}

func (r *reader) multi(ctype, boundary string, body []byte, depth int) part {
	var children []part
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for r.parts <= maxParts {
		// Raw: the transfer encoding is undone in part, the same way for every part.
		p, err := mr.NextRawPart()
		if err != nil {
			break // the end, or a cut-off mail: what was read counts
		}
		data, err := io.ReadAll(p)
		children = append(children, r.part(p.Header, data, depth+1))
		if err != nil {
			break
		}
	}
	var out part
	for _, c := range children {
		out.attachments = append(out.attachments, c.attachments...)
	}
	if ctype == "multipart/alternative" {
		// The same text several times: the plain one, else the first with anything in it.
		for _, c := range children {
			if strings.TrimSpace(c.text) == "" {
				continue
			}
			if c.plain || out.text == "" {
				out.text, out.plain = c.text, c.plain
			}
			if c.plain {
				break
			}
		}
		return out
	}
	var texts []string
	out.plain = true
	for _, c := range children {
		if t := strings.TrimSpace(c.text); t != "" {
			texts = append(texts, t)
			out.plain = out.plain && c.plain
		}
	}
	out.text = strings.Join(texts, "\n\n")
	return out
}

func decodeTransfer(enc string, body []byte) []byte {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		// Anything outside the alphabet is skipped, as mail programs do (RFC 2045).
		keep := make([]byte, 0, len(body))
		for _, c := range body {
			if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
				keep = append(keep, c)
			}
		}
		if len(keep)%4 == 1 {
			keep = keep[:len(keep)-1]
		}
		r = base64.NewDecoder(base64.RawStdEncoding, bytes.NewReader(keep))
	case "quoted-printable":
		r = quotedprintable.NewReader(bytes.NewReader(body))
	default:
		return body
	}
	data, _ := io.ReadAll(r) // broken in the middle: what came before it counts
	return data
}

func decodeCharset(charset string, data []byte) string {
	if e, err := htmlindex.Get(strings.TrimSpace(charset)); err == nil {
		if s, err := e.NewDecoder().Bytes(data); err == nil {
			return string(s)
		}
	}
	if utf8.Valid(data) {
		return string(data)
	}
	if e, err := htmlindex.Get("windows-1252"); err == nil {
		if s, err := e.NewDecoder().Bytes(data); err == nil {
			return string(s)
		}
	}
	return string(data)
}

var words = mime.WordDecoder{CharsetReader: func(charset string, in io.Reader) (io.Reader, error) {
	e, err := htmlindex.Get(charset)
	if err != nil {
		return nil, err
	}
	return e.NewDecoder().Reader(in), nil
}}

// Addresses parses address headers, with names in any charset.
var Addresses = mail.AddressParser{WordDecoder: &words}

// DecodeHeader returns a field's value as one line of text.
func DecodeHeader(s string) string { return decodeHeader(s) }

func decodeHeader(s string) string {
	if d, err := words.DecodeHeader(s); err == nil {
		s = d
	}
	// One line: a decoded word may hold line breaks.
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, Clean(s)))
}

// Clean makes s storable in Postgres: valid UTF-8 without NUL.
func Clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
}

func newlines(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

// stable are the fields a mail keeps from one delivery attempt to the next. Every attempt
// gets trace fields of its own from Cloudflare (Received, ARC-*, Authentication-Results),
// so the raw bytes can't tell a retry from a new mail.
var stable = []string{
	"Message-Id", "Date", "From", "To", "Cc", "Subject", "In-Reply-To", "References",
	"Content-Type", "X-Simplelogin-Type", "X-Simplelogin-Emaillog-Id", "X-Simplelogin-Envelope-To",
}

// Key is the same for every delivery attempt of one mail, and differs between two mails.
func Key(envelopeFrom, envelopeTo string, raw []byte) []byte {
	h := sha256.New()
	add := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	add([]byte(envelopeFrom))
	add([]byte(envelopeTo))
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		add([]byte("raw"))
		add(raw)
		return h.Sum(nil)
	}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		add([]byte("raw"))
		add(raw)
		return h.Sum(nil)
	}
	add([]byte("parsed"))
	for _, name := range stable {
		add([]byte(name))
		for _, v := range m.Header[name] {
			add([]byte(v))
		}
	}
	add([]byte("body"))
	add(body)
	return h.Sum(nil)
}
