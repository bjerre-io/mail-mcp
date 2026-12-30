// Package smtpout hands one mail to the relay (SMTP2GO). It takes only a
// recipient that SimpleLogin gave, and the envelope sender and From are always the
// mailbox's address: SimpleLogin knows the mailbox by it.
package smtpout

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
)

type Relay struct {
	Addr               string // host:port, with STARTTLS
	Username, Password string
	From               string      // the mailbox's address
	TLS                *tls.Config // for tests; nil: the system's authorities
	Signer             Signer      // nil: mail goes out unsigned
}

// Signer makes a PGP signature (package pgp).
type Signer interface {
	Sign(part []byte, now time.Time) ([]byte, error)
}

// ErrSigning: the mail couldn't be signed or encrypted, so nothing was sent.
var ErrSigning = errors.New("the mail can't be signed or encrypted")

type Mail struct {
	Subject, Body              string
	HTML                       string // the same as Body, formatted; "": plain text only
	Files                      []File
	MessageID, InReplyTo, Refs string
	// Seal encrypts the content, and signs it (package pgp). nil: it goes out readable,
	// signed by the relay's Signer.
	Seal func(part []byte, now time.Time) ([]byte, error)
}

// Timeout is for the whole conversation.
const Timeout = 40 * time.Second // up to 14 MB

// Unsure means that the relay got the whole mail, but its answer didn't arrive: it may
// have been sent. After any other error it was not.
type Unsure struct{ Err error }

func (u *Unsure) Error() string { return "the relay's answer is missing: " + u.Err.Error() }
func (u *Unsure) Unwrap() error { return u.Err }

func (r *Relay) Send(ctx context.Context, to simplelogin.Recipient, m Mail) error {
	if to.String() == "" {
		return errors.New("no recipient")
	}
	raw, err := r.message(to.String(), m, time.Now())
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(r.Addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", r.Addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	_, domain, _ := strings.Cut(r.From, "@")
	if err := c.Hello(domain); err != nil {
		return err
	}
	conf := r.TLS.Clone()
	if conf == nil {
		conf = &tls.Config{}
	}
	conf.ServerName, conf.MinVersion = host, tls.VersionTLS12
	if err := c.StartTLS(conf); err != nil { // without it, nothing more is said
		return fmt.Errorf("no encrypted connection: %w", err)
	}
	if err := c.Auth(smtp.PlainAuth("", r.Username, r.Password, host)); err != nil {
		return fmt.Errorf("signing in: %w", err)
	}
	if err := c.Mail(r.From); err != nil {
		return fmt.Errorf("the sender: %w", err)
	}
	if err := c.Rcpt(to.String()); err != nil {
		return fmt.Errorf("the recipient: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err // without the line that ends it, no mail is taken
	}
	if err := w.Close(); err != nil {
		if refused := (*textproto.Error)(nil); errors.As(err, &refused) {
			return err
		}
		return &Unsure{err}
	}
	c.Quit() // it is sent, however this ends
	return nil
}

var id = regexp.MustCompile(`^<[!-;=?-~]+>$`)

// IDs keeps the well-formed message ids of a header, the last n.
func IDs(s string, n int) string {
	var out []string
	for _, f := range strings.Fields(s) {
		if len(f) <= 250 && id.MatchString(f) {
			out = append(out, f)
		}
	}
	return strings.Join(out[max(0, len(out)-n):], " ")
}

func (r *Relay) message(to string, m Mail, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	for _, h := range []struct{ name, value string }{
		{"From", "<" + r.From + ">"},
		{"To", "<" + to + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", m.Subject)},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", m.MessageID},
		{"In-Reply-To", m.InReplyTo},
		{"References", strings.ReplaceAll(m.Refs, " ", "\r\n ")},
		{"MIME-Version", "1.0"},
	} {
		// Encoding has taken care of the subject; ids were checked. This is the last net.
		if strings.ContainsAny(strings.ReplaceAll(h.value, "\r\n ", ""), "\r\n\x00") {
			return nil, fmt.Errorf("a line break in %s", h.name)
		}
		if h.value != "" {
			b.WriteString(h.name + ": " + h.value + "\r\n")
		}
	}
	content, err := m.entity()
	if err != nil {
		return nil, err
	}
	if m.Seal != nil {
		message, err := m.Seal(content, now)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSigning, err)
		}
		content = sealed(message)
	} else if r.Signer != nil {
		if content, err = signed(r.Signer, content, now); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSigning, err)
		}
	}
	b.Write(content)
	return b.Bytes(), nil
}
