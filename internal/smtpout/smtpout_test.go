package smtpout

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http/httptest"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"net/http"
)

// recipient gets one the only way there is: from SimpleLogin's answer.
func recipient(t *testing.T) simplelogin.Recipient {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "contacts") {
			fmt.Fprint(w, `{"contact": "ann@example.org", "reverse_alias_address": "ann_1@simplelogin.co"}`)
			return
		}
		fmt.Fprint(w, `{"aliases": [{"id": 1, "email": "a@example.net", "enabled": true, "mailboxes": [{"email": "agent@mail.example.com"}]}]}`)
	}))
	defer s.Close()
	c := simplelogin.Client{URL: s.URL, Mailbox: "agent@mail.example.com", Sender: "a@example.net", Domains: []string{"simplelogin.co"}}
	r, err := c.To(t.Context(), "ann@example.org")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type relay struct {
	mu     sync.Mutex
	said   []string // each command; those after STARTTLS begin with "+"
	data   string
	noTLS  bool
	refuse string // the command that gets a 550
	hangUp bool   // instead of the answer to the mail
}

func (r *relay) serve(ln net.Listener, conf *tls.Config) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		r.talk(c, conf)
		c.Close()
	}
}

func (r *relay) talk(c net.Conn, conf *tls.Config) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	in, mark := bufio.NewReader(c), ""
	fmt.Fprint(c, "220 hello\r\n")
	for {
		l, err := in.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimSpace(l)
		r.mu.Lock()
		r.said = append(r.said, mark+l)
		r.mu.Unlock()
		verb := strings.ToUpper(strings.Fields(l + " x")[0])
		switch {
		case verb == r.refuse:
			fmt.Fprint(c, "550 no\r\n")
		case verb == "EHLO" && mark == "" && !r.noTLS:
			fmt.Fprint(c, "250-hi\r\n250 STARTTLS\r\n")
		case verb == "EHLO":
			fmt.Fprint(c, "250-hi\r\n250 AUTH PLAIN\r\n")
		case verb == "STARTTLS" && r.noTLS:
			fmt.Fprint(c, "502 no\r\n")
		case verb == "STARTTLS":
			fmt.Fprint(c, "220 go\r\n")
			c = tls.Server(c, conf)
			in, mark = bufio.NewReader(c), "+"
		case verb == "AUTH":
			fmt.Fprint(c, "235 ok\r\n")
		case verb == "DATA":
			fmt.Fprint(c, "354 go\r\n")
			var b strings.Builder
			for {
				l, err := in.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			r.mu.Lock()
			r.data = b.String()
			r.mu.Unlock()
			if r.hangUp {
				return
			}
			if r.refuse == "." {
				fmt.Fprint(c, "554 no\r\n")
			} else {
				fmt.Fprint(c, "250 ok\r\n")
			}
		case verb == "QUIT":
			fmt.Fprint(c, "221 bye\r\n")
			return
		default:
			fmt.Fprint(c, "250 ok\r\n")
		}
	}
}

func start(t *testing.T, r *relay) *Relay {
	t.Helper()
	https := httptest.NewUnstartedServer(nil) // for its certificate, valid for 127.0.0.1
	https.StartTLS()
	t.Cleanup(https.Close)
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go r.serve(ln, &tls.Config{Certificates: https.TLS.Certificates})
	return &Relay{Addr: ln.Addr().String(), Username: "u", Password: "secret", From: "agent@mail.example.com", TLS: &tls.Config{RootCAs: roots}}
}

var letter = Mail{Subject: "Grüße\u2009an alle, " + strings.Repeat("lang ", 30), Body: "Hallo Ann,\n\n.\n.. Köln = schön\n" + strings.Repeat("x", 200),
	MessageID: "<1@example.net>", InReplyTo: "<0@example.org>", Refs: "<a@example.org> <0@example.org>"}

func TestSend(t *testing.T) {
	r := &relay{}
	if err := start(t, r).Send(t.Context(), recipient(t), letter); err != nil {
		t.Fatal(err)
	}
	var from, to []string
	for _, l := range r.said {
		if strings.Contains(l, "AUTH") && !strings.HasPrefix(l, "+") || strings.HasPrefix(l, "MAIL") {
			t.Errorf("said in the clear: %s", l)
		}
		if strings.HasPrefix(l, "+MAIL") {
			from = append(from, l)
		}
		if strings.HasPrefix(l, "+RCPT") {
			to = append(to, l)
		}
	}
	if len(from) != 1 || !strings.HasPrefix(from[0], "+MAIL FROM:<agent@mail.example.com>") || len(to) != 1 || to[0] != "+RCPT TO:<ann_1@simplelogin.co>" {
		t.Errorf("envelope: %v %v", from, to)
	}
	m, err := mail.ReadMessage(strings.NewReader(r.data))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := (&mime.WordDecoder{}).DecodeHeader(m.Header.Get("Subject"))
	body, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
	if subject != letter.Subject || strings.TrimSuffix(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") != letter.Body {
		t.Errorf("another mail went out: %q %q", subject, body)
	}
	for k, want := range map[string]string{"From": "<agent@mail.example.com>", "To": "<ann_1@simplelogin.co>", "Message-Id": letter.MessageID,
		"In-Reply-To": letter.InReplyTo, "References": letter.Refs, "Cc": "", "Bcc": ""} {
		if got := m.Header.Get(k); got != want {
			t.Errorf("%s: %q", k, got)
		}
	}
	for _, l := range strings.Split(r.data, "\r\n") {
		if len(l) > 998 || strings.ContainsAny(l, "\r\n") {
			t.Errorf("a line of %d", len(l))
		}
	}
}

func TestNotSent(t *testing.T) {
	to := recipient(t)
	for name, r := range map[string]*relay{"no TLS": {noTLS: true}, "sign-in refused": {refuse: "AUTH"}, "sender refused": {refuse: "MAIL"},
		"recipient refused": {refuse: "RCPT"}, "mail refused": {refuse: "."}} {
		err := start(t, r).Send(t.Context(), to, letter)
		if unsure := (*Unsure)(nil); err == nil || errors.As(err, &unsure) {
			t.Errorf("%s: %v", name, err)
		}
		if strings.Contains(fmt.Sprint(err), "secret") {
			t.Errorf("%s: the password is in the error", name)
		}
		if name == "no TLS" && strings.Contains(strings.Join(r.said, " "), "AUTH") {
			t.Errorf("went on without TLS: %v", r.said)
		}
	}
	// A certificate nobody vouches for.
	r := &relay{}
	s := start(t, r)
	s.TLS = nil
	if err := s.Send(t.Context(), to, letter); err == nil || r.data != "" {
		t.Errorf("sent to a stranger: %v", err)
	}
	r = &relay{hangUp: true}
	err := start(t, r).Send(t.Context(), to, letter)
	if unsure := (*Unsure)(nil); !errors.As(err, &unsure) {
		t.Errorf("no answer to the mail: %v", err)
	}
	r = &relay{}
	s = start(t, r)
	if err := s.Send(t.Context(), simplelogin.Recipient{}, letter); err == nil {
		t.Error("sent to nobody")
	}
	for _, m := range []Mail{{MessageID: "<a>\r\nBcc: x@example.com"}, {InReplyTo: "<a>\nBcc: x@example.com"}, {Refs: "<a>\r\nBcc: x@example.com"}} {
		if err := s.Send(t.Context(), to, m); err == nil {
			t.Errorf("a line break in a header: %q", r.data)
		}
	}
	if err := s.Send(t.Context(), to, Mail{Subject: "a\r\nBcc: x@example.com", MessageID: "<a@b>"}); err == nil && strings.Contains(r.data, "\nBcc") {
		t.Errorf("a subject made a header: %q", r.data)
	}
}

func TestIDs(t *testing.T) {
	if got := IDs("<a@b> rubbish <c d> <e@f>\r\n <g@h> <ü@b> <"+strings.Repeat("x", 300)+">", 2); got != "<e@f> <g@h>" {
		t.Error(got)
	}
}
