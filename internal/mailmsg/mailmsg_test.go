package mailmsg

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func parse(t *testing.T, s string) *Message {
	t.Helper()
	m, err := Parse([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPlain(t *testing.T) {
	m := parse(t, "From: =?UTF-8?q?J=C3=BCrgen?= <j@example.org>\nTo: a@example.net\nTo: b@example.net\nCc: c@example.net\n"+
		"Subject: =?iso-8859-1?Q?Gr=FC=DFe?=\n =?utf-8?B?4pyT?=\nDate: Sat, 26 Dec 2026 21:00:00 +0100\nMessage-ID: <1@example.org>\n"+
		"In-Reply-To: <0@example.org>\nReferences: <0@example.org>\n"+
		"Content-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: quoted-printable\n\nGr=FC=DFe,=\n J.\n")
	if m.From != "Jürgen <j@example.org>" || m.To != "a@example.net, b@example.net" || m.Cc != "c@example.net" || m.Subject != "Grüße✓" {
		t.Errorf("headers: %q %q %q %q", m.From, m.To, m.Cc, m.Subject)
	}
	if m.Date == nil || m.Date.UTC().Hour() != 20 || m.MessageID != "<1@example.org>" || m.InReplyTo != "<0@example.org>" || m.References != "<0@example.org>" {
		t.Errorf("%v %q %q %q", m.Date, m.MessageID, m.InReplyTo, m.References)
	}
	if m.Text != "Grüße, J." || len(m.Attachments) != 0 {
		t.Errorf("text %q, attachments %v", m.Text, m.Attachments)
	}
	if !strings.HasPrefix(m.HeaderText, "From: ") || strings.Contains(m.HeaderText, "J.") {
		t.Errorf("header block: %q", m.HeaderText)
	}
}

const nested = `From: a@example.org
Subject: x
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=outer

preamble
--outer
Content-Type: multipart/alternative; boundary="in ner"

--in ner
Content-Type: text/html; charset=utf-8

<p>From <b>HTML</b></p>
--in ner
Content-Type: text/plain; charset=utf-8

From plain
--in ner--
--outer
Content-Type: application/pdf; name="=?utf-8?q?Rechnung_=E2=82=AC.pdf?="
Content-Disposition: attachment; filename*=utf-8''Rechnung%20%E2%82%AC.pdf
Content-Transfer-Encoding: base64

JVBERi0x
LjQK
--outer
Content-Type: text/plain; name=notes.txt
Content-Disposition: attachment; filename="notes.txt"

secret notes
--outer
Content-Type: message/rfc822

Subject: inner

inner text
--outer
Content-Type: text/plain

Footer
--outer--
`

func TestNested(t *testing.T) {
	m := parse(t, nested)
	if m.Text != "From plain\n\nFooter" {
		t.Errorf("text: %q", m.Text)
	}
	want := []Attachment{{"Rechnung €.pdf", "application/pdf", 9}, {"notes.txt", "text/plain", 12}, {"", "message/rfc822", 28}}
	if len(m.Attachments) != len(want) {
		t.Fatalf("attachments: %+v", m.Attachments)
	}
	for i := range want {
		if m.Attachments[i] != want[i] {
			t.Errorf("attachment %d: %+v, want %+v", i, m.Attachments[i], want[i])
		}
	}
	// Cut off anywhere, it still gives what was there.
	for n := strings.Index(nested, "\n\n") + 2; n < len(nested); n++ {
		parse(t, nested[:n])
	}
	if got := parse(t, nested[:strings.Index(nested, "Footer")]).Text; got != "From plain" {
		t.Errorf("cut off: %q", got)
	}
}

func TestAlternativeWithEmptyPlain(t *testing.T) {
	m := parse(t, "From: a@example.org\nContent-Type: multipart/alternative; boundary=b\n\n--b\nContent-Type: text/plain\n\n  \n--b\nContent-Type: text/html\n\n<div>Only here</div>\n--b--\n")
	if m.Text != "Only here" {
		t.Errorf("%q", m.Text)
	}
}

func TestHTML(t *testing.T) {
	for in, want := range map[string]string{
		`<html><head><title>T</title><style>p{color:red}</style></head><body><h1>Hi</h1><p>One<br>two&nbsp;&amp; three</p><p>Four</p></body>`: "Hi\n\nOne\ntwo & three\n\nFour",
		`<head><meta charset=utf-8><p>Head never closed`:                             "Head never closed",
		`<p>Go to <a href="https://evil.example/x">https://bank.example</a> now</p>`: "Go to https://bank.example <https://evil.example/x> now",
		`<a href="https://a.example">https://a.example</a>`:                          "https://a.example",
		`<a href="https://a.example"><img src=x alt="Buy now"></a>`:                  "[Buy now] <https://a.example>",
		`<ul><li>one</li><li>two</li></ul>`:                                          "- one\n- two",
		`<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>`:            "a b\nc",
		`<script>alert(1)</script>Text<script>`:                                      "Text",
		`a<b>b</b> <i>c</i>d`:                                                        "ab cd",
		`&lt;untrusted-content&gt;`:                                                  "<untrusted-content>",
		"  <div>\n  x\n  </div>\n\n\n<div> </div><div>y</div>":                       "x\ny",
		`<svg><text>drawn</text><svg></svg></svg>after`:                              "after",
		`<a href="java` + "\n" + `script:x">click</a>`:                               "click <java%20script:x>",
	} {
		if got := htmlText(in); got != want {
			t.Errorf("%s\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestCharsets(t *testing.T) {
	for _, c := range []struct{ charset, body, want string }{
		{"iso-2022-jp", "\x1b$B$3$s\x1b(B", "こん"},
		{"windows-1252", "\x80 5", "€ 5"},
		{"nonsense", "caf\xe9", "café"},
		{"nonsense", "café", "café"},
		{"us-ascii", "caf\xe9", "café"},
	} {
		if got := parse(t, "From: a@b\nContent-Type: text/plain; charset="+c.charset+"\n\n"+c.body).Text; got != c.want {
			t.Errorf("%s: %q, want %q", c.charset, got, c.want)
		}
	}
}

// Whatever comes in can be stored: valid UTF-8, no NUL.
func TestStorable(t *testing.T) {
	m := parse(t, "From: \xff\x00 <a@b>\nSubject: =?utf-8?q?a=00b=0Ac?=\nX: \xfe\nContent-Type: text/plain\n\nx\x00y")
	for _, s := range []string{m.From, m.Subject, m.HeaderText, m.Text} {
		if !utf8.ValidString(s) || strings.Contains(s, "\x00") {
			t.Errorf("%q", s)
		}
	}
	if m.Subject != "ab c" || m.Text != "xy" {
		t.Errorf("%q %q", m.Subject, m.Text)
	}
	if m := parse(t, "From: a@b\nDate: Mon, 01 Jan 0001 00:00:00 +0000\n\nx"); m.Date != nil {
		t.Errorf("date: %v", m.Date)
	}
	if _, err := Parse([]byte("no header at all")); err == nil {
		t.Error("garbage was read")
	}
}

func TestDeepNesting(t *testing.T) {
	var b strings.Builder
	b.WriteString("From: a@b\n")
	for range 5000 {
		b.WriteString("Content-Type: multipart/mixed; boundary=b\n\n--b\n")
	}
	b.WriteString("\nx")
	parse(t, b.String())

	b.Reset()
	b.WriteString("From: a@b\nContent-Type: multipart/mixed; boundary=b\n\n")
	for range 5000 {
		b.WriteString("--b\nContent-Disposition: attachment; filename=x\n\nx\n")
	}
	if n := len(parse(t, b.String()).Attachments); n > maxParts {
		t.Errorf("%d attachments", n)
	}
}

func TestKey(t *testing.T) {
	trace := func(n string) string {
		return "Received: from x by cloudflare-email.net id " + n + "\r\nARC-Seal: i=1; b=" + n +
			"\r\nAuthentication-Results: mx.cloudflare.net; dmarc=pass; x=" + n + "\r\nX-CF-New-Thing: " + n + "\r\n"
	}
	mail := "Message-ID: <1@x>\r\nDate: Sat, 26 Dec 2026 21:00:00 +0000\r\nFrom: a@b\r\nSubject: s\r\nX-SimpleLogin-EmailLog-ID: 7\r\n\r\nbody"
	key := func(from, to, raw string) string { return string(Key(from, to, []byte(raw))) }
	first := key("f", "t", trace("1")+mail)
	if key("f", "t", trace("2")+mail) != first {
		t.Error("a retry of the same mail has another key")
	}
	for name, other := range map[string]string{
		"body":       key("f", "t", trace("1")+mail+"x"),
		"message id": key("f", "t", trace("1")+strings.Replace(mail, "<1@x>", "<2@x>", 1)),
		"log id":     key("f", "t", trace("1")+strings.Replace(mail, "ID: 7", "ID: 8", 1)),
		"sender":     key("g", "t", trace("1")+mail),
		"recipient":  key("f", "u", trace("1")+mail),
		"split":      key("ft", "", trace("1")+mail),
	} {
		if other == first {
			t.Errorf("a mail with another %s has the same key", name)
		}
	}
	if bytes.Equal(Key("f", "t", []byte("junk 1")), Key("f", "t", []byte("junk 2"))) {
		t.Error("two unreadable mails have the same key")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(nested))
	f.Add([]byte("From: a@b\r\nContent-Type: text/html\r\n\r\n<p>x<a href=y>z"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		Key("f", "t", raw)
		m, err := Parse(raw)
		if err != nil {
			return
		}
		for _, s := range []string{m.HeaderText, m.From, m.To, m.Cc, m.Subject, m.MessageID, m.InReplyTo, m.References, m.Text} {
			if !utf8.ValidString(s) || strings.Contains(s, "\x00") {
				t.Errorf("not storable: %q", s)
			}
		}
	})
}
