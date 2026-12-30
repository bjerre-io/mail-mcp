package smtpout

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
)

// tree describes a mail's parts, and collects the files by name.
func tree(t *testing.T, h textproto.MIMEHeader, body io.Reader, found map[string]string) string {
	t.Helper()
	ctype, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ctype, "multipart/") {
		b, err := io.ReadAll(body)
		if err != nil {
			t.Fatal(err)
		}
		found[ctype+h.Get("Content-ID")] = string(b)
		return ctype
	}
	var parts []string
	for r := multipart.NewReader(body, params["boundary"]); ; {
		p, err := r.NextPart() // undoes quoted-printable, not base64
		if err == io.EOF {
			return ctype + "(" + strings.Join(parts, " ") + ")"
		}
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, tree(t, p.Header, p, found))
	}
}

func TestParts(t *testing.T) {
	png := File{Name: "Otter für Ann.png", Type: "image/png", ID: "1@example.net", Data: bytes.Repeat([]byte{0, 255, 10, 13}, 100)}
	pdf := File{Name: "a.pdf", Type: "application/pdf", Data: []byte("%PDF-")}
	for want, m := range map[string]Mail{
		"text/plain": {Body: "Hi"},
		"multipart/alternative(text/plain text/html)":                                                               {Body: "Hi", HTML: "<p>Hi"},
		"multipart/mixed(text/plain image/png application/pdf)":                                                     {Body: "Hi", Files: []File{png, pdf}},
		"multipart/alternative(text/plain multipart/related(text/html image/png))":                                  {Body: "Hi", HTML: "<p>", Files: []File{png}},
		"multipart/mixed(multipart/alternative(text/plain multipart/related(text/html image/png)) application/pdf)": {Body: "Hi", HTML: "<p>", Files: []File{pdf, png}},
	} {
		raw, err := (&Relay{From: "a@example.net"}).message("b@example.org", m, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(strings.TrimSuffix(string(raw), "\r\n"), "\r\n") {
			if len(l) > 998 || strings.ContainsAny(l, "\r\n") {
				t.Errorf("%s: a bad line: %q", want, l)
			}
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]string{}
		if got := tree(t, textproto.MIMEHeader(msg.Header), msg.Body, found); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
		// Read back as a receiver would.
		p, err := mailmsg.Parse(raw)
		if err != nil || p.Text != "Hi" || len(p.Attachments) != len(m.Files) {
			t.Fatalf("%s: %+v, %v", want, p, err)
		}
		for _, a := range p.Attachments {
			if a.Type == "image/png" && (a.Name != png.Name || a.Size != len(png.Data)) {
				t.Errorf("%s: %+v", want, a)
			}
		}
	}
	if _, err := (Mail{Files: []File{{Name: "a", Type: "a/b\r\nBcc: x"}}}).entity(); err == nil {
		t.Error("a line break in a type is taken")
	}
}
