package smtpout

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"
)

// File is attached to a mail. With an ID it stands in the HTML, as cid:ID.
type File struct {
	Name, Type, ID string
	Data           []byte
}

// signed puts a part and its signature together (PGP/MIME, RFC 3156). Everything in the part
// is ASCII with short lines already, so nothing on the way has a reason to change it.
func signed(s Signer, part []byte, now time.Time) ([]byte, error) {
	// Some servers write ">From " for a line that begins with "From ".
	part = bytes.ReplaceAll(part, []byte("\r\nFrom "), []byte("\r\n=46rom "))
	sig, err := s.Sign(part, now)
	if err != nil {
		return nil, err
	}
	sig = append([]byte("Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n"+
		"Content-Description: OpenPGP digital signature\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n"), sig...)
	return multi(`signed; micalg=pgp-sha256; protocol="application/pgp-signature"`, [][]byte{part, sig}), nil
}

// sealed puts an encrypted part in a mail (PGP/MIME, RFC 3156).
func sealed(message []byte) []byte {
	return multi(`encrypted; protocol="application/pgp-encrypted"`, [][]byte{
		[]byte("Content-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n"),
		append([]byte("Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n"+
			"Content-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n"), message...),
	})
}

// entity returns the mail's content with its own headers, from Content-Type on:
//
//	multipart/mixed         if there are files that don't stand in the text
//	  multipart/alternative if there is HTML
//	    text/plain
//	    multipart/related   if files stand in the text
//	      text/html
//	      files
//	  files
func (m Mail) entity() ([]byte, error) {
	var inside, beside [][]byte
	for _, f := range m.Files {
		e, err := f.entity(m.HTML != "" && f.ID != "")
		if err != nil {
			return nil, err
		}
		if m.HTML != "" && f.ID != "" {
			inside = append(inside, e)
		} else {
			beside = append(beside, e)
		}
	}
	out, err := textPart("plain", m.Body)
	if err != nil {
		return nil, err
	}
	if m.HTML != "" {
		rich, err := textPart("html", m.HTML)
		if err != nil {
			return nil, err
		}
		if len(inside) > 0 {
			rich = multi(`related; type="text/html"`, append([][]byte{rich}, inside...))
		}
		out = multi("alternative", [][]byte{out, rich})
	}
	if len(beside) > 0 {
		out = multi("mixed", append([][]byte{out}, beside...))
	}
	return out, nil
}

func textPart(kind, s string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("Content-Type: text/" + kind + "; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	q := quotedprintable.NewWriter(&b)
	if _, err := q.Write([]byte(s)); err != nil {
		return nil, err
	}
	if err := q.Close(); err != nil {
		return nil, err
	}
	b.WriteString("\r\n")
	return b.Bytes(), nil
}

func multi(kind string, parts [][]byte) []byte {
	r := make([]byte, 16)
	rand.Read(r) // never fails
	boundary := "=_" + hex.EncodeToString(r)
	b := bytes.NewBufferString("Content-Type: multipart/" + kind + ";\r\n boundary=\"" + boundary + "\"\r\n\r\n")
	for _, p := range parts {
		b.WriteString("--" + boundary + "\r\n")
		b.Write(p)
		b.WriteString("\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes()
}

func (f File) entity(inline bool) ([]byte, error) {
	disposition := "attachment"
	if inline {
		disposition = "inline"
	}
	// Any name comes out in ASCII: this encodes what isn't.
	disposition = mime.FormatMediaType(disposition, map[string]string{"filename": f.Name})
	ctype := f.Type
	if strings.HasPrefix(ctype, "text/") {
		ctype += "; charset=utf-8"
	}
	if disposition == "" || strings.ContainsAny(ctype+f.ID+disposition, "\r\n\x00") {
		return nil, fmt.Errorf("the file's name or type can't be written")
	}
	var b bytes.Buffer
	b.WriteString("Content-Type: " + ctype + "\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: " + disposition + "\r\n")
	if inline {
		b.WriteString("Content-ID: <" + f.ID + ">\r\n")
	}
	b.WriteString("\r\n")
	for s := base64.StdEncoding.EncodeToString(f.Data); s != ""; {
		n := min(76, len(s))
		b.WriteString(s[:n] + "\r\n")
		s = s[n:]
	}
	return b.Bytes(), nil
}
