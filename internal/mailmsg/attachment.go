package mailmsg

import (
	"bytes"
	"io"
	"net/mail"
	"net/textproto"
)

// Open returns the nth attachment (from 1) of a raw mail with its content, counted as in
// Message.Attachments. text turns the content into text by its declared charset. nil:
// there is no such attachment.
func Open(raw []byte, n int) (a *Attachment, data []byte, text func() string) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || n < 1 {
		return nil, nil, nil
	}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		return nil, nil, nil
	}
	r := reader{want: n}
	all := r.part(textproto.MIMEHeader(m.Header), body, 0).attachments
	if n > len(all) || r.found == nil {
		return nil, nil, nil
	}
	return &all[n-1], r.found.data, func() string { return newlines(decodeCharset(r.found.charset, r.found.data)) }
}

type found struct {
	data    []byte
	charset string
}
