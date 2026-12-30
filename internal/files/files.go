// Package files says which files the agent may attach to a mail: a few types that open
// without running anything, and only if the content is what the name and type say.
package files

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
)

const (
	MaxFiles = 5        // of one mail
	MaxTotal = 10 << 20 // bytes, of one mail
	maxName  = 100      // bytes
)

var types = map[string][]string{ // the endings that go with a type
	"image/png":        {".png"},
	"image/jpeg":       {".jpg", ".jpeg"},
	"image/webp":       {".webp"},
	"image/gif":        {".gif"},
	"application/pdf":  {".pdf"},
	"text/plain":       {".txt", ".md", ".log"},
	"text/csv":         {".csv"},
	"text/calendar":    {".ics"},
	"application/json": {".json"},
}

// Types names what is allowed, for people and agents.
const Types = "image/png, image/jpeg, image/webp, image/gif, application/pdf, text/plain, text/csv, text/calendar, application/json"

func Image(ctype string) bool { return strings.HasPrefix(ctype, "image/") }

// Name returns the name a file gets, without folders, leading dots and characters nobody
// would see, or an error if the type isn't allowed or doesn't go with it.
func Name(name, ctype string) (string, error) {
	name = path.Base(strings.ReplaceAll(mailmsg.Line(mailmsg.Clean(name)), `\`, "/"))
	name = strings.TrimSpace(strings.TrimLeft(name, ". "))
	name = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`"<>|:*?`, r) || unicode.Is(unicode.Cf, r) {
			return '_'
		}
		return r
	}, name)
	ends, ok := types[ctype]
	switch {
	case !ok:
		return "", fmt.Errorf("the type %q isn't allowed; these are: %s", ctype, Types)
	case name == "" || name == "/":
		return "", errors.New("the file has no name")
	case len(name) > maxName:
		return "", fmt.Errorf("the name is longer than %d bytes", maxName)
	case !slices.Contains(ends, strings.ToLower(path.Ext(name))):
		return "", fmt.Errorf("a file of type %s has to end in %s", ctype, strings.Join(ends, " or "))
	}
	return name, nil
}

// Check returns an error if the content isn't of the type.
func Check(ctype string, data []byte) error {
	ok := false
	switch ctype {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		ok = http.DetectContentType(data) == ctype
	case "application/pdf":
		ok = bytes.HasPrefix(data, []byte("%PDF-"))
	case "text/calendar":
		ok = text(data) && bytes.HasPrefix(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), []byte("BEGIN:VCALENDAR"))
	case "application/json":
		ok = text(data) && json.Valid(data)
	case "text/plain", "text/csv":
		ok = text(data)
	}
	switch {
	case len(data) == 0:
		return errors.New("the file is empty")
	case len(data) > MaxTotal:
		return fmt.Errorf("the file is larger than %d MB", MaxTotal>>20)
	case !ok:
		return fmt.Errorf("the content isn't %s", ctype)
	}
	return nil
}

func text(b []byte) bool { return utf8.Valid(b) && !bytes.ContainsRune(b, 0) }
