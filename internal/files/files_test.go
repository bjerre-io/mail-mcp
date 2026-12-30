package files

import (
	"strings"
	"testing"
)

const png = "\x89PNG\r\n\x1a\n0000"

func TestName(t *testing.T) {
	for in, want := range map[string]string{
		"a.png": "a.png", "../../etc/a.png": "a.png", `C:\x\a.PNG`: "a.PNG", "..a.png": "a.png", "Grüße 1.png": "Grüße 1.png",
		"a\u202egnp.png": "agnp.png", "a\r\nX: y.png": "a X_ y.png",
		"a.exe": "", "png": "", "": "", "/": "", "a.png.exe": "", strings.Repeat("a", 100) + ".png": "",
	} {
		if got, err := Name(in, "image/png"); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, ctype := range []string{"text/html", "image/svg+xml", "application/zip", "application/x-msdownload", "", "image/png; x=y"} {
		if _, err := Name("a.png", ctype); err == nil {
			t.Errorf("%s is allowed", ctype)
		}
	}
}

func TestCheck(t *testing.T) {
	for name, c := range map[string]struct {
		ctype, data string
		ok          bool
	}{
		"png": {"image/png", png, true}, "jpeg": {"image/jpeg", "\xff\xd8\xff\xe0", true}, "gif": {"image/gif", "GIF89a..", true},
		"webp": {"image/webp", "RIFF\x00\x00\x00\x00WEBPVP8 ", true}, "pdf": {"application/pdf", "%PDF-1.7\n", true},
		"text": {"text/plain", "Grüße", true}, "calendar": {"text/calendar", "BEGIN:VCALENDAR\r\n", true}, "json": {"application/json", `{"a":1}`, true},
		"a program as png": {"image/png", "MZ\x90\x00", false}, "jpeg as png": {"image/png", "\xff\xd8\xff\xe0", false},
		"html as pdf": {"application/pdf", "<html>%PDF-", false}, "binary as text": {"text/plain", "a\x00b", false},
		"not utf-8": {"text/csv", "\xff\xfe", false}, "text as calendar": {"text/calendar", "hello", false},
		"broken json": {"application/json", "{", false}, "empty": {"text/plain", "", false}, "html": {"text/html", "<p>", false},
		"too large": {"text/plain", strings.Repeat("a", MaxTotal+1), false},
	} {
		if err := Check(c.ctype, []byte(c.data)); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
