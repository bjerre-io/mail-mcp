package outbox

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/bjerre-io/mail-mcp/internal/rich"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

// What the page shows is what is handed to the relay, to the byte.
func TestFormattedWithFiles(t *testing.T) {
	s := start(t)
	png, pdf := "\x89PNG\r\n\x1a\n\x00\xff", "%PDF-1.7 \x00\xff"
	_, key, err := s.db.NewUpload(t.Context(), "otter.png", "image/png")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Uploaded(t.Context(), key, []byte(png)); err != nil {
		t.Fatal(err)
	}
	doc, _, err := rich.Render("**Hi**, see [this](https://example.org/x)\n\n![Otter](otter.png)", map[string]string{"otter.png": "cid:" + rich.ContentID(1, "agent@example.net")})
	if err != nil {
		t.Fatal(err)
	}
	one := s.ask(store.Request{Subject: "S", Body: "plain", HTML: doc, Attach: []int64{1},
		Files: []store.NewFile{{Name: "a.pdf", Type: "application/pdf", Data: []byte(pdf)}}})
	body := s.state(one, "Waiting for you")
	for _, want := range []string{`<iframe class="mail" sandbox src="/1/html"`, "<b>https://example.org/x</b>", `<img src="/1/file/1"`, `href="/1/file/2"`, "Attachments, 2"} {
		if !strings.Contains(body, want) {
			t.Errorf("not shown: %s", want)
		}
	}
	_, shown := s.do("GET", one+"/html", nil)
	_, shownPNG := s.do("GET", one+"/file/1", nil)
	_, shownPDF := s.do("GET", one+"/file/2", nil)
	two := s.ask(store.Request{Subject: "Other"})
	for _, path := range []string{two + "/file/1", two + "/html", one + "/file/3", one + "/file/x"} {
		if code, _ := s.do("GET", path, nil); code != 404 {
			t.Errorf("%s: %d", path, code)
		}
	}
	for _, path := range []string{one + "/html", one + "/file/1"} {
		if code, _ := s.do("GET", path, nil, "X-Forwarded-User", "other"); code != 403 {
			t.Errorf("%s for somebody else: %d", path, code)
		}
	}

	if code, _ := s.do("POST", one+"/send", s.token(one)); code != 303 {
		t.Fatal(code)
	}
	m := s.w.sent[0]
	if m.Body != "plain" || m.HTML != doc || len(m.Files) != 2 || m.Files[0].ID == "" || m.Files[1].ID != "" {
		t.Fatalf("sent %+v", m)
	}
	if string(m.Files[0].Data) != shownPNG || string(m.Files[1].Data) != shownPDF || shownPNG != png || shownPDF != pdf {
		t.Error("the files that are sent aren't the ones shown")
	}
	data := regexp.MustCompile(`data:image/png;base64,([^"]*)`).FindStringSubmatch(shown)
	if data == nil {
		t.Fatalf("no picture in %s", shown)
	}
	if b, _ := base64.StdEncoding.DecodeString(data[1]); string(b) != png || strings.Replace(shown, data[0], "cid:"+m.Files[0].ID, 1) != m.HTML {
		t.Error("the formatted text that is sent isn't the one shown")
	}
	if body := s.state(one, "Sent"); !strings.Contains(body, "deleted here") || strings.Contains(body, "/file/1") {
		t.Error("the files are still there after sending")
	}
	if log := s.log.String(); strings.Contains(log, "otter") {
		t.Errorf("the log: %s", log)
	}
}
