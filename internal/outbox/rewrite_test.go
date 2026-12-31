package outbox

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/store"
)

// slept is a store that the agent's computer hasn't asked for a while.
type slept struct{ *store.Store }

func (slept) AskedForNews() time.Time { return time.Now().Add(-3 * time.Minute) }

func (s *site) refresh(path string) (int, string, string) {
	r := httptest.NewRequest("GET", "https://outbox.example.com"+path, nil)
	r.Header.Set("X-Forwarded-User", "owner")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	return w.Code, w.Header().Get("Refresh"), w.Header().Get("Location")
}

func TestRewrite(t *testing.T) {
	s := start(t)
	one := s.ask(store.Request{Subject: "Lunch", Body: "The old text"})
	form := s.token(one)
	if code, body := s.do("POST", one+"/rewrite", form); code != 400 || !strings.Contains(body, "write what should change") {
		t.Errorf("without a note: %d", code)
	}
	if _, r, _ := s.refresh(one); r != "" {
		t.Errorf("a page with a field to write in reloads: %q", r)
	}
	form.Set("note", "Shorter <b>")
	if code, _ := s.do("POST", one+"/rewrite", form, "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Errorf("from another site: %d", code)
	}
	if code, _ := s.do("POST", one+"/rewrite", form); code != 303 {
		t.Fatal(code)
	}
	body := s.state(one, "Waiting for the new version")
	if !strings.Contains(body, "is being told") || strings.Contains(body, "textarea") || strings.Contains(body, "/send") || !strings.Contains(body, "/reject") {
		t.Error(body)
	}
	if code, r, _ := s.refresh(one + "?next"); code != 200 || r != "3; url="+one+"?next" {
		t.Errorf("the page doesn't wait: %d %q", code, r)
	}
	if strings.Contains(body, "asleep") {
		t.Error("asleep, though it has only just started")
	}
	s.page.Store = slept{s.db}
	if body := s.state(one, "Waiting for the new version"); !strings.Contains(body, "asleep") || !strings.Contains(body, "changes to request 1.") {
		t.Error("it doesn't say that the agent can't be told")
	}
	if err := s.db.Reported(t.Context(), []int64{1}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.state(one, "Waiting for the new version"), "is writing") {
		t.Error("it doesn't say that the agent knows")
	}
	if code, _ := s.do("POST", one+"/send", form); code != 409 {
		t.Errorf("the old version can be sent: %d", code)
	}

	two := s.ask(store.Request{Subject: "Dinner", Body: "New", To: "eve@example.org", Replaces: 1})
	if code, _, to := s.refresh(one + "?next"); code != 303 || to != two {
		t.Errorf("it doesn't go on to the new version: %d %q", code, to)
	}
	if code, r, _ := s.refresh(one); code != 200 || r != "" {
		t.Errorf("the old version can't be read: %d %q", code, r)
	}
	body = s.state(two, "Waiting for you")
	for _, want := range []string{"Shorter &lt;b&gt;", "another address than before: that was ann@example.org", "another subject than before: that was Lunch", "The old text"} {
		if !strings.Contains(body, want) {
			t.Errorf("not shown: %s", want)
		}
	}
	if strings.Contains(body, "attachments are not the same") {
		t.Error("no files, but they differ")
	}
	if code, _ := s.do("POST", two+"/send", form); code != 403 || len(s.w.sent) != 0 {
		t.Errorf("the old version's button sends the new one: %d", code)
	}
	if code, _ := s.do("POST", two+"/send", s.token(two)); code != 303 || len(s.w.sent) != 1 || s.w.sent[0].Body != "New" {
		t.Errorf("sent %v", s.w.sent)
	}
}
