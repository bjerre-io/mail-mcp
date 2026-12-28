package simplelogin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fake has the alias and contacts of an account; answer, if set, is what it says to a new contact.
type fake struct {
	aliases, contacts, answer string
	status                    int
	calls                     []string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authentication") != "key" {
		w.WriteHeader(401)
		return
	}
	first := r.URL.Query().Get("page_id") == "0"
	switch {
	case f.status != 0:
		w.Header().Set("Location", "https://elsewhere.example.com/")
		w.WriteHeader(f.status)
	case r.Method == "POST" && r.URL.Path == "/api/v2/aliases" && first:
		fmt.Fprint(w, f.aliases)
	case r.Method == "GET" && r.URL.Path == "/api/aliases/7/contacts" && r.URL.Query().Get("page_id") == "1":
		fmt.Fprint(w, f.contacts)
	case r.Method == "GET" && r.URL.Path == "/api/aliases/7/contacts" && first:
		fmt.Fprint(w, `{"contacts": [{"contact": "x@example.org", "reverse_alias_address": "x_1@simplelogin.co"}]}`)
	case r.Method == "POST" && r.URL.Path == "/api/aliases/7/contacts":
		if f.answer != "" {
			fmt.Fprint(w, f.answer)
			return
		}
		var in struct{ Contact string }
		json.NewDecoder(r.Body).Decode(&in)
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"contact": in.Contact, "reverse_alias_address": "new_1@simplelogin.co"})
	default:
		fmt.Fprint(w, `{}`)
	}
}

const mine = `{"aliases": [{"id": 6, "email": "not.agent@example.net", "enabled": true, "mailboxes": [{"email": "agent@mail.example.com"}]},
	{"id": 7, "email": "agent@example.net", "enabled": true, "mailboxes": [{"email": "agent@mail.example.com"}]}]}`

func start(t *testing.T, f *fake) *Client {
	if f.aliases == "" {
		f.aliases = mine
	}
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	return &Client{URL: s.URL, Key: "key", Mailbox: "agent@mail.example.com", Sender: "agent@example.net", Domains: []string{"simplelogin.co"}}
}

func TestTo(t *testing.T) {
	c := start(t, &fake{})
	if r, err := c.To(t.Context(), "ann@example.org"); err != nil || r.String() != "new_1@simplelogin.co" {
		t.Fatalf("%q, %v", r, err)
	}
	for name, f := range map[string]*fake{
		"another domain":    {answer: `{"contact": "ann@example.org", "reverse_alias_address": "ann@example.com"}`},
		"a longer domain":   {answer: `{"contact": "ann@example.org", "reverse_alias_address": "ann@simplelogin.co.example.com"}`},
		"two addresses":     {answer: `{"contact": "ann@example.org", "reverse_alias_address": "a@example.com, b@simplelogin.co"}`},
		"a line break":      {answer: `{"contact": "ann@example.org", "reverse_alias_address": "b@simplelogin.co\r\nBcc: c@example.com"}`},
		"no reverse alias":  {answer: `{"contact": "ann@example.org"}`},
		"about another one": {answer: `{"contact": "bob@example.org", "reverse_alias_address": "bob_1@simplelogin.co"}`},
		"no JSON":           {answer: `<html>`},
		"alias off":         {aliases: strings.Replace(mine, `net", "enabled": true, "mailboxes": [{"email": "agent@mail.example.com"}]}]`, `net", "enabled": false, "mailboxes": [{"email": "agent@mail.example.com"}]}]`, 1)},
		"another mailbox":   {aliases: `{"aliases": [{"id": 7, "email": "agent@example.net", "enabled": true, "mailboxes": [{"email": "owner@example.com"}]}]}`},
		"no such alias":     {aliases: `{"aliases": []}`},
		"a redirect":        {status: 302},
		"refused":           {status: 403},
	} {
		if r, err := start(t, f).To(t.Context(), "ann@example.org"); err == nil || r != (Recipient{}) {
			t.Errorf("%s: %q, %v", name, r, err)
		} else if strings.Contains(err.Error(), "@") {
			t.Errorf("%s: an address in the error: %v", name, err)
		}
	}
	f := &fake{}
	c = start(t, f)
	for _, bad := range []string{"", "ann", "Ann <ann@example.org>", "a@example.org,b@example.org", "a@example.org\nb", "bob_1@simplelogin.co",
		"agent@mail.example.com", "änn@example.org", `"a b"@example.org`, "a@[127.0.0.1]", "a@localhost"} {
		if _, err := c.To(t.Context(), bad); err == nil {
			t.Errorf("%q is taken", bad)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("asked about them: %v", f.calls)
	}
	c.Key = "old"
	if _, err := c.To(t.Context(), "ann@example.org"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Error(err)
	}
}

// The key stays with SimpleLogin, whatever it answers.
func TestRedirect(t *testing.T) {
	asked := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked++; fmt.Fprint(w, mine) }))
	defer other.Close()
	s := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer s.Close()
	c := start(t, &fake{})
	c.URL = s.URL
	if _, err := c.To(t.Context(), "ann@example.org"); err == nil || asked != 0 {
		t.Errorf("followed %d times, %v", asked, err)
	}
}

func TestBehind(t *testing.T) {
	c := start(t, &fake{contacts: `{"contacts": [{"contact": "Ann B <ann@example.org>", "reverse_alias_address": "ann_1@simplelogin.co"},
		{"contact": "", "reverse_alias_address": "odd_1@simplelogin.co"}, {"contact": "old@example.org"}]}`})
	if got, err := c.Behind(t.Context(), "agent@example.net", "Ann_1@simplelogin.co"); err != nil || got != "ann@example.org" {
		t.Errorf("%q, %v", got, err)
	}
	for _, reverse := range []string{"bob_1@simplelogin.co", "odd_1@simplelogin.co", ""} {
		if got, err := c.Behind(t.Context(), "agent@example.net", reverse); !errors.Is(err, ErrUnknown) {
			t.Errorf("%q: %q, %v", reverse, got, err)
		}
	}
}
