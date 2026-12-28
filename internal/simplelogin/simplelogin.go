// Package simplelogin turns a real address into the reverse alias that a mail has to go
// to, so that the recipient sees the alias as its sender. The API key opens the whole
// SimpleLogin account; only these three calls are made with it:
//
//	POST /api/v2/aliases              find the alias
//	GET  /api/aliases/<id>/contacts   who is behind a reverse alias
//	POST /api/aliases/<id>/contacts   the reverse alias for an address
package simplelogin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"time"
)

type Client struct {
	URL     string // https://app.simplelogin.io
	Key     string
	Mailbox string   // the agent's address: only its aliases are used
	Sender  string   // the alias that mail goes out as
	Domains []string // where reverse aliases are
}

// Recipient is a reverse alias that SimpleLogin gave for an address. Nothing outside this
// package can make one, and the sending code takes nothing else.
type Recipient struct{ addr string }

func (r Recipient) String() string { return r.addr }

var (
	// ErrUnknown: no contact has this reverse alias.
	ErrUnknown = errors.New("simplelogin: nobody is known behind this address")
	address    = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+)*@([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]$`)
)

// Plain reports whether s is one bare address, in ASCII, so that it can't look like
// another one.
func Plain(s string) bool { return len(s) <= 254 && address.MatchString(s) }

// Theirs reports whether addr is on one of the reverse aliases' domains.
func (c *Client) Theirs(addr string) bool {
	_, domain, _ := strings.Cut(addr, "@")
	return Plain(addr) && slices.ContainsFunc(c.Domains, func(d string) bool { return strings.EqualFold(d, domain) })
}

// To returns the reverse alias for a real address, and makes it if there is none yet.
func (c *Client) To(ctx context.Context, real string) (Recipient, error) {
	if !Plain(real) || c.Theirs(real) || strings.EqualFold(real, c.Mailbox) {
		return Recipient{}, errors.New("simplelogin: not an address to write to")
	}
	id, err := c.alias(ctx, c.Sender)
	if err != nil {
		return Recipient{}, err
	}
	var got contact
	if err := c.call(ctx, "POST", fmt.Sprintf("/api/aliases/%d/contacts", id), map[string]string{"contact": real}, &got); err != nil {
		return Recipient{}, err
	}
	if !strings.EqualFold(got.real(), real) {
		return Recipient{}, errors.New("simplelogin: the answer is about another address")
	}
	if !c.Theirs(got.Reverse) {
		return Recipient{}, errors.New("simplelogin: the answer has no reverse alias on a known domain")
	}
	return Recipient{got.Reverse}, nil
}

// Behind returns the real address behind the reverse alias that a mail to alias came from.
func (c *Client) Behind(ctx context.Context, alias, reverse string) (string, error) {
	id, err := c.alias(ctx, alias)
	if err != nil {
		return "", err
	}
	for page := range maxPages {
		var got struct{ Contacts []contact }
		if err := c.call(ctx, "GET", fmt.Sprintf("/api/aliases/%d/contacts?page_id=%d", id, page), nil, &got); err != nil {
			return "", err
		}
		for _, k := range got.Contacts {
			if k.Reverse != "" && strings.EqualFold(k.Reverse, reverse) {
				if real := k.real(); Plain(real) {
					return real, nil
				}
				return "", ErrUnknown
			}
		}
		if len(got.Contacts) == 0 {
			break
		}
	}
	return "", ErrUnknown
}

type contact struct {
	Contact string `json:"contact"`
	Reverse string `json:"reverse_alias_address"`
}

func (k contact) real() string {
	a, err := mail.ParseAddress(k.Contact)
	if err != nil {
		return ""
	}
	return a.Address
}

// maxPages of 20 entries each.
const maxPages = 25

// alias returns the id of one of the mailbox's aliases, which has to be switched on.
func (c *Client) alias(ctx context.Context, email string) (int64, error) {
	for page := range maxPages {
		var got struct {
			Aliases []struct {
				ID        int64
				Email     string
				Enabled   bool
				Mailboxes []struct{ Email string }
			}
		}
		if err := c.call(ctx, "POST", fmt.Sprintf("/api/v2/aliases?page_id=%d", page), map[string]string{"query": email}, &got); err != nil {
			return 0, err
		}
		for _, a := range got.Aliases {
			if !strings.EqualFold(a.Email, email) {
				continue
			}
			if !a.Enabled {
				return 0, errors.New("simplelogin: the alias is switched off")
			}
			for _, m := range a.Mailboxes {
				if strings.EqualFold(m.Email, c.Mailbox) {
					return a.ID, nil
				}
			}
			return 0, errors.New("simplelogin: the alias belongs to another mailbox")
		}
		if len(got.Aliases) == 0 {
			break
		}
	}
	return 0, errors.New("simplelogin: there is no such alias")
}

// A redirect would carry the key somewhere else.
var client = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// call's errors have the status, never an address or SimpleLogin's own words.
func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.URL, "/")+path, body)
	if err != nil {
		return errors.New("simplelogin: a bad URL")
	}
	r.Header.Set("Authentication", c.Key)
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", "mail-mcp")
	if in != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(r)
	if err != nil {
		return fmt.Errorf("simplelogin: no answer: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return errors.New("simplelogin: the API key was refused (401)")
	case resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated:
		return fmt.Errorf("simplelogin: refused (%d)", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return errors.New("simplelogin: an answer that isn't understood")
	}
	return nil
}
