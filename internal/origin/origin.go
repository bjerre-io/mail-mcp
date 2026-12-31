// Package origin decides whether a mail came to the mailbox through SimpleLogin. Only
// such mail is shown to the agent; anything else is quarantined.
package origin

import (
	"net/mail"
	"strings"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
)

// receiver is how Cloudflare names itself in the Authentication-Results it puts on top.
const receiver = "mx.cloudflare.net"

type Rules struct {
	Mailbox string   // the only address mail is expected for
	Domains []string // the domains SimpleLogin forwards from (simplelogin.co)
}

// Judge returns why the mail is quarantined, or "" if SimpleLogin forwarded it here.
//
// Two things have to hold. Cloudflare says that the From domain is SimpleLogin's (DMARC):
// anybody can write the headers below, but not pass that. And SimpleLogin says that it
// forwarded the mail: its users can write from the same domain, and then it removes every
// header but the usual ones and marks the mail "Reply"; its own notices carry no mark.
func (r Rules) Judge(envelopeTo string, h mail.Header) string {
	if !strings.EqualFold(envelopeTo, r.Mailbox) {
		return "sent to another address"
	}
	if len(h["From"]) != 1 {
		return "not exactly one From header"
	}
	from, err := mailmsg.Addresses.ParseList(h["From"][0])
	if err != nil || len(from) != 1 {
		return "unreadable From header"
	}
	domain := domainOf(from[0].Address)

	// Only the first field is Cloudflare's; one further down may be anybody's.
	results := h["Authentication-Results"]
	if len(results) == 0 {
		return "no authentication result from Cloudflare"
	}
	id, methods, ok := parseResults(results[0])
	if !ok || id != receiver {
		return "no authentication result from Cloudflare"
	}
	dmarc := 0
	for _, m := range methods {
		if m.name != "dmarc" {
			continue
		}
		dmarc++
		if m.result != "pass" {
			return "DMARC did not pass"
		}
		// Every domain it names, if any, is the one in the From header.
		for _, d := range m.from {
			if !strings.EqualFold(domainOf(d), domain) {
				return "DMARC passed for another domain"
			}
		}
	}
	if dmarc != 1 {
		return "no single DMARC result"
	}

	known := false
	for _, d := range r.Domains {
		known = known || strings.EqualFold(d, domain)
	}
	if !known {
		return "not from SimpleLogin"
	}
	if t := h["X-Simplelogin-Type"]; len(t) != 1 || strings.TrimSpace(t[0]) != "Forward" {
		return "from SimpleLogin, but not a forwarded mail"
	}
	if len(h["X-Simplelogin-Emaillog-Id"]) != 1 || Alias(h) == "" {
		return "from SimpleLogin, but not a forwarded mail"
	}
	return ""
}

// Alias is the address the mail was written to, as SimpleLogin names it.
func Alias(h mail.Header) string {
	v := h["X-Simplelogin-Envelope-To"]
	if len(v) != 1 {
		return ""
	}
	a, err := mailmsg.Addresses.Parse(v[0])
	if err != nil {
		return ""
	}
	return strings.ToLower(a.Address)
}

// Sender is the real address a forwarded mail is from, in lower case, "" if that isn't
// clear. SimpleLogin removes this field from what it gets and writes its own, "name
// <address>" or only the address; the name is the sender's, and may look like an address.
// It says who the mail claims to be from: for a domain without a DMARC policy that can be
// forged.
func Sender(h mail.Header) string {
	v := h["X-Simplelogin-Original-From"]
	if len(v) != 1 {
		return ""
	}
	s := strings.TrimSpace(mailmsg.DecodeHeader(v[0]))
	if i := strings.LastIndexByte(s, '<'); i >= 0 {
		var ok bool
		if s, ok = strings.CutSuffix(s[i+1:], ">"); !ok {
			return ""
		}
	}
	if !simplelogin.Plain(s) {
		return ""
	}
	return strings.ToLower(s)
}

// Warned reports whether SimpleLogin put its warning into the subject: the mail failed the
// check of its sender, but not badly enough to be kept back.
func Warned(subject string) bool {
	return strings.Contains(strings.ToLower(subject), "[possible phishing attempt]")
}

func domainOf(addr string) string {
	return strings.ToLower(addr[strings.LastIndexByte(addr, '@')+1:])
}

type method struct {
	name, result string
	from         []string // values of header.from
}

// parseResults reads one Authentication-Results field (RFC 8601): who says it, and the
// result per method. ok is false for anything that isn't well formed.
func parseResults(field string) (id string, methods []method, ok bool) {
	parts, ok := split(field)
	if !ok || len(parts) == 0 || len(parts[0]) == 0 {
		return "", nil, false
	}
	// The id may be followed by a version.
	if len(parts[0]) > 2 {
		return "", nil, false
	}
	id = strings.ToLower(parts[0][0])
	for _, p := range parts[1:] {
		if len(p) == 0 {
			continue // a trailing ";"
		}
		name, result, found := strings.Cut(p[0], "=")
		if !found {
			continue // "none"
		}
		name, _, _ = strings.Cut(name, "/") // "dkim/1": the method's version
		m := method{name: strings.ToLower(name), result: strings.ToLower(result)}
		for _, kv := range p[1:] {
			if k, v, found := strings.Cut(kv, "="); found && strings.EqualFold(k, "header.from") {
				m.from = append(m.from, v)
			}
		}
		methods = append(methods, m)
	}
	return id, methods, true
}

// split cuts the field at ";" and each piece into words, without comments. Quoted text
// stays whole and loses its quotes; spaces around "=" don't separate.
func split(s string) (parts [][]string, ok bool) {
	var words []string
	var w strings.Builder
	inWord, joined := false, false // joined: the last thing was "=", the next word belongs to it
	end := func() {
		if inWord {
			words = append(words, w.String())
			w.Reset()
			inWord = false
		}
	}
	space := false
	put := func(c byte) {
		if space && inWord && c != '=' && !joined {
			end()
		}
		space, joined = false, c == '='
		w.WriteByte(c)
		inWord = true
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '\t', '\r', '\n':
			space = true
		case '(':
			depth := 1
			for i++; i < len(s) && depth > 0; i++ {
				switch s[i] {
				case '\\':
					i++
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			if depth > 0 {
				return nil, false
			}
			i--
			space = true
		case '"':
			closed := false
			for i++; i < len(s); i++ {
				if s[i] == '"' {
					closed = true
					break
				}
				if s[i] == '\\' {
					if i++; i == len(s) {
						break
					}
				}
				// A quoted "=" doesn't join: it is part of the value.
				put(s[i])
				joined = false
			}
			if !closed {
				return nil, false
			}
		case ';':
			end()
			parts, words = append(parts, words), nil
			space, joined = false, false
		default:
			put(c)
		}
	}
	end()
	return append(parts, words), true
}
