// Package calendar reads the events of an .ics file (RFC 5545) and writes them down for an
// agent: a few known fields, without the rest of the file.
package calendar

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxEvents = 50
	maxField  = 5000 // characters
	maxGuests = 50
)

// ErrNone: it isn't a calendar file, or has no events.
var ErrNone = errors.New("no events")

type property struct {
	name, value string
	params      map[string]string
}

// Events describes the events. All of it is the words of who made the file.
func Events(ics string) (string, error) {
	ics = strings.TrimPrefix(ics, "\ufeff")
	ics = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(ics)
	ics = strings.NewReplacer("\n ", "", "\n\t", "").Replace(ics) // long lines are folded
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(ics)), "BEGIN:VCALENDAR") {
		return "", ErrNone
	}
	var (
		events [][]property
		event  []property
		within []string // the components we are in
		method string
		others int
	)
	for l := range strings.SplitSeq(ics, "\n") {
		p, ok := parse(l)
		if !ok {
			continue
		}
		at := ""
		if len(within) > 0 {
			at = within[len(within)-1]
		}
		switch {
		case p.name == "BEGIN":
			c := strings.ToUpper(strings.TrimSpace(p.value))
			if c == "VTODO" || c == "VJOURNAL" || c == "VFREEBUSY" {
				others++
			}
			if within = append(within, c); len(within) > 10 {
				return "", ErrNone
			}
			if c == "VEVENT" {
				event = nil
			}
		case p.name == "END":
			if at == "VEVENT" {
				events = append(events, event)
			}
			if len(within) > 0 {
				within = within[:len(within)-1]
			}
		case at == "VEVENT": // not an alarm inside it
			event = append(event, p)
		case at == "VCALENDAR" && p.name == "METHOD":
			method = strings.ToUpper(p.value)
		}
	}
	if len(events) == 0 {
		return "", ErrNone
	}
	var b strings.Builder
	if method = strings.TrimSpace(method); len(method) > 30 {
		method = method[:30]
	}
	switch method {
	case "":
	case "REQUEST":
		b.WriteString("Method: REQUEST, an invitation or a change to one\n")
	case "CANCEL":
		b.WriteString("Method: CANCEL, a cancellation\n")
	case "REPLY":
		b.WriteString("Method: REPLY, an answer to an invitation\n")
	default:
		b.WriteString("Method: " + method + "\n")
	}
	for i, e := range events {
		if i == maxEvents {
			fmt.Fprintf(&b, "\nand %d more events\n", len(events)-maxEvents)
			break
		}
		fmt.Fprintf(&b, "\nEvent %d of %d\n", i+1, len(events))
		describe(&b, e)
	}
	if others > 0 {
		fmt.Fprintf(&b, "\nThe file also has %d entries that aren't events.\n", others)
	}
	return strings.TrimSpace(b.String()), nil
}

// parse splits NAME;PARAM=value;PARAM="value":value.
func parse(l string) (property, bool) {
	quoted, colon := false, -1
	var cuts []int
	for i := 0; i < len(l) && colon < 0; i++ {
		switch c := l[i]; {
		case c == '"':
			quoted = !quoted
		case c == ';' && !quoted:
			cuts = append(cuts, i)
		case c == ':' && !quoted:
			colon = i
		}
	}
	if colon < 1 {
		return property{}, false
	}
	p := property{value: l[colon+1:], params: map[string]string{}}
	start := 0
	for i, end := range append(cuts, colon) {
		if i == 0 {
			p.name = strings.ToUpper(strings.TrimSpace(l[start:end]))
		} else if k, v, ok := strings.Cut(l[start:end], "="); ok {
			p.params[strings.ToUpper(k)] = strings.Trim(v, `"`)
		}
		start = end + 1
	}
	return p, true
}

var labels = []struct{ name, label string }{
	{"UID", "UID"}, {"SEQUENCE", "Sequence"}, {"SUMMARY", "Title"}, {"DTSTART", "Start"}, {"DTEND", "End"}, {"DURATION", "Duration"}, {"RRULE", "Repeats"},
	{"RDATE", "Also on"}, {"EXDATE", "Not on"}, {"RECURRENCE-ID", "Changes only the one on"}, {"LOCATION", "Place"},
	{"STATUS", "Status"}, {"ORGANIZER", "Organizer"}, {"ATTENDEE", "Guest"}, {"URL", "Link"}, {"DESCRIPTION", "Description"},
}

func describe(b *strings.Builder, e []property) {
	for _, want := range labels {
		n := 0
		for _, p := range e {
			if p.name != want.name {
				continue
			}
			if n++; n > maxGuests {
				continue
			}
			v := ""
			switch p.name {
			case "DTSTART", "DTEND", "RDATE", "EXDATE", "RECURRENCE-ID":
				v = when(p)
			case "ORGANIZER", "ATTENDEE":
				v = strings.TrimSpace(p.params["CN"] + " <" + cutPrefixFold(p.value, "mailto:") + ">")
				if s := p.params["PARTSTAT"]; s != "" {
					v += ", " + strings.ToLower(s)
				}
				if s := p.params["ROLE"]; s != "" {
					v += ", " + strings.ToLower(s)
				}
				if strings.EqualFold(p.params["RSVP"], "TRUE") {
					v += ", an answer is wanted"
				}
			case "RRULE", "DURATION", "URL":
				v = p.value
			default:
				v = unescape(p.value)
			}
			if r := []rune(v); len(r) > maxField {
				v = string(r[:maxField]) + "… (shortened)"
			}
			// Its lines are set in, so that none looks like a field of its own.
			if v = strings.TrimSpace(v); v != "" {
				b.WriteString(want.label + ": " + strings.ReplaceAll(v, "\n", "\n  ") + "\n")
			}
		}
		if n > maxGuests {
			fmt.Fprintf(b, "%s: and %d more\n", want.label, n-maxGuests)
		}
	}
}

func cutPrefixFold(s, prefix string) string {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):]
	}
	return s
}

func when(p property) string {
	var out []string
	for v := range strings.SplitSeq(p.value, ",") {
		v = strings.TrimSpace(v)
		if t, err := time.Parse("20060102", v); err == nil {
			s := t.Format("Mon 2006-01-02") + ", all day"
			if p.name == "DTEND" { // the day after the last one
				s = t.Format("Mon 2006-01-02") + ", not included"
			}
			out = append(out, s)
		} else if t, err := time.Parse("20060102T150405Z", v); err == nil {
			out = append(out, t.Format("Mon 2006-01-02 15:04 UTC"))
		} else if t, err := time.Parse("20060102T150405", v); err == nil {
			zone := "no time zone given"
			if z := p.params["TZID"]; z != "" {
				zone = "time zone " + z
			}
			out = append(out, t.Format("Mon 2006-01-02 15:04")+", "+zone)
		} else {
			out = append(out, v)
		}
	}
	return strings.Join(out, "; ")
}

func unescape(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\N`, "\n", `\,`, ",", `\;`, ";").Replace(s)
}
