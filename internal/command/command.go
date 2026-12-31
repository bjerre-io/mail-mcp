// Package command finds the instruction that the mailbox's owner wrote at the start of a
// mail. Whether they signed it is package pgp's to say.
package command

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the zones, wherever this runs
)

// How the instruction says until when it holds.
const (
	Declared   = "declared"
	Undeclared = "none"
	Unreadable = "unreadable" // it says something that isn't understood, or says it twice
)

// Form is how instructions are written here.
type Form struct {
	Line string         // the first line, e.g. "Instruction for Agent:"; "": there are none
	Zone *time.Location // of days and times that name no zone; nil: UTC
}

type Command struct {
	Text     string // what follows the first line, up to a quote, a separator or the end
	Validity string
	Until    time.Time // if Declared
	More     bool      // text follows that isn't part of it
}

// Find returns the instruction in what the owner wrote (mailmsg.Message.First), nil if its
// first line isn't exactly the one that starts an instruction or nothing follows it.
func (f Form) Find(written string, signed time.Time) *Command {
	lines := strings.Split(strings.TrimSpace(written), "\n")
	if f.Line == "" || strings.TrimRight(lines[0], " \t\r") != f.Line {
		return nil
	}
	lines = lines[1:]
	n := end(lines)
	c := &Command{Text: strings.TrimSpace(strings.Join(lines[:n], "\n")), More: strings.TrimSpace(strings.Join(lines[n:], "\n")) != ""}
	if c.Text == "" {
		return nil
	}
	c.Validity, c.Until = f.validity(c.Text, signed)
	return c
}

var (
	rule     = regexp.MustCompile(`^\s*(?:--\s*$|(?:[-_*=–—]\s?){3,})`) // a signature's or a separator's line
	forward  = regexp.MustCompile(`(?i)^\s*begin forwarded message:`)
	wrote    = regexp.MustCompile(`(?i)^\s*on\s.*`)
	header   = regexp.MustCompile(`(?i)^\s*\*?(?:from|sent|date|to|subject|cc):`)
	validity = regexp.MustCompile(`(?im)^[ \t]*valid[ \t]+(until|for)[ \t]*:[ \t]*(.*?)[ \t]*$`)
	span     = regexp.MustCompile(`(?i)^(\d{1,4})\s*(m|min|mins|minutes?|h|hrs?|hours?|d|days?|w|weeks?)$`)
)

// end returns how many of the lines are the owner's own. When in doubt it is fewer: a line
// too few is noticed, somebody else's line taken for the owner's isn't.
func end(lines []string) int {
	for i, l := range lines {
		switch {
		case strings.HasPrefix(strings.TrimLeft(l, " \t"), ">"):
			return before(lines[:i])
		case rule.MatchString(l), forward.MatchString(l):
			return i
		case header.MatchString(l) && i+1 < len(lines) && header.MatchString(lines[i+1]):
			return i // a quoted mail's headers
		case wrote.MatchString(l):
			// "On Friday, Ann <ann@example.org> wrote:", also broken over lines
			for _, m := range lines[i:min(len(lines), i+4)] {
				if strings.HasSuffix(strings.TrimSpace(m), "wrote:") {
					return i
				}
			}
		}
	}
	return len(lines)
}

// before drops the line that says who is quoted, in whatever language: it holds a name that
// somebody else chose.
func before(lines []string) int {
	n := len(lines)
	for n > 0 && strings.TrimSpace(lines[n-1]) == "" {
		n--
	}
	start := n
	for start > 0 && n-start < 4 && strings.TrimSpace(lines[start-1]) != "" {
		start--
	}
	if p := strings.TrimSpace(strings.Join(lines[start:n], " ")); strings.HasSuffix(p, ":") && strings.Contains(p, "@") {
		return start
	}
	return n
}

func (f Form) validity(text string, signed time.Time) (string, time.Time) {
	found := validity.FindAllStringSubmatch(text, -1)
	if len(found) == 0 {
		return Undeclared, time.Time{}
	}
	if len(found) > 1 {
		return Unreadable, time.Time{}
	}
	value := strings.TrimSuffix(found[0][2], ".")
	if strings.EqualFold(found[0][1], "for") {
		m := span.FindStringSubmatch(value)
		if m == nil {
			return Unreadable, time.Time{}
		}
		n, _ := strconv.Atoi(m[1])
		unit := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}[strings.ToLower(m[2])[0]]
		return Declared, signed.Add(time.Duration(n) * unit)
	}
	if t, ok := f.until(value); ok {
		return Declared, t
	}
	return Unreadable, time.Time{}
}

var (
	days  = []string{"2006-01-02", "January 2, 2006", "January 2 2006", "Jan 2, 2006", "Jan 2 2006", "2 January 2006", "2 Jan 2006"}
	hours = []string{"15:04", "15:04:05", "3:04 PM", "3:04PM", "3 PM", "3PM"}
)

// until reads a day, perhaps with a time and a zone. A day alone holds until it ends.
func (f Form) until(s string) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	zone := f.Zone
	if zone == nil {
		zone = time.UTC
	}
	if i := strings.LastIndexByte(s, ' '); i > 0 {
		if name := s[i+1:]; name == "UTC" || strings.Contains(name, "/") {
			z, err := time.LoadLocation(name)
			if err != nil {
				return time.Time{}, false
			}
			s, zone = strings.TrimSpace(s[:i]), z
		}
	}
	for _, d := range days {
		if t, err := time.ParseInLocation(d, s, zone); err == nil {
			y, m, day := t.Date()
			return time.Date(y, m, day+1, 0, 0, 0, 0, zone).Add(-time.Second), true
		}
		for _, h := range hours {
			for _, sep := range []string{" ", " at ", "T"} {
				if t, err := time.ParseInLocation(d+sep+h, s, zone); err == nil {
					return t, true
				}
			}
		}
	}
	return time.Time{}, false
}
