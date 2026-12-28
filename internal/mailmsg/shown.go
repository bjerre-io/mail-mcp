package mailmsg

import (
	"strings"
	"unicode"
)

// Shown drops the characters a person wouldn't see but a model reads: with them a mail
// can carry a hidden message, or show its text in another order than it is written.
func Shown(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\u200c' || r == '\u200d': // joiners: Persian and Indic text, emoji
			return r
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r):
			return -1
		case r == '\u034f' || r == '\u115f' || r == '\u1160' || r == '\u3164' || r == '\uffa0': // blank letters
			return -1
		case r >= 0xE0000 && r <= 0xE0FFF: // tags and variation selectors
			return -1
		case r == '\u2028' || r == '\u2029':
			return '\n'
		}
		return r
	}, s)
}

// Line is Shown, on one line.
func Line(s string) string { return strings.Join(strings.Fields(Shown(s)), " ") }
