package mailmsg

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// Elements whose content is never text for a reader. Not head: a mail may never close it.
var skipped = map[atom.Atom]bool{
	atom.Script: true, atom.Style: true, atom.Title: true,
	atom.Template: true, atom.Noscript: true, atom.Svg: true, atom.Textarea: true,
}

// Elements that start a new line; true: with an empty line around them.
var breaks = map[atom.Atom]bool{
	atom.P: true, atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true,
	atom.Ul: true, atom.Ol: true, atom.Blockquote: true, atom.Pre: true, atom.Table: true, atom.Hr: true,
	atom.Div: false, atom.Tr: false, atom.Li: false, atom.Section: false, atom.Article: false,
	atom.Header: false, atom.Footer: false, atom.Dt: false, atom.Dd: false, atom.Address: false,
}

// htmlText is an HTML mail as plain text: its words, line breaks where blocks end, and
// each link's address after its text, so a link that says one thing and goes somewhere
// else shows both.
func htmlText(src string) string {
	var b strings.Builder
	z := html.NewTokenizer(strings.NewReader(src))
	z.SetMaxBuf(4 << 20)
	var skip atom.Atom // inside this skipped element
	depth := 0
	var href string
	linkStart := 0
	newline := func(blank bool) {
		s := b.String()
		if s == "" {
			return
		}
		if !strings.HasSuffix(s, "\n") {
			b.WriteByte('\n')
		}
		if blank && !strings.HasSuffix(s, "\n\n") {
			b.WriteByte('\n')
		}
	}
	space := func() {
		if s := b.String(); s != "" && !strings.HasSuffix(s, "\n") && !strings.HasSuffix(s, " ") {
			b.WriteByte(' ')
		}
	}
	endLink := func() {
		if href != "" && strings.TrimSpace(b.String()[linkStart:]) != href {
			b.WriteString(" <" + href + ">")
		}
		href = ""
	}
	for {
		switch z.Next() {
		case html.ErrorToken: // the end, or a token past the limit
			endLink()
			return tidy(b.String())
		case html.TextToken:
			if skip != 0 {
				continue
			}
			text := string(z.Text())
			if first, _ := utf8.DecodeRuneInString(text); unicode.IsSpace(first) {
				space()
			}
			if words := strings.Fields(text); len(words) > 0 {
				b.WriteString(strings.Join(words, " "))
				if last, _ := utf8.DecodeLastRuneInString(text); unicode.IsSpace(last) {
					space()
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if skip != 0 {
				if t.DataAtom == skip && t.Type == html.StartTagToken {
					depth++
				}
				continue
			}
			if skipped[t.DataAtom] && t.Type == html.StartTagToken {
				skip, depth = t.DataAtom, 1
				continue
			}
			switch t.DataAtom {
			case atom.Br:
				b.WriteByte('\n')
			case atom.Li:
				newline(false)
				b.WriteString("- ")
			case atom.Td, atom.Th:
				space()
			case atom.Img:
				if alt := strings.Join(strings.Fields(attr(t, "alt")), " "); alt != "" {
					b.WriteString("[" + alt + "]")
				}
			case atom.A:
				endLink()
				if u := strings.TrimSpace(attr(t, "href")); u != "" && !strings.HasPrefix(u, "#") {
					href, linkStart = strings.Join(strings.Fields(u), "%20"), b.Len()
				}
			default:
				if blank, ok := breaks[t.DataAtom]; ok {
					newline(blank)
				}
			}
		case html.EndTagToken:
			t := z.Token()
			if skip != 0 {
				if t.DataAtom == skip {
					if depth--; depth == 0 {
						skip = 0
					}
				}
				continue
			}
			if t.DataAtom == atom.A {
				endLink()
			} else if blank, ok := breaks[t.DataAtom]; ok {
				newline(blank)
			}
		}
	}
}

func attr(t html.Token, name string) string {
	for _, a := range t.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

// tidy drops spaces at line ends and more than one empty line in a row.
func tidy(s string) string {
	var out []string
	empty := 0
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			if empty++; empty > 1 {
				continue
			}
		} else {
			empty = 0
		}
		out = append(out, l)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
