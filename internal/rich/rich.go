// Package rich makes a mail's HTML from the agent's Markdown. The agent can't give HTML
// itself, so there is nothing in the mail that its owner doesn't see on the page: no
// markup, no pictures from the internet, no link that claims to lead elsewhere.
package rich

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"
	"golang.org/x/net/html"
)

// ContentID names an attached picture inside a mail, without the mailbox's own domain.
func ContentID(file int64, sender string) string {
	_, domain, _ := strings.Cut(sender, "@")
	return fmt.Sprintf("file%d@%s", file, domain)
}

type Link struct{ Text, URL string }

var md = goldmark.New(goldmark.WithExtensions(extension.Table, extension.Strikethrough))

const (
	before = "<!doctype html>\n<html><head><meta charset=\"utf-8\"></head><body>\n"
	after  = "</body></html>\n"
)

// Render returns the whole HTML document and its links. pictures has, for each name that
// may stand in the text as ![...](name), what its address becomes. The errors are for the
// agent.
func Render(markdown string, pictures map[string]string) (doc string, links []Link, err error) {
	src := []byte(markdown)
	root := md.Parser().Parse(text.NewReader(src))
	err = ast.Walk(root, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.RawHTML, *ast.HTMLBlock:
			return ast.WalkStop, errors.New("the text has HTML in it; use Markdown only, and put code between backticks")
		case *ast.Link:
			n.Title = nil // only seen by pointing at it
		case *ast.Image:
			n.Title = nil
			name, err := url.PathUnescape(string(n.Destination))
			if err != nil {
				name = string(n.Destination)
			}
			to, ok := pictures[name]
			if !ok {
				return ast.WalkStop, fmt.Errorf("the picture %q isn't one of the attached pictures; pictures from elsewhere aren't allowed", name)
			}
			n.Destination = []byte(to)
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return "", nil, err
	}
	var b bytes.Buffer
	b.WriteString(before)
	if err := md.Renderer().Render(&b, src, root); err != nil {
		return "", nil, err
	}
	b.WriteString(after)
	doc = b.String()
	// The checks look at what was made, not at how it was written.
	if links, err = Links(doc); err != nil {
		return "", nil, err
	}
	return doc, links, nil
}

// Links returns the links of a document that Render made, or an error if one of them, or
// anything nobody would see, isn't allowed.
func Links(doc string) ([]Link, error) {
	root, err := html.Parse(strings.NewReader(doc))
	if err != nil {
		return nil, err
	}
	if all := words(root); mailmsg.Shown(all) != all {
		return nil, errors.New("the text has characters in it that nobody would see")
	}
	var links []Link
	for n := range root.Descendants() {
		if n.Type != html.ElementNode || n.Data != "a" {
			continue
		}
		l := Link{Text: strings.Join(strings.Fields(words(n)), " ")}
		for _, a := range n.Attr {
			if a.Key == "href" {
				l.URL = a.Val
			}
		}
		if err := l.honest(); err != nil {
			return nil, err
		}
		links = append(links, l)
	}
	return links, nil
}

// words returns the text in n, with the descriptions of pictures.
func words(n *html.Node) string {
	var b strings.Builder
	for d := range n.Descendants() {
		if d.Type == html.TextNode {
			b.WriteString(d.Data)
		}
		for _, a := range d.Attr {
			if a.Key == "alt" {
				b.WriteString(" " + a.Val + " ")
			}
		}
	}
	return b.String()
}

// address finds what reads like a host in a link's text, with a user's part if it is a mail address.
var address = regexp.MustCompile(`(?i)(?:[\p{L}\p{N}._%+-]+@)?[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)*\.\p{L}[\p{L}\p{N}-]+`)

// honest returns an error if the link's text names another address than it leads to.
func (l Link) honest() error {
	u, err := url.Parse(l.URL)
	if err != nil {
		return fmt.Errorf("the link %q can't be read", l.URL)
	}
	host, whole := strings.ToLower(u.Hostname()), ""
	switch {
	case u.Scheme == "mailto":
		whole = strings.ToLower(u.Opaque)
		_, host, _ = strings.Cut(whole, "@")
		if strings.Contains(l.URL, "?") {
			return fmt.Errorf("the link %q: a mail address and nothing after it", l.URL)
		}
	case u.Scheme != "https" && u.Scheme != "http" || host == "":
		return fmt.Errorf("the link %q: only whole https, http and mailto addresses are allowed", l.URL)
	case u.User != nil:
		return fmt.Errorf("the link %q has a user name in it, which can hide where it leads", l.URL)
	}
	if l.Text == "" {
		return fmt.Errorf("the link to %q has no text, so nobody would see it", l.URL)
	}
	for _, a := range address.FindAllString(strings.ToLower(l.Text), -1) {
		same := strings.TrimPrefix(a, "www.") == strings.TrimPrefix(host, "www.") || whole != "" && a == whole
		// In a whole address as the text, the path may have something with a dot too.
		if !same && !strings.EqualFold(l.Text, l.URL) {
			return fmt.Errorf("the text of the link to %q names another address: %q", l.URL, a)
		}
	}
	return nil
}
