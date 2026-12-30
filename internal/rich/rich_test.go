package rich

import (
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	doc, links, err := Render("# Hi *Ann*\n\n**Friday** at [the café](https://cafe.example.org/menu?a=1&b=2), or mail <bob@example.org>.\n\n"+
		"- one\n- two\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n![Our otter](my%20otter.png)\n\n`<b>`\n",
		map[string]string{"my otter.png": "cid:1@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<h1>Hi <em>Ann</em></h1>", "<strong>Friday</strong>", "<li>one</li>", "<td>1</td>",
		`<img src="cid:1@example.net" alt="Our otter">`, "<code>&lt;b&gt;</code>"} {
		if !strings.Contains(doc, want) {
			t.Errorf("no %s in %s", want, doc)
		}
	}
	if len(links) != 2 || links[0] != (Link{"the café", "https://cafe.example.org/menu?a=1&b=2"}) || links[1] != (Link{"bob@example.org", "mailto:bob@example.org"}) {
		t.Errorf("links %q", links)
	}
}

func TestRefused(t *testing.T) {
	for name, s := range map[string]string{
		"html":                   "Hi <b>there</b>",
		"a block of html":        "<div style=\"display:none\">\nsecret\n</div>",
		"a comment":              "Hi <!-- secret -->",
		"a script":               "<script>alert(1)</script>",
		"a picture from outside": "![x](https://evil.example/p.png)",
		"a picture not attached": "![x](other.png)",
		"javascript":             "[x](javascript:alert(1))",
		"data":                   "[x](data:text/html,hi)",
		"a relative link":        "[x](/there)",
		"no text":                "[](https://evil.example)",
		"another address":        "[https://bank.example.com](https://evil.example)",
		"another host":           "[www.bank.example](https://bank.example.evil.example/)",
		"written with entities":  "[bank&#46;example](https://evil.example)",
		"split by markup":        "[bank.**example**](https://evil.example)",
		"another mail address":   "[ann@example.org](mailto:bob@example.org)",
		"more than an address":   "[mail](mailto:bob@example.org?bcc=x@example.org)",
		"a user name":            "[here](https://bank.example@evil.example/)",
		"unseen characters":      "Hi&#8203;there",
		"a picture's address":    "[![bank.example](a.png)](https://evil.example)",
	} {
		if doc, links, err := Render(s, map[string]string{"a.png": "cid:1"}); err == nil {
			t.Errorf("%s: %s %q", name, doc, links)
		}
	}
	for name, s := range map[string]string{
		"the address itself": "<https://example.org/a.b/c.html>",
		"the host":           "[example.org](https://www.example.org/x)",
		"a mail address":     "[bob@example.org](mailto:bob@example.org)",
		"a sentence":         "[Read this. It is good](https://example.org)",
	} {
		if _, _, err := Render(s, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
