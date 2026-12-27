package origin

import (
	"net/mail"
	"strings"
	"testing"
)

const box = "agent@mail.example.com"

var rules = Rules{Mailbox: box, Domains: []string{"simplelogin.co"}}

// Cloudflare's field in full, as it writes it.
const passed = `mx.cloudflare.net; dkim=pass header.d=simplelogin.co header.s=dkim header.b=AbC1/x+; ` +
	`dmarc=pass header.from=simplelogin.co policy.dmarc=quarantine; ` +
	`spf=none (mx.cloudflare.net: no SPF records found for postmaster@mail-200160.simplelogin.co) smtp.helo=mail-200160.simplelogin.co; ` +
	`spf=pass (mx.cloudflare.net: domain of sl.abc@simplelogin.co designates 192.0.2.7 as permitted sender) smtp.mailfrom=sl.abc@simplelogin.co; ` +
	`arc=none smtp.remote-ip=192.0.2.7`

func forwarded(results ...string) string {
	var b strings.Builder
	for _, r := range results {
		b.WriteString("Authentication-Results: " + r + "\r\n")
	}
	b.WriteString("From: \"Ann - ann at example.org\" <ann_at_example_org_xyz@simplelogin.co>\r\n" +
		"To: alias@example.net\r\nSubject: Hi\r\n" +
		"X-SimpleLogin-Type: Forward\r\nX-SimpleLogin-EmailLog-ID: 12345\r\n" +
		"X-SimpleLogin-Envelope-To: Alias@example.net\r\n")
	return b.String()
}

func header(t *testing.T, s string) mail.Header {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(s + "\r\nbody"))
	if err != nil {
		t.Fatal(err)
	}
	return m.Header
}

func TestJudge(t *testing.T) {
	good := forwarded(passed)
	without := func(field string) string {
		var out []string
		for _, l := range strings.SplitAfter(good, "\r\n") {
			if !strings.HasPrefix(l, field+":") {
				out = append(out, l)
			}
		}
		return strings.Join(out, "")
	}
	swap := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("%q is not in the mail", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for name, c := range map[string]struct{ mail, want string }{
		"forwarded":                   {good, ""},
		"results without details":     {forwarded("mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass"), ""},
		"results folded over lines":   {forwarded("mx.cloudflare.net;\r\n\tdkim=pass header.d=simplelogin.co;\r\n dmarc=pass\r\n header.from=simplelogin.co"), ""},
		"more results below":          {forwarded(passed, "mx.example.org; dmarc=fail"), ""},
		"no results":                  {forwarded(), "no authentication result from Cloudflare"},
		"results by somebody else":    {forwarded("mx.example.org; dmarc=pass header.from=simplelogin.co"), "no authentication result from Cloudflare"},
		"Cloudflare's are not on top": {forwarded("mx.example.org; dmarc=none", passed), "no authentication result from Cloudflare"},
		"a forged pass below a fail":  {forwarded("mx.cloudflare.net; dmarc=fail header.from=simplelogin.co", passed), "DMARC did not pass"},
		"DMARC fails":                 {forwarded(strings.Replace(passed, "dmarc=pass", "dmarc=fail", 1)), "DMARC did not pass"},
		"DMARC none":                  {forwarded("mx.cloudflare.net; dkim=pass; dmarc=none"), "DMARC did not pass"},
		"no DMARC":                    {forwarded("mx.cloudflare.net; dkim=pass header.d=simplelogin.co; spf=pass"), "no single DMARC result"},
		"DMARC in a comment":          {forwarded("mx.cloudflare.net; spf=pass (; dmarc=pass header.from=simplelogin.co) smtp.mailfrom=x@example.org"), "no single DMARC result"},
		"DMARC in quotes":             {forwarded(`mx.cloudflare.net; spf=pass smtp.mailfrom="x; dmarc=pass header.from=simplelogin.co"`), "no single DMARC result"},
		"two DMARC results":           {forwarded("mx.cloudflare.net; dmarc=pass header.from=simplelogin.co; dmarc=pass"), "no single DMARC result"},
		"DMARC for another domain":    {forwarded("mx.cloudflare.net; dmarc=pass header.from=example.org"), "DMARC passed for another domain"},
		"an unclosed comment":         {forwarded("mx.cloudflare.net; dmarc=pass (header.from=simplelogin.co"), "no authentication result from Cloudflare"},
		"another domain with SimpleLogin's headers": {
			strings.ReplaceAll(good, "simplelogin.co", "example.org"), "not from SimpleLogin"},
		"a domain that ends the same": {
			strings.ReplaceAll(good, "simplelogin.co", "notsimplelogin.co"), "not from SimpleLogin"},
		"a subdomain": {
			strings.ReplaceAll(good, "simplelogin.co", "x.simplelogin.co"), "not from SimpleLogin"},
		"written by another SimpleLogin user": {swap("Type: Forward", "Type: Reply"), "from SimpleLogin, but not a forwarded mail"},
		"a notice from SimpleLogin":           {without("X-SimpleLogin-Type"), "from SimpleLogin, but not a forwarded mail"},
		"no log id":                           {without("X-SimpleLogin-EmailLog-ID"), "from SimpleLogin, but not a forwarded mail"},
		"no alias":                            {without("X-SimpleLogin-Envelope-To"), "from SimpleLogin, but not a forwarded mail"},
		"two types":                           {good + "X-SimpleLogin-Type: Forward\r\n", "from SimpleLogin, but not a forwarded mail"},
		"two From headers":                    {good + "From: x@example.org\r\n", "not exactly one From header"},
		"no From header":                      {without("From"), "not exactly one From header"},
		"two addresses in From": {
			swap("From: ", "From: x@example.org, "), "unreadable From header"},
		"SimpleLogin only in the name": {
			swap(`From: "Ann - ann at example.org" <ann_at_example_org_xyz@simplelogin.co>`, `From: "a@simplelogin.co" <x@example.org>`),
			"DMARC passed for another domain"},
	} {
		if got := rules.Judge(box, header(t, c.mail)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if got := rules.Judge("AGENT@mail.example.com", header(t, good)); got != "" {
		t.Errorf("the mailbox in capitals: %q", got)
	}
	if got := rules.Judge("someone@mail.example.com", header(t, good)); got != "sent to another address" {
		t.Errorf("another recipient: %q", got)
	}
}

func TestAlias(t *testing.T) {
	if got := Alias(header(t, forwarded(passed))); got != "alias@example.net" {
		t.Error(got)
	}
}
