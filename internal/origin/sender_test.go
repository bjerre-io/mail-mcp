package origin

import (
	"net/mail"
	"strings"
	"testing"
)

func TestSender(t *testing.T) {
	const h = "X-SimpleLogin-Original-From: "
	for _, c := range []struct{ field, want string }{
		{h + "Ann <Ann@Example.org>", "ann@example.org"},
		{h + "ann@example.org", "ann@example.org"},
		{h + "boss@example.com <eve@example.org>", "eve@example.org"},
		{h + "Boss <boss@example.com> <eve@example.org>", "eve@example.org"},
		{h + "=?utf-8?q?J=C3=B6rg_=3Cboss=40example=2Ecom=3E_=3Ceve=40example=2Eorg=3E?=", "eve@example.org"},
		{h + "=?utf-8?q?J=C3=B6rg?=\r\n <jorg@example.org>", "jorg@example.org"},
		{h + "boss@example.com, eve@example.org", ""},
		{h + "boss@example.com <", ""},
		{h + "<boss@example.com> eve", ""},
		{h + "\"a b\"@example.org", ""},
		{h, ""},
		{h + "a@example.org\r\n" + h + "b@example.org", ""}, // whose is the second one?
		{"From: a@example.org", ""},
	} {
		m, err := mail.ReadMessage(strings.NewReader(c.field + "\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := Sender(m.Header); got != c.want {
			t.Errorf("%q: %q, want %q", c.field, got, c.want)
		}
	}
	if !Warned("[Possible phishing attempt] Hi") || Warned("Phishing?") {
		t.Error("the warning")
	}
}
