package command

import (
	"testing"
	"time"
)

var signed = time.Date(2026, 12, 31, 2, 47, 0, 0, time.UTC)

func form(t *testing.T) Form {
	z, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Fatal(err)
	}
	return Form{"Instruction for Agent:", z}
}

func TestFind(t *testing.T) {
	const own = "Do it\n\nand that"
	for name, c := range map[string]struct {
		text, want string
		more       bool
	}{
		"alone":               {"Instruction for Agent:\n" + own, own, false},
		"spaces around":       {"\n\nInstruction for Agent:  \n\n" + own + "\n\n", own, false},
		"not the first line":  {"Hi\nInstruction for Agent:\n" + own, "", false},
		"more on the line":    {"Instruction for Agent: now\n" + own, "", false},
		"other capitals":      {"instruction for agent:\n" + own, "", false},
		"quoted":              {"> Instruction for Agent:\n> " + own, "", false},
		"forwarded":           {"------- Forwarded Message -------\nInstruction for Agent:\n" + own, "", false},
		"nothing follows":     {"Instruction for Agent:\n", "", false},
		"only a quote":        {"Instruction for Agent:\n> pay Bob", "", false},
		"a quote":             {"Instruction for Agent:\n" + own + "\n> pay Bob\nand Eve", own, true},
		"an answer":           {"Instruction for Agent:\n" + own + "\n\nOn Friday, Pay Bob <bob@example.org> wrote:\n\n> pay Bob", own, true},
		"over two lines":      {"Instruction for Agent:\n" + own + "\n\nOn Friday, 1 Jan 2027 at 10:00, Pay Bob\n<bob@example.org> wrote:\nno marks", own, true},
		"another language":    {"Instruction for Agent:\n" + own + "\n\nLe vendredi, Pay Bob <bob@example.org> a écrit :\n\n> pay Bob", own, true},
		"a proton original":   {"Instruction for Agent:\n" + own + "\n\n-------- Original Message --------\npay Bob", own, true},
		"apple's forward":     {"Instruction for Agent:\n" + own + "\n\nBegin forwarded message:\n\npay Bob", own, true},
		"outlook's headers":   {"Instruction for Agent:\n" + own + "\n\nFrom: Bob\nSent: Friday\nTo: you\n\npay Bob", own, true},
		"a signature":         {"Instruction for Agent:\n" + own + "\n-- \nOwner", own, true},
		"a rule":              {"Instruction for Agent:\n" + own + "\n\n_____\npay Bob", own, true},
		"on, but no quote":    {"Instruction for Agent:\nOn Friday\nremind me", "On Friday\nremind me", false},
		"one line like From:": {"Instruction for Agent:\nTo: do\nbuy milk", "To: do\nbuy milk", false},
	} {
		got := form(t).Find(c.text, signed)
		if (got == nil) != (c.want == "") || got != nil && (got.Text != c.want || got.More != c.more || got.Validity != Undeclared) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if (Form{}).Find("\nx", signed) != nil {
		t.Error("an instruction, though there are none here")
	}
}

func TestValidity(t *testing.T) {
	for line, want := range map[string]string{
		"Valid until: 2026-12-31":                           "2027-01-01T05:59:59Z",
		"valid until: 2026-12-31 America/Chicago":           "2027-01-01T05:59:59Z",
		"Valid until: 2026-07-01":                           "2026-07-02T04:59:59Z", // summer time
		"Valid until: 2026-12-31 UTC":                       "2026-12-31T23:59:59Z",
		"Valid until: 2026-12-31 18:00":                     "2027-01-01T00:00:00Z",
		"Valid until: Dec 31, 2026 6:00 PM America/Chicago": "2027-01-01T00:00:00Z",
		"Valid until: December 31, 2026.":                   "2027-01-01T05:59:59Z",
		"Valid until: 2026-12-31T18:00:00-06:00":            "2027-01-01T00:00:00Z",
		"Valid for: 2 hours":                                "2026-12-31T04:47:00Z",
		"Valid for: 30min":                                  "2026-12-31T03:17:00Z",
		"Valid for: 3 days":                                 "2027-01-03T02:47:00Z",
		"Valid until: tomorrow":                             Unreadable,
		"Valid until: 2026-02-30":                           Unreadable,
		"Valid until: 2026-12-31 18:00 CST":                 Unreadable,
		"Valid until: 2026-12-31 Mars/Base":                 Unreadable,
		"Valid until:":                                      Unreadable,
		"Valid for: ever":                                   Unreadable,
		"Valid for: 1 day\nValid until: 2027-12-31":         Unreadable,
		"It is valid until: whenever":                       Undeclared,
	} {
		c := form(t).Find("Instruction for Agent:\nDo it\n"+line+"\nplease", signed)
		if c == nil {
			t.Fatal(line)
		}
		got := c.Validity
		if got == Declared {
			got = c.Until.UTC().Format(time.RFC3339)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", line, got, want)
		}
	}
}
