package calendar

import (
	"strings"
	"testing"
)

func TestEvents(t *testing.T) {
	got, err := Events(strings.ReplaceAll(`BEGIN:VCALENDAR
METHOD:REQUEST
BEGIN:VTIMEZONE
TZID:America/New_York
BEGIN:STANDARD
DTSTART:19701101T020000
END:STANDARD
END:VTIMEZONE
BEGIN:VEVENT
UID:1
SEQUENCE:2
ATTENDEE;PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:bob@example.org
DTSTART;TZID="America/New_York":20261231T200000
DTEND:20270101T040000Z
RRULE:FREQ=YEARLY
SUMMARY:Drinks\, with the
  guys
LOCATION:The Bar\; upstairs
ORGANIZER;CN="Ann: the boss":MAILTO:ann@example.org
DESCRIPTION:Line one\nTitle: not a title
BEGIN:VALARM
DESCRIPTION:an alarm
END:VALARM
END:VEVENT
BEGIN:VEVENT
DTSTART;VALUE=DATE:20270102
DTEND;VALUE=DATE:20270104
SUMMARY:Away
END:VEVENT
BEGIN:VTODO
SUMMARY:x
END:VTODO
END:VCALENDAR
`, "\n", "\r\n"))
	want := `Method: REQUEST, an invitation or a change to one

Event 1 of 2
UID: 1
Sequence: 2
Title: Drinks, with the guys
Start: Thu 2026-12-31 20:00, time zone America/New_York
End: Fri 2027-01-01 04:00 UTC
Repeats: FREQ=YEARLY
Place: The Bar; upstairs
Organizer: Ann: the boss <ann@example.org>
Guest: <bob@example.org>, needs-action, req-participant, an answer is wanted
Description: Line one
  Title: not a title

Event 2 of 2
Title: Away
Start: Sat 2027-01-02, all day
End: Mon 2027-01-04, not included

The file also has 1 entries that aren't events.`
	if err != nil || got != want {
		t.Errorf("%v\n%s", err, got)
	}
}

func TestStrange(t *testing.T) {
	for _, s := range []string{"", "hello", "BEGIN:VCALENDAR", "BEGIN:VCALENDAR\nEND:VCALENDAR", strings.Repeat("BEGIN:VCALENDAR\n", 100)} {
		if got, err := Events(s); err != ErrNone {
			t.Errorf("%.40q: %q, %v", s, got, err)
		}
	}
	got, err := Events("BEGIN:VCALENDAR\n" + strings.Repeat("BEGIN:VEVENT\nSUMMARY:"+strings.Repeat("ü", 6000)+"\nDTSTART:soon\nEND:VEVENT\n", 60))
	if err != nil || strings.Count(got, "Title: ") != maxEvents || !strings.Contains(got, "and 10 more events") || !strings.Contains(got, "Start: soon") || len(got) > 2*maxEvents*(maxField+100) {
		t.Errorf("%v, %d bytes", err, len(got))
	}
}

func FuzzEvents(f *testing.F) {
	f.Add("BEGIN:VCALENDAR\nBEGIN:VEVENT\nDTSTART;TZID=\"a:b\":x\nEND:VEVENT\nEND:VCALENDAR")
	f.Fuzz(func(_ *testing.T, s string) { Events(s) })
}
