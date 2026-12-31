package tools

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bjerre-io/mail-mcp/internal/store"
)

// The answer of outbox_status only reports. What a state means stands in the tool's
// description: an order in a tool's answer looks like an injected one, and agents refuse
// the whole answer for it.

type outboxAnswer struct {
	Requests []request `json:"requests"`
}

type request struct {
	ID          int64     `json:"request_id"`
	State       string    `json:"state" jsonschema:"waiting, sending, sent, rejected, rewrite, replaced, expired, failed or unsure"`
	To          string    `json:"to"`
	Subject     string    `json:"subject,omitempty" jsonschema:"left out for an answer, whose subject may be the sender's words"`
	Answers     int64     `json:"answers_mail_id,omitempty"`
	AskedAt     string    `json:"asked_at"`
	Attachments int       `json:"attachment_count"`
	URL         string    `json:"url,omitempty" jsonschema:"where your user decides, while it waits"`
	Replaces    int64     `json:"replaces,omitempty"`
	ReplacedBy  int64     `json:"replaced_by,omitempty"`
	Decision    *decision `json:"decision,omitempty"`
}

type decision struct {
	ID            string `json:"decision_id,omitempty" jsonschema:"another for each decision"`
	Action        string `json:"action" jsonschema:"send, reject or rewrite"`
	By            string `json:"decided_by,omitempty" jsonschema:"the id of the account that was signed in"`
	Via           string `json:"decided_via,omitempty" jsonschema:"outbox_ui: the outbox page"`
	Authenticated bool   `json:"authenticated" jsonschema:"whether this server recorded it from the outbox page while its owner was signed in"`
	At            string `json:"decided_at,omitempty"`
	Note          string `json:"note,omitempty" jsonschema:"what your user typed"`
}

func (t *tools) outboxStatus(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, outboxAnswer, error) {
	start := time.Now()
	answer := outboxAnswer{Requests: []request{}}
	items, err := t.out.Store.Outbox(ctx, maxStatus)
	if err != nil {
		return t.failed(ctx, "outbox_status", err), answer, nil
	}
	t.log.Info("outbox_status", "requests", len(items), "ms", time.Since(start).Milliseconds())
	if len(items) == 0 {
		return text("The outbox is empty."), answer, nil
	}
	var lines []string
	var decided []int64
	for _, i := range items {
		if i.State == store.Sent || i.State == store.Rejected || i.State == store.Rewrite {
			decided = append(decided, i.ID)
		}
		r := t.request(&i)
		answer.Requests = append(answer.Requests, r)
		lines = append(lines, r.String())
	}
	if err := t.out.Store.Reported(ctx, decided); err != nil && ctx.Err() == nil {
		t.log.Error("outbox_status: not noted as told", "err", err) // it will be announced again
	}
	return text(strings.Join(lines, "\n")), answer, nil
}

func (t *tools) request(i *store.Item) request {
	r := request{ID: i.ID, State: i.State, To: i.To, Subject: i.Subject, Answers: i.Answers, AskedAt: exact(i.AskedAt),
		Attachments: len(i.Files), Replaces: i.Replaces, ReplacedBy: i.ReplacedBy}
	if i.Answers != 0 {
		r.Subject = ""
	}
	if i.State == store.Waiting {
		r.URL = fmt.Sprintf("%s/%d", t.out.URL, i.ID)
	}
	if i.Action != "" {
		d := &decision{ID: i.DecisionID, Action: i.Action, By: i.DecidedBy, Note: i.Note}
		if i.DecidedAt != nil {
			d.At = exact(*i.DecidedAt)
		}
		// One from before ids were kept has neither.
		if d.Authenticated = d.ID != "" && d.By != ""; d.Authenticated {
			d.Via = "outbox_ui"
		}
		r.Decision = d
	}
	return r
}

// String has the same facts, for clients that only pass on the text.
func (r request) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Request %d: state=%s, to=%s", r.ID, r.State, r.To)
	if r.Answers != 0 {
		fmt.Fprintf(&b, ", answers_mail_id=%d", r.Answers)
	} else {
		fmt.Fprintf(&b, ", subject=%q", r.Subject)
	}
	fmt.Fprintf(&b, ", asked_at=%s, attachment_count=%d", r.AskedAt, r.Attachments)
	if r.URL != "" {
		fmt.Fprintf(&b, ", url=%s", r.URL)
	}
	if r.Replaces != 0 {
		fmt.Fprintf(&b, ", replaces=%d", r.Replaces)
	}
	if r.ReplacedBy != 0 {
		fmt.Fprintf(&b, ", replaced_by=%d", r.ReplacedBy)
	}
	if d := r.Decision; d != nil {
		fmt.Fprintf(&b, "; decision: action=%s, authenticated=%t", d.Action, d.Authenticated)
		if d.Authenticated {
			fmt.Fprintf(&b, ", decided_by=%s, decided_via=%s, decision_id=%s", d.By, d.Via, d.ID)
		}
		if d.At != "" {
			fmt.Fprintf(&b, ", decided_at=%s", d.At)
		}
		if d.Note != "" {
			fmt.Fprintf(&b, ", note=%q", d.Note)
		}
	}
	return b.String()
}

func exact(t time.Time) string { return t.UTC().Format(time.RFC3339) }
