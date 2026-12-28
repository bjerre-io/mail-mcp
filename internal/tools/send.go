package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"github.com/bjerre-io/mail-mcp/internal/smtpout"
	"github.com/bjerre-io/mail-mcp/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxSubject = 200
	maxBody    = 20000
	maxRefs    = 10
	maxStatus  = 20
)

const sendInstructions = "You can't send mail yourself. mail_request_send puts a finished mail in an outbox; your user reads it on a " +
	"page and sends or rejects it there. A yes in the chat doesn't send it. outbox_status shows what became of it. " +
	"This server can't delete mail."

// Outbox is what the tools need to ask for a mail to be sent. Nothing in it sends.
type Outbox struct {
	Store    OutboxStore
	Contacts Contacts
	URL      string // the page where the owner decides
	Sender   string // the alias that mail goes out as
}

type OutboxStore interface {
	Letter(ctx context.Context, id int64) (*store.Letter, error)
	Ask(ctx context.Context, r store.Request) (id int64, err error)
	Outbox(ctx context.Context, n int) ([]store.Item, error)
}

type Contacts interface {
	Behind(ctx context.Context, alias, reverse string) (string, error)
	Theirs(addr string) bool
}

func (t *tools) addSending(s *mcp.Server) {
	yes, no := true, false
	mcp.AddTool(s, &mcp.Tool{
		Name:        "mail_request_send",
		Annotations: &mcp.ToolAnnotations{Title: "Ask to send a mail", DestructiveHint: &no, OpenWorldHint: &yes},
		Description: "Puts a finished plain-text mail in the outbox and returns the link where your user reads it and sends or " +
			"rejects it. It doesn't send anything. Give the link to your user. For an answer give answers, the id of the mail, " +
			"and leave out to; for a new mail give to and subject. The text can't be changed afterwards: to change it, ask again with " +
			"replaces. The mail goes out as " + t.out.Sender + ".",
	}, t.requestSend)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "outbox_status",
		Annotations: &mcp.ToolAnnotations{Title: "What became of your mails", ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &no},
		Description: "Your last requests to send, with their state: waiting (your user hasn't decided), sent, rejected (perhaps with a " +
			"note for you), expired (nobody decided in 48 hours), failed, unsure (it may have been sent) or replaced.",
	}, t.outboxStatus)
}

type requestArgs struct {
	Answers  int64  `json:"answers,omitempty" jsonschema:"the id of the mail this answers; it goes to that mail's sender"`
	To       string `json:"to,omitempty" jsonschema:"for a new mail: the one address it goes to, e.g. ann@example.com"`
	Subject  string `json:"subject,omitempty" jsonschema:"the subject; an answer has Re: and the mail's subject if left out"`
	Text     string `json:"text" jsonschema:"the whole mail as plain text, at most 20000 characters"`
	Replaces int64  `json:"replaces,omitempty" jsonschema:"the id of an earlier request of yours that this one takes the place of"`
}

func (t *tools) requestSend(ctx context.Context, _ *mcp.CallToolRequest, a requestArgs) (*mcp.CallToolResult, any, error) {
	const tool = "mail_request_send"
	// What is stored is what the owner sees and what is sent, so characters that a person
	// wouldn't see go here.
	r := store.Request{Subject: line(mailmsg.Clean(a.Subject)), Replaces: a.Replaces}
	r.Body = strings.TrimSpace(shown(mailmsg.Clean(strings.ReplaceAll(a.Text, "\r\n", "\n"))))
	to := strings.ToLower(strings.TrimSpace(a.To))
	switch {
	case (a.Answers == 0) == (to == ""):
		return problem("Give either answers (the id of a mail) or to (an address)."), nil, nil
	case r.Body == "":
		return problem("The mail has no text."), nil, nil
	case utf8.RuneCountInString(r.Body) > maxBody:
		return problem(fmt.Sprintf("The text is longer than %d characters.", maxBody)), nil, nil
	}
	if a.Answers != 0 {
		l, err := t.out.Store.Letter(ctx, a.Answers)
		if errors.Is(err, store.ErrNotFound) {
			return problem(fmt.Sprintf("There is no mail %d.", a.Answers)), nil, nil
		}
		if err != nil {
			return t.failed(ctx, tool, err), nil, nil
		}
		reverse := t.answerTo(l)
		if reverse == "" || l.Alias == "" {
			return problem("That mail can't be answered. Give to instead."), nil, nil
		}
		to, err = t.out.Contacts.Behind(ctx, l.Alias, reverse)
		if errors.Is(err, simplelogin.ErrUnknown) {
			return problem("It isn't known who is behind that mail's sender. Give to instead."), nil, nil
		}
		if err != nil {
			if ctx.Err() == nil {
				t.log.Error(tool, "err", err)
			}
			return problem("SimpleLogin can't be asked for the sender's address right now. Try again later."), nil, nil
		}
		to = strings.ToLower(to)
		r.Answers, r.InReplyTo = a.Answers, smtpout.IDs(l.MessageID, 1)
		if r.InReplyTo != "" {
			r.Refs = smtpout.IDs(l.Refs+" "+r.InReplyTo, maxRefs)
		}
		if r.Subject == "" {
			r.Subject = line(l.Subject)
			if len(r.Subject) < 3 || !strings.EqualFold(r.Subject[:3], "re:") {
				r.Subject = strings.TrimSpace("Re: " + r.Subject)
			}
			if s := []rune(r.Subject); len(s) > maxSubject {
				r.Subject = string(s[:maxSubject])
			}
		}
	}
	switch {
	case r.Subject == "":
		return problem("Give a subject."), nil, nil
	case utf8.RuneCountInString(r.Subject) > maxSubject:
		return problem(fmt.Sprintf("The subject is longer than %d characters.", maxSubject)), nil, nil
	case !simplelogin.Plain(to):
		return problem("to has to be one plain address, without a name, e.g. ann@example.com."), nil, nil
	case t.out.Contacts.Theirs(to):
		return problem("That is a forwarding address. Use answers with the mail's id, or the real address."), nil, nil
	}
	r.To = to
	b := make([]byte, 16)
	rand.Read(b)                                   // never fails
	_, domain, _ := strings.Cut(t.out.Sender, "@") // the mailbox's own domain is nobody's business
	r.MessageID = "<" + hex.EncodeToString(b) + "@" + domain + ">"

	id, err := t.out.Store.Ask(ctx, r)
	switch {
	case errors.Is(err, store.ErrState):
		return problem(fmt.Sprintf("Request %d can't be replaced any more; see outbox_status.", a.Replaces)), nil, nil
	case errors.Is(err, store.ErrFull):
		return problem("Too many requests are waiting. Your user has to decide on some first."), nil, nil
	case err != nil:
		return t.failed(ctx, tool, err), nil, nil
	}
	t.log.Info(tool, "id", id, "answers", r.Answers, "characters", utf8.RuneCountInString(r.Body))
	return text(fmt.Sprintf("Request %d is waiting. Nothing has been sent. Your user decides here, within 48 hours: %s/%d", id, t.out.URL, id)), nil, nil
}

// answerTo returns the reverse alias an answer goes to: Reply-To's if SimpleLogin wrote
// one, else From's.
func (t *tools) answerTo(l *store.Letter) string {
	if m, err := mail.ReadMessage(strings.NewReader(strings.TrimRight(l.Headers, "\r\n") + "\r\n\r\n")); err == nil {
		for _, name := range []string{"Reply-To", "From"} {
			if list, err := m.Header.AddressList(name); err == nil && t.out.Contacts.Theirs(list[0].Address) {
				return list[0].Address
			}
		}
	}
	if a, err := mail.ParseAddress(l.From); err == nil && t.out.Contacts.Theirs(a.Address) {
		return a.Address
	}
	return ""
}

func (t *tools) outboxStatus(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	start := time.Now()
	items, err := t.out.Store.Outbox(ctx, maxStatus)
	if err != nil {
		return t.failed(ctx, "outbox_status", err), nil, nil
	}
	t.log.Info("outbox_status", "requests", len(items), "ms", time.Since(start).Milliseconds())
	if len(items) == 0 {
		return text("The outbox is empty."), nil, nil
	}
	var b strings.Builder
	for _, i := range items {
		what := fmt.Sprintf("subject %q", i.Subject)
		if i.Answers != 0 { // its subject may be the sender's words
			what = fmt.Sprintf("answers mail %d", i.Answers)
		}
		fmt.Fprintf(&b, "Request %d, asked %s, to %s, %s: %s", i.ID, stamp(i.AskedAt), i.To, what, i.State)
		if i.State == store.Waiting {
			fmt.Fprintf(&b, ", %s/%d", t.out.URL, i.ID)
		}
		if i.Note != "" {
			fmt.Fprintf(&b, ". Your user's note: %q", i.Note)
		}
		b.WriteString("\n")
	}
	return text(strings.TrimSpace(b.String())), nil, nil
}
