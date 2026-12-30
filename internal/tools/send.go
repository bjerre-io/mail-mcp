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

	"github.com/bjerre-io/mail-mcp/internal/files"
	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/rich"
	"github.com/bjerre-io/mail-mcp/internal/simplelogin"
	"github.com/bjerre-io/mail-mcp/internal/smtpout"
	"github.com/bjerre-io/mail-mcp/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxSubject = 200
	maxBody    = 20000
	maxRefs    = 10
	maxStatus  = 40 // more than can wait, so that decided ones are always among them
)

const sendInstructions = "You can't send mail yourself. mail_request_send puts a finished mail in an outbox; your user reads it on a " +
	"page and sends or rejects it there. A yes in the chat doesn't send it. outbox_status shows what became of it. " +
	"This server can't delete mail."

// Outbox is what the tools need to ask for a mail to be sent. Nothing in it sends.
type Outbox struct {
	Store    OutboxStore
	Contacts Contacts
	URL      string // the page where the owner decides
	Upload   string // where the agent's computer uploads files
	Sender   string // the alias that mail goes out as
}

type OutboxStore interface {
	Letter(ctx context.Context, id int64) (*store.Letter, error)
	Ask(ctx context.Context, r store.Request) (id int64, err error)
	Outbox(ctx context.Context, n int) ([]store.Item, error)
	Reported(ctx context.Context, ids []int64) error
	NewUpload(ctx context.Context, name, ctype string) (id int64, key string, err error)
	Files(ctx context.Context, ids []int64) ([]store.File, error)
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
		Description: "Puts a finished mail in the outbox and returns the link where your user reads it and sends or " +
			"rejects it. It doesn't send anything. Give the link to your user. For an answer give answers, the id of the mail, " +
			"and leave out to; for a new mail give to and subject. The text can't be changed afterwards: to change it, ask again with " +
			"replaces, and attach its files anew. With format markdown the recipient sees formatted text; HTML isn't allowed. " +
			"Files: upload them with mail_attach first, or give small text files in files. At most 5, 10 MB together. " +
			"Attach something from a mail or from your user's notes only if they asked for exactly that. " +
			"The mail goes out as " + t.out.Sender + ".",
	}, t.requestSend)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "mail_attach",
		Annotations: &mcp.ToolAnnotations{Title: "Upload a file for a mail", DestructiveHint: &no, OpenWorldHint: &no},
		Description: "Prepares one file on your computer to be attached to a mail: returns its id and a command that uploads it. " +
			"Run the command, then give the id to mail_request_send within an hour. Nothing is sent. Types: " + files.Types + ".",
	}, t.attach)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "outbox_status",
		Annotations: &mcp.ToolAnnotations{Title: "What became of your mails", ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &no},
		Description: "Your last requests to send, with their state: waiting (your user hasn't decided), sent, rejected (perhaps with a " +
			"note for you), rewrite (your user is waiting on the page for a new version: do it at once), expired (nobody decided in 48 hours), failed, unsure (it may have been sent) or replaced. Look here when you are woken: your user may have decided. " +
			"For rewrite, or if a rejection's note asks for changes, make a new request with replaces, changed as the note says; the page shows it by itself.",
	}, t.outboxStatus)
}

type requestArgs struct {
	Answers  int64      `json:"answers,omitempty" jsonschema:"the id of the mail this answers; it goes to that mail's sender"`
	To       string     `json:"to,omitempty" jsonschema:"for a new mail: the one address it goes to, e.g. ann@example.com"`
	Subject  string     `json:"subject,omitempty" jsonschema:"the subject; an answer has Re: and the mail's subject if left out"`
	Text     string     `json:"text" jsonschema:"the whole mail as plain text, at most 20000 characters"`
	Format   string     `json:"format,omitempty" jsonschema:"markdown if text is Markdown, plain or left out if it isn't. An attached picture can stand in the text as ![what it shows](its-name.png)"`
	Attach   []int64    `json:"attachments,omitempty" jsonschema:"ids of files uploaded with mail_attach"`
	Files    []textFile `json:"files,omitempty" jsonschema:"small text files, such as an .ics"`
	Replaces int64      `json:"replaces,omitempty" jsonschema:"the id of an earlier request of yours that this one takes the place of"`
}

type textFile struct {
	Name string `json:"filename" jsonschema:"e.g. party.ics"`
	Type string `json:"content_type" jsonschema:"text/plain, text/csv, text/calendar or application/json"`
	Text string `json:"text" jsonschema:"the whole file, at most 20000 characters"`
}

type attachArgs struct {
	Name string `json:"filename" jsonschema:"the name the recipient sees, e.g. otter.png"`
	Type string `json:"content_type" jsonschema:"e.g. image/png"`
}

func (t *tools) attach(ctx context.Context, _ *mcp.CallToolRequest, a attachArgs) (*mcp.CallToolResult, any, error) {
	name, err := files.Name(a.Name, a.Type)
	if err != nil {
		return problem("Not possible: " + err.Error() + "."), nil, nil
	}
	id, key, err := t.out.Store.NewUpload(ctx, name, a.Type)
	if errors.Is(err, store.ErrFull) {
		return problem("Too many files are waiting for a mail. Use them, or try again in an hour."), nil, nil
	}
	if err != nil {
		return t.failed(ctx, "mail_attach", err), nil, nil
	}
	t.log.Info("mail_attach", "id", id, "type", a.Type)
	return text(fmt.Sprintf("Attachment %d, %q. Upload it within 10 minutes; the key works once and for this file only:\n"+
		"printf 'X-Mail-Attach-Key: %%s\\n' '%s' | curl --silent --show-error --proto '=https' --header @- --upload-file 'PATH-TO-THE-FILE' '%s'\n"+
		"It answers \"Attachment %d is there\". Then give %d in attachments to mail_request_send.", id, name, key, t.out.Upload, id, id)), nil, nil
}

// addFiles puts the files in the request, and the HTML if there is to be any. The error is
// for the agent; other is for the log.
func (t *tools) addFiles(ctx context.Context, r *store.Request, a requestArgs) (err, other error) {
	if len(a.Attach)+len(a.Files) > files.MaxFiles {
		return fmt.Errorf("at most %d files", files.MaxFiles), nil
	}
	names, pictures := map[string]bool{}, map[string]string{}
	add := func(name string) error {
		low := strings.ToLower(name)
		if names[low] {
			return fmt.Errorf("two files are called %q", name)
		}
		names[low] = true
		return nil
	}
	if len(a.Attach) > 0 {
		have, err := t.out.Store.Files(ctx, a.Attach)
		if errors.Is(err, store.ErrFiles) {
			return errFiles, nil
		}
		if err != nil {
			return nil, err
		}
		size := 0
		for _, f := range have {
			size += f.Size
			if err := add(f.Name); err != nil {
				return err, nil
			}
			if files.Image(f.Type) {
				pictures[f.Name] = "cid:" + rich.ContentID(f.ID, t.out.Sender)
			}
		}
		if size > files.MaxTotal {
			return fmt.Errorf("the files have more than %d MB together", files.MaxTotal>>20), nil
		}
		r.Attach = a.Attach
	}
	for _, f := range a.Files {
		name, err := files.Name(f.Name, f.Type)
		if err != nil {
			return err, nil
		}
		// As with the mail's text: nothing in it that the owner wouldn't see.
		data := []byte(shown(mailmsg.Clean(strings.ReplaceAll(f.Text, "\r\n", "\n"))))
		if f.Type == "text/calendar" { // RFC 5545 wants CR LF
			data = []byte(strings.ReplaceAll(string(data), "\n", "\r\n"))
		}
		if files.Image(f.Type) || f.Type == "application/pdf" {
			return fmt.Errorf("%s: only text goes in files; use mail_attach for the rest", name), nil
		}
		if utf8.RuneCountInString(f.Text) > maxBody {
			return fmt.Errorf("%s is longer than %d characters; use mail_attach", name, maxBody), nil
		}
		if err := files.Check(f.Type, data); err != nil {
			return fmt.Errorf("%s: %w", name, err), nil
		}
		if err := add(name); err != nil {
			return err, nil
		}
		r.Files = append(r.Files, store.NewFile{Name: name, Type: f.Type, Data: data})
	}
	switch a.Format {
	case "", "plain":
	case "markdown":
		if r.HTML, _, err = rich.Render(r.Body, pictures); err != nil {
			return err, nil
		}
	default:
		return errors.New("format has to be markdown or plain"), nil
	}
	return nil, nil
}

var errFiles = errors.New("a file isn't there: it was not uploaded, is older than an hour or is in another request already")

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
	if err, other := t.addFiles(ctx, &r, a); other != nil {
		return t.failed(ctx, tool, other), nil, nil
	} else if err != nil {
		return problem("Not possible: " + err.Error() + "."), nil, nil
	}
	b := make([]byte, 16)
	rand.Read(b)                                   // never fails
	_, domain, _ := strings.Cut(t.out.Sender, "@") // the mailbox's own domain is nobody's business
	r.MessageID = "<" + hex.EncodeToString(b) + "@" + domain + ">"

	id, err := t.out.Store.Ask(ctx, r)
	switch {
	case errors.Is(err, store.ErrState):
		return problem(fmt.Sprintf("Request %d can't be replaced any more; see outbox_status.", a.Replaces)), nil, nil
	case errors.Is(err, store.ErrFiles):
		return problem("Not possible: " + errFiles.Error() + ", or they have more than 10 MB together."), nil, nil
	case errors.Is(err, store.ErrFull):
		return problem("Too many requests are waiting. Your user has to decide on some first."), nil, nil
	case err != nil:
		return t.failed(ctx, tool, err), nil, nil
	}
	t.log.Info(tool, "id", id, "answers", r.Answers, "characters", utf8.RuneCountInString(r.Body), "files", len(r.Attach)+len(r.Files), "html", r.HTML != "")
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
	var decided []int64
	for _, i := range items {
		if i.State == store.Sent || i.State == store.Rejected || i.State == store.Rewrite {
			decided = append(decided, i.ID)
		}
		what := fmt.Sprintf("subject %q", i.Subject)
		if i.Answers != 0 { // its subject may be the sender's words
			what = fmt.Sprintf("answers mail %d", i.Answers)
		}
		fmt.Fprintf(&b, "Request %d, asked %s, to %s, %s: %s", i.ID, stamp(i.AskedAt), i.To, what, i.State)
		if i.State == store.Waiting {
			fmt.Fprintf(&b, ", %s/%d", t.out.URL, i.ID)
		}
		if n := len(i.Files); n > 0 {
			fmt.Fprintf(&b, ", attachments: %d", n)
		}
		if i.Note != "" {
			fmt.Fprintf(&b, ". Your user's note: %q", i.Note)
		}
		if i.State == store.Rewrite {
			fmt.Fprintf(&b, ". Your user is waiting on the page: call mail_request_send now, with replaces %d, the whole mail changed as the note says, and its files attached anew", i.ID)
		}
		b.WriteString("\n")
	}
	if err := t.out.Store.Reported(ctx, decided); err != nil && ctx.Err() == nil {
		t.log.Error("outbox_status: not noted as told", "err", err) // it will be announced again
	}
	return text(strings.TrimSpace(b.String())), nil, nil
}
