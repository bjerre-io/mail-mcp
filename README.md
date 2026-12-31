# mail-mcp

The mailbox of a personal agent, without a mail server. Mail comes in through
SimpleLogin aliases and Cloudflare Email Routing; a Cloudflare Email Worker posts each
mail here and it is kept in PostgreSQL.

The agent reads it over MCP. What it wants to send waits in an outbox, until the mailbox's
owner reads it on a page of their own and sends it.

- `cmd/mail-mcp`: the server. Configuration from the environment (see the top of
  `cmd/mail-mcp/main.go`); applies the schema (`internal/store/migrations`) at start.

## `POST /mail-in`
The body is the raw mail, at most 10 MB. Headers:

| Header | Value |
|---|---|
| `X-Mail-Timestamp` | Unix seconds; at most 5 minutes off |
| `X-Mail-Envelope` | base64url without padding of `{"from": "...", "to": "..."}` |
| `X-Mail-Digest` | SHA-256 of the body, hex |
| `X-Mail-Signature` | hex HMAC-SHA256 with `MAIL_IN_KEY` over `mail-in.v1.<timestamp>.<envelope>.<digest>` |

The signature is checked before the body is read. 200 with `{"stored": true, "new": ...}`
means the mail is in the database; anything else means it is not, and the sender must
try again. Trying again is safe: a mail is known by its envelope, its stable headers and
its body, not by the trace headers that differ on each attempt.

## Reading over MCP
On at the path of `PUBLIC_URL` (Streamable HTTP, stateless) with three read-only tools,
`mail_list`, `mail_search` and `mail_read`, and two for new mail (below). A caller needs an access token from `ISSUER`
for this URL (`aud`), a group in `ALLOWED_GROUPS` and a `sub` in `ALLOWED_SUBJECTS`.

What a sender wrote stands between `<untrusted-content>` markers with a number that is new
in each answer, without characters a person wouldn't see. That is a hint to the agent, not
a guard. Quarantined mail isn't shown, not even that it exists (but see Unknown senders).

With `OWNER_PGP_KEY` and `OWNER_PGP_FINGERPRINT` set, each mail is checked for the owner's PGP
signature (PGP/MIME around the whole mail). `mail_list` and `mail_read` say the result before the
markers, where no sender can write. Only the configured key counts, never one that came with a mail.
A signature covers the text and attachments, not From, To, Subject or Date; a mail whose signed
content came before is marked as a repeat. `mail_read` gives all of this as data too: whether the signature
is `valid`, `unknown_key`, `invalid` or `none`, the fingerprint of the key that made it, when, and a `signature_id`
that stays the same in whatever mail the signed content comes.

With `INSTRUCTION_LINE` set, a mail the owner signed whose first line is exactly that one holds an instruction.
`mail_read` returns it apart from the rest: the first piece of text only, up to a quote, a forwarded mail or a
separator, with the deadline if it has a line `Valid until: 2026-12-31`, perhaps with a time and a zone, or
`Valid for: 2 hours`. A repeat is never one, since anybody who has a signed mail can send it again. What the
agent does with an instruction is for its owner to tell it. The result is kept with the mail, so changing the key
changes nothing for mail that was checked already.

## New mail
Nothing can start the agent from outside, so a script on its computer asks:
`GET /mail-wait?wait=25` with `X-Mail-Wait-Key`. The request is held until a mail arrives
(`200`, always the text `new-mail`) or its time is up (`204`). The tool `mail_wait_key` makes
the key and returns the script (`internal/tools/hook.sh`) and how to set it up. The key opens
nothing else, and only its hash is kept.

A mail is new until the agent marks it with `mail_seen`. It is announced once, and once more
if it isn't marked within 10 minutes; there is at most one wake-up in 2 minutes and 60 a day.

On the page the owner sends a mail, rejects it, or asks for changes with a note. Then the agent is
woken at once, and the page waits and goes on to the new version by itself. That is a request of its
own: it needs its own click, and the page says if the address, the subject or the files are others.
An agent's computer that is asleep doesn't ask for news and can't be woken from here: if it hasn't asked
for 2 minutes, the page says so, with a sentence for the chat.

`outbox_status` reports each decision as data (`structuredContent`, and the same in the text): `action`, a
`decision_id`, `decided_by` (the owner's `sub`, from the proxy), `decided_at` and the note. It never says
what to do about it: agents take an order in a tool's answer for an injected one. `authenticated` is this
server's word that the page recorded it, not a signature.

The owner's decision on a request, sent or rejected, is announced in the same way and with the same
word, until `outbox_status` has shown it. The day's limit doesn't hold it back.

## Sending
On when `OUTBOX_URL` is set. No tool sends:

1. `mail_request_send` stores a finished mail to one address, or an answer to a mail, and
   returns a link. It never changes after that; a change is a new request.
2. The owner opens the link: a second listener (`OUTBOX_LISTEN`), which only an oauth2-proxy
   may reach. It lets in who is in `ALLOWED_SUBJECTS`, by the proxy's `X-Forwarded-User`.
   They see the real recipient, the whole text and the files, and send or reject it.
3. mail-mcp asks SimpleLogin for the recipient's reverse alias under `SENDER` and hands the
   mail to the relay, from `MAILBOX`. The sending code takes no other kind of recipient.
4. `outbox_status` tells the agent what became of it, with the owner's note.

A request expires after 48 hours; 20 can wait at a time, and 50 mails go out in a day at
most. A mail is marked as being sent before the relay is called, so it is never sent twice
by itself. If the relay's answer is lost, the page says so and the owner decides.

### Opening what came attached
`mail_attachment` opens calendar files (their events as fields, or the file itself with `raw`, to import it), plain text, PDF (its text) and
pictures up to 5 MB, if the content is what the name or type says; nothing else. It reads the raw
message, so it works for 90 days. All of it is untrusted content, in a signed mail too. PDFs are
read by a process of their own (`internal/pdftext`: the same program, without the environment,
with little memory and 10 seconds).

### Formatted text
With `format: markdown` the server makes HTML from the text (`internal/rich`), and the mail has
both. HTML in the Markdown, pictures from the internet, links whose text names another address
and characters nobody would see are refused. The page shows the stored HTML in a frame that runs
and loads nothing, with the links listed.

### Files
`mail_attach` announces a file and returns a key and a command for `PUT /mail-attach`
(`X-Mail-Attach-Key`), since an agent can't write out a picture in a tool's arguments. A key works
once, for one file, for 10 minutes. The agent then gives the file's id to `mail_request_send`; small
text files can go in the call itself. At most 5 files and 10 MB a mail; pictures, PDF, plain text,
CSV, calendar and JSON, and only if the content is of that type. The content is deleted when the
mail is sent, rejected, replaced, expired or to be rewritten; name, type, size and hash stay.

### Signing
With `SIGNING_KEY` and `SIGNING_FINGERPRINT` set, every mail is signed (PGP/MIME) after the owner
clicked Send; the signature covers text, HTML and files. If it can't be signed, for example
because the key has expired, it isn't sent. No tool reaches the key.

### Encrypted mail
If that key has a subkey for encryption, mail that comes encrypted to it (PGP/MIME) is decrypted
when it arrives, and a signature inside is checked like any other. The text is stored decrypted, so
that it can be read and searched; the raw message stays as it came. `mail_read` says whether a mail
came encrypted, or that it can't be decrypted. Inline PGP isn't read.

Mail to the owner is encrypted: to `OWNER_PGP_KEY`, if it goes to an address which that key names.
The signature is inside. Its subject stays readable. If it can't be encrypted, it isn't sent. Mail to
anybody else goes out signed but readable, and the page says which of the two it is.

## Unknown senders
With `UNKNOWN_SENDERS=hold` (it needs the outbox page) the agent sees a forwarded mail only if the owner knows
the sender: they let the address or its domain in, or a mail was sent to it from the outbox. Who wrote before
this was there is known too. The address is the one the forwarder names, never the name in From. A mail the
owner signed comes in from any address, but once: a repeat counts like an unsigned one.

Everything else waits on the page, where the owner lets the sender in, shows the agent that one mail, or
blocks the sender. Mail the forwarder put a warning into waits even if the sender is known, and says nothing
about them. `mail_list` tells the agent how many mails wait, and nothing more. A mail that is let in is new
then. `/senders` is the list, and removing a block brings the sender's mail back to the waiting ones.

An address can be forged if its domain has no DMARC policy. Being let in means only that the agent reads the
mail. With `show`, the default, only blocks count. If the list can't be read, a mail isn't stored, and its
delivery is tried again.

## Quarantine
A mail is kept, but marked, unless all of this holds: it was sent to `MAILBOX`; the first
`Authentication-Results` header (the one the receiving server put on top) says that DMARC
passed for a domain in `FORWARDER_DOMAINS`; and the forwarder marked it as a forwarded
mail. The last one matters: other customers of the same forwarder pass DMARC too.

The raw mail is deleted after 90 days. The text, headers and list of attachments stay.
The log has ids, sizes and reasons, never addresses, subjects or text.

## Tests
`go test ./...` needs `initdb` and `postgres` in PATH; it starts its own throwaway server.
