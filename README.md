# mail-mcp

The mailbox of a personal agent, without a mail server. Mail comes in through
SimpleLogin aliases and Cloudflare Email Routing; a Cloudflare Email Worker posts each
mail here and it is kept in PostgreSQL.

The agent reads it over MCP. Sending what a person has approved comes next.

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
a guard. Quarantined mail isn't shown, not even that it exists.

## New mail
Nothing can start the agent from outside, so a script on its computer asks:
`GET /mail-wait?wait=25` with `X-Mail-Wait-Key`. The request is held until a mail arrives
(`200`, always the text `new-mail`) or its time is up (`204`). The tool `mail_wait_key` makes
the key and returns the script (`internal/tools/hook.sh`) and how to set it up. The key opens
nothing else, and only its hash is kept.

A mail is new until the agent marks it with `mail_seen`. It is announced once, and once more
if it isn't marked within 10 minutes; there is at most one wake-up in 2 minutes and 60 a day.

## Quarantine
A mail is kept, but marked, unless all of this holds: it was sent to `MAILBOX`; the first
`Authentication-Results` header (the one the receiving server put on top) says that DMARC
passed for a domain in `FORWARDER_DOMAINS`; and the forwarder marked it as a forwarded
mail. The last one matters: other customers of the same forwarder pass DMARC too.

The raw mail is deleted after 90 days. The text, headers and list of attachments stay.
The log has ids, sizes and reasons, never addresses, subjects or text.

## Tests
`go test ./...` needs `initdb` and `postgres` in PATH; it starts its own throwaway server.
