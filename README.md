# mail-mcp

The mailbox of a personal agent, without a mail server. Mail comes in through
SimpleLogin aliases and Cloudflare Email Routing; a Cloudflare Email Worker posts each
mail here and it is kept in PostgreSQL.

So far it only receives. Reading over MCP, and sending what a person has approved, come
next.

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

## Quarantine
A mail is kept, but marked, unless all of this holds: it was sent to `MAILBOX`; the first
`Authentication-Results` header (the one the receiving server put on top) says that DMARC
passed for a domain in `FORWARDER_DOMAINS`; and the forwarder marked it as a forwarded
mail. The last one matters: other customers of the same forwarder pass DMARC too.

The raw mail is deleted after 90 days. The text, headers and list of attachments stay.
The log has ids, sizes and reasons, never addresses, subjects or text.

## Tests
`go test ./...` needs `initdb` and `postgres` in PATH; it starts its own throwaway server.
