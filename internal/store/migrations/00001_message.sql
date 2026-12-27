-- +goose Up
CREATE TABLE message (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The same for every delivery attempt of one mail (mailmsg.Key): a retry is stored once.
    key           bytea NOT NULL UNIQUE CHECK (octet_length(key) = 32),
    received_at   timestamptz NOT NULL DEFAULT now(),
    -- Why the agent may not see it; NULL: SimpleLogin forwarded it, so it may.
    quarantine    text CHECK (quarantine <> ''),
    envelope_from text NOT NULL,
    envelope_to   text NOT NULL,
    alias         text,              -- the address it was written to
    from_header   text NOT NULL,     -- the reverse alias, with the sender's name
    to_header     text NOT NULL,
    cc_header     text NOT NULL,
    subject       text NOT NULL,
    sent_at       timestamptz,       -- the Date header, which the sender chose
    message_id    text NOT NULL,
    in_reply_to   text NOT NULL,
    refs          text NOT NULL,
    headers       text NOT NULL,     -- the whole header block
    body          text NOT NULL,     -- as plain text
    attachments   jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(attachments) = 'array'), -- [{name, type, size}]
    size          integer NOT NULL,  -- bytes of the raw message
    raw           bytea              -- NULL after 90 days
);
CREATE INDEX message_received ON message (received_at DESC, id DESC);
CREATE INDEX message_raw ON message (received_at) WHERE raw IS NOT NULL;

-- +goose Down
DROP TABLE message;
