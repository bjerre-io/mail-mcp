-- +goose Up
-- What the agent wants to send. The text never changes after it was asked for: what the
-- owner reads is what goes out. A changed mail is a new row.
CREATE TABLE outbox (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asked_at    timestamptz NOT NULL DEFAULT now(),
    recipient   text NOT NULL CHECK (recipient <> ''), -- the real address, not the reverse alias
    subject     text NOT NULL,
    body        text NOT NULL,
    answers     bigint REFERENCES message (id),
    message_id  text NOT NULL,             -- the same for every attempt
    in_reply_to text NOT NULL,
    refs        text NOT NULL,
    -- The state that counts also depends on the time: see stateNow in outbox.go.
    state       text NOT NULL DEFAULT 'waiting'
                CHECK (state IN ('waiting', 'sending', 'sent', 'failed', 'unsure', 'rejected', 'replaced')),
    note        text NOT NULL DEFAULT '',  -- the owner's, for the agent
    problem     text NOT NULL DEFAULT '',  -- why it wasn't sent, for the owner
    decided_at  timestamptz,
    tried_at    timestamptz
);
CREATE INDEX outbox_recipient ON outbox (recipient) WHERE state = 'sent';

-- +goose Down
DROP TABLE outbox;
