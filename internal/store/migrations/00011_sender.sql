-- +goose Up
-- Whose mail the agent sees without the owner's say. A mail that waits has its reason in
-- message.quarantine, like any other the agent may not see: see sender.go.
CREATE TABLE sender (
    pattern  text PRIMARY KEY CHECK (pattern <> '' AND pattern = lower(pattern)), -- an address, or @ and a domain
    blocked  boolean NOT NULL,
    how      text NOT NULL CHECK (how IN ('before', 'sent', 'owner')), -- wrote before this was kept; was written to; the owner's choice
    added_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO sender (pattern, blocked, how) SELECT DISTINCT lower(recipient), false, 'sent' FROM outbox WHERE state = 'sent';

ALTER TABLE message
    ADD COLUMN sender text,                           -- the real address, as SimpleLogin names it; '': unknown; NULL: not looked at yet
    ADD COLUMN warned boolean NOT NULL DEFAULT false; -- SimpleLogin wrote a warning into it
CREATE INDEX message_sender ON message (sender) WHERE quarantine IS NOT NULL;

-- +goose Down
DROP INDEX message_sender;
ALTER TABLE message DROP COLUMN sender, DROP COLUMN warned;
DROP TABLE sender;
