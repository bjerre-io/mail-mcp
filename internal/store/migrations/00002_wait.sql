-- +goose Up
ALTER TABLE message
    ADD COLUMN seen_at      timestamptz,                -- when the agent marked it as handled; NULL: new
    ADD COLUMN announced    smallint NOT NULL DEFAULT 0, -- how often the waiting request has told of it
    ADD COLUMN announced_at timestamptz;
-- What the agent could read before is not new. Mail released from quarantine later is.
UPDATE message SET seen_at = now() WHERE quarantine IS NULL;
CREATE INDEX message_new ON message (id) WHERE seen_at IS NULL AND quarantine IS NULL;

-- The hash of the one valid waiting key. Deleting the row ends the waiting request.
CREATE TABLE wait_key (
    one     boolean PRIMARY KEY DEFAULT true CHECK (one),
    hash    bytea NOT NULL CHECK (octet_length(hash) = 32),
    made_at timestamptz NOT NULL DEFAULT now()
);

-- When the agent was woken, for the limits; two days are kept.
CREATE TABLE wake (at timestamptz NOT NULL DEFAULT now());

-- +goose Down
DROP TABLE wake;
DROP TABLE wait_key;
DROP INDEX message_new;
ALTER TABLE message DROP COLUMN seen_at, DROP COLUMN announced, DROP COLUMN announced_at;
