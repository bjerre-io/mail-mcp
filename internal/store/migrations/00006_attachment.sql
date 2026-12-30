-- +goose Up
ALTER TABLE outbox ADD COLUMN html text NOT NULL DEFAULT ''; -- made from body; '': plain text only

-- A file the agent wants to send. It is announced first, then uploaded once with a key,
-- then belongs to one request. The content goes when the request has ended.
CREATE TABLE attachment (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    made_at     timestamptz NOT NULL DEFAULT now(),
    request     bigint REFERENCES outbox (id),
    name        text NOT NULL CHECK (name <> ''),
    type        text NOT NULL,
    key_hash    bytea UNIQUE,   -- of the upload key; NULL once used
    size        integer NOT NULL DEFAULT 0,
    sha256      bytea,
    content     bytea,
    CHECK (content IS NULL OR sha256 IS NOT NULL)
);
CREATE INDEX attachment_request ON attachment (request);
CREATE INDEX attachment_kept ON attachment (made_at) WHERE content IS NOT NULL OR request IS NULL;

-- +goose Down
DROP TABLE attachment;
ALTER TABLE outbox DROP COLUMN html;
