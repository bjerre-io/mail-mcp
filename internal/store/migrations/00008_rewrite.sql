-- +goose Up
-- The owner can ask for another version of a mail and wait for it on the page.
ALTER TABLE outbox DROP CONSTRAINT outbox_state_check;
ALTER TABLE outbox ADD CONSTRAINT outbox_state_check
    CHECK (state IN ('waiting', 'sending', 'sent', 'failed', 'unsure', 'rejected', 'replaced', 'rewrite'));
ALTER TABLE outbox ADD COLUMN replaced_by bigint REFERENCES outbox (id);
CREATE UNIQUE INDEX outbox_replaced_by ON outbox (replaced_by);
DROP INDEX outbox_decided;
CREATE INDEX outbox_decided ON outbox (id) WHERE state IN ('sent', 'rejected', 'rewrite') AND reported_at IS NULL;

-- +goose Down
DROP INDEX outbox_decided;
UPDATE outbox SET state = 'rejected' WHERE state = 'rewrite';
CREATE INDEX outbox_decided ON outbox (id) WHERE state IN ('sent', 'rejected') AND reported_at IS NULL;
ALTER TABLE outbox DROP COLUMN replaced_by;
ALTER TABLE outbox DROP CONSTRAINT outbox_state_check;
ALTER TABLE outbox ADD CONSTRAINT outbox_state_check
    CHECK (state IN ('waiting', 'sending', 'sent', 'failed', 'unsure', 'rejected', 'replaced'));
