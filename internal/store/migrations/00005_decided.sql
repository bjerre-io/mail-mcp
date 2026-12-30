-- +goose Up
-- The agent is woken when the owner has decided on a request, as it is for new mail.
ALTER TABLE outbox
    ADD COLUMN reported_at  timestamptz,                 -- when outbox_status showed the agent the decision
    ADD COLUMN announced    smallint NOT NULL DEFAULT 0, -- how often the waiting request has told of it
    ADD COLUMN announced_at timestamptz;
UPDATE outbox SET reported_at = now() WHERE state IN ('sent', 'rejected');
CREATE INDEX outbox_decided ON outbox (id) WHERE state IN ('sent', 'rejected') AND reported_at IS NULL;

-- +goose Down
DROP INDEX outbox_decided;
ALTER TABLE outbox DROP COLUMN reported_at, DROP COLUMN announced, DROP COLUMN announced_at;
