-- +goose Up
-- The owner's last decision on a request: which it was, an id of its own, and who made it.
ALTER TABLE outbox
    ADD COLUMN action      text NOT NULL DEFAULT '' CHECK (action IN ('', 'send', 'reject', 'rewrite')),
    ADD COLUMN decision_id uuid,                     -- none for those from before this was kept
    ADD COLUMN decided_by  text NOT NULL DEFAULT ''; -- the sub the owner was signed in with
UPDATE outbox SET action = CASE state WHEN 'rejected' THEN 'reject' WHEN 'rewrite' THEN 'rewrite' ELSE 'send' END
    WHERE state IN ('sending', 'sent', 'failed', 'unsure', 'rejected', 'rewrite');

-- +goose Down
ALTER TABLE outbox DROP COLUMN action, DROP COLUMN decision_id, DROP COLUMN decided_by;
