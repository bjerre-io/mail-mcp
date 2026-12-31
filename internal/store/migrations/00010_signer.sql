-- +goose Up
-- Which key made the owner's signature: the primary key's fingerprint, that of the key that
-- signed (the same, or a subkey), and the name on it.
ALTER TABLE message
    ADD COLUMN signed_by   text NOT NULL DEFAULT '',
    ADD COLUMN signed_with text NOT NULL DEFAULT '',
    ADD COLUMN signed_name text NOT NULL DEFAULT '';
-- Checked again at the start, which fills them in.
UPDATE message SET signature = NULL, signed_at = NULL, signed_digest = NULL WHERE signature = 'owner' AND raw IS NOT NULL;

-- +goose Down
ALTER TABLE message DROP COLUMN signed_by, DROP COLUMN signed_with, DROP COLUMN signed_name;
