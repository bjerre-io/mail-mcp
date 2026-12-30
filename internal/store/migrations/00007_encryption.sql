-- +goose Up
ALTER TABLE message
    -- Whether it came encrypted (package pgp). The body and the attachments' names are kept
    -- decrypted, raw as it came.
    ADD COLUMN encryption text NOT NULL DEFAULT 'no' CHECK (encryption IN ('no', 'yes', 'failed'));

-- +goose Down
ALTER TABLE message DROP COLUMN encryption;
