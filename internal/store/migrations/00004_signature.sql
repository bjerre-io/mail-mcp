-- +goose Up
ALTER TABLE message
    -- Whether the owner signed it (package pgp): none, owner, unknown or bad. NULL: not
    -- checked, since there was no key to check with or the raw message has gone.
    ADD COLUMN signature     text CHECK (signature IN ('none', 'owner', 'unknown', 'bad')),
    ADD COLUMN signed_at     timestamptz, -- by the signature, for owner only
    ADD COLUMN signed_digest bytea,       -- the same for the same signed content and time
    ADD CHECK ((signature IS NOT DISTINCT FROM 'owner') = (signed_at IS NOT NULL AND signed_digest IS NOT NULL));
CREATE INDEX message_signed ON message (signed_digest, id) WHERE signed_digest IS NOT NULL;
CREATE INDEX message_unchecked ON message (id) WHERE signature IS NULL AND raw IS NOT NULL;

-- +goose Down
ALTER TABLE message DROP COLUMN signature, DROP COLUMN signed_at, DROP COLUMN signed_digest;
