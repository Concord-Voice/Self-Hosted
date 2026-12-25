SET LOCAL lock_timeout = '3s';

CREATE TABLE server_emojis (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id UUID NOT NULL,
    name VARCHAR(32) NOT NULL,
    storage_key TEXT NOT NULL,
    storage_backend TEXT NULL,
    mime_type VARCHAR(32) NOT NULL CHECK (mime_type IN ('image/png', 'image/gif')),
    file_size INTEGER NOT NULL CHECK (file_size > 0),
    width SMALLINT NOT NULL CHECK (width > 0 AND width <= 128),
    height SMALLINT NOT NULL CHECK (height > 0 AND height <= 128),
    is_animated BOOLEAN NOT NULL DEFAULT FALSE,
    uploader_id UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Canonical lock order: users before servers.
    CONSTRAINT server_emojis_uploader_id_fkey FOREIGN KEY (uploader_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT server_emojis_server_id_fkey FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE,
    CONSTRAINT server_emojis_name_format CHECK (char_length(name) BETWEEN 2 AND 32 AND name ~ '^[a-z0-9_]{2,32}$'),
    CONSTRAINT server_emojis_storage_key_format CHECK (storage_key = 'emojis/' || server_id::text || '/' || id::text),
    CONSTRAINT server_emojis_animated_mime CHECK ((is_animated AND mime_type = 'image/gif') OR (NOT is_animated AND mime_type = 'image/png'))
);

CREATE UNIQUE INDEX uq_server_emojis_server_name ON server_emojis (server_id, name);
CREATE INDEX idx_server_emojis_server_created ON server_emojis (server_id, created_at ASC, id ASC);
CREATE UNIQUE INDEX uq_server_emojis_storage_key ON server_emojis (storage_key);
CREATE INDEX idx_server_emojis_uploader_id ON server_emojis (uploader_id) WHERE uploader_id IS NOT NULL;

ALTER TABLE message_reactions
-- squawk-ignore changing-column-type
    ALTER COLUMN emoji TYPE VARCHAR(64);

ALTER TABLE dm_message_reactions
-- squawk-ignore changing-column-type
    ALTER COLUMN emoji TYPE VARCHAR(64);
