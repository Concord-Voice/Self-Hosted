-- Independent, opaque CVNet connection descriptor vault (Desktop#91).
-- General preferences never own this record; no plaintext connection indexes or counts.
CREATE TABLE connection_vaults (
    user_id        UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encrypted_data TEXT        NOT NULL,
    version        INTEGER     NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
