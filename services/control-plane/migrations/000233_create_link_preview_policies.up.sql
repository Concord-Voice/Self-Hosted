-- Independent, opaque link-preview policy. General preferences writes never own this record.
CREATE TABLE link_preview_policies (
    user_id        UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encrypted_data TEXT        NOT NULL,
    version        INTEGER     NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
