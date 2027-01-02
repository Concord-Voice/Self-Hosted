SET LOCAL lock_timeout = '3s';

CREATE TABLE IF NOT EXISTS server_reserved_term_allowlist (
    server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_reserved_allowlist_reason_len CHECK (char_length(reason) BETWEEN 5 AND 500),
    CONSTRAINT chk_reserved_allowlist_granted_by_nonempty CHECK (char_length(granted_by) > 0)
);
