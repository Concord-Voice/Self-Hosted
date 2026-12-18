CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_server_invites_lower_code
    ON server_invites (LOWER(code));
