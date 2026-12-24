CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_server_invites_one_active_directory
    ON server_invites (server_id)
    WHERE is_directory_invite AND NOT is_revoked;
