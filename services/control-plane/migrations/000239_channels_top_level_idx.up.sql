CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_channels_server_top_level
    ON channels (server_id)
    WHERE linked_voice_channel_id IS NULL;
