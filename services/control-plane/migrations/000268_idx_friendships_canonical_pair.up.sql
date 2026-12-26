CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_friendships_canonical_pair
    ON friendships (LEAST(requester_id, addressee_id), GREATEST(requester_id, addressee_id));
