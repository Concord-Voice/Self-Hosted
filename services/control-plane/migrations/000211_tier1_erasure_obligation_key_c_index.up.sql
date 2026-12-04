-- 000211_tier1_erasure_obligation_key_c_index.up.sql
-- Serves the unresolved profile upload cap (createProfileTier1UploadIntent),
-- which counts a user's erasure obligations by key prefix. The table keeps
-- permanent key-reuse tombstones (000118) for every user, so without this
-- index each avatar or banner upload scans the whole table while it holds the
-- user row lock. The primary key cannot serve the prefix range under a
-- linguistic collation such as en_US, which ignores punctuation on the first
-- pass; this index orders keys by byte under COLLATE "C".
--
-- One statement, CONCURRENTLY, so the build takes no write lock; PostgreSQL
-- refuses a concurrent build inside a multi-statement query. If an up stops
-- part way, drop the INVALID index before you force the version.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_tier1_erasure_obligations_key_c
    ON tier1_erasure_delete_obligations (storage_key COLLATE "C");
