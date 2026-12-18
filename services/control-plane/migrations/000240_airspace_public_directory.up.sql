SET LOCAL lock_timeout = '3s';

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS description VARCHAR(500);

ALTER TABLE server_invites
    ALTER COLUMN created_by DROP NOT NULL;

ALTER TABLE server_invites
    ADD COLUMN IF NOT EXISTS is_directory_invite BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE server_invites
    DROP CONSTRAINT IF EXISTS chk_server_invites_creator_or_directory;

ALTER TABLE server_invites
    ADD CONSTRAINT chk_server_invites_creator_or_directory
        CHECK (is_directory_invite OR created_by IS NOT NULL) NOT VALID;

ALTER TABLE server_invites
    VALIDATE CONSTRAINT chk_server_invites_creator_or_directory;

CREATE TABLE IF NOT EXISTS server_directory_listings (
    server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    is_listed BOOLEAN NOT NULL DEFAULT FALSE,
    description VARCHAR(240) NOT NULL DEFAULT '',
    primary_language VARCHAR(16) NOT NULL DEFAULT 'en',
    tags TEXT[] NOT NULL DEFAULT '{}',
    keywords TEXT[] NOT NULL DEFAULT '{}',
    is_adults_only BOOLEAN NOT NULL DEFAULT FALSE,
    is_nsfw BOOLEAN NOT NULL DEFAULT FALSE,
    auto_nsfw BOOLEAN NOT NULL DEFAULT FALSE,
    effective_nsfw BOOLEAN GENERATED ALWAYS AS (is_nsfw OR auto_nsfw) STORED,
    search_document TSVECTOR NOT NULL DEFAULT ''::tsvector,
    listed_at TIMESTAMPTZ,
    delisted_at TIMESTAMPTZ,
    delisted_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_directory_tags_len CHECK (cardinality(tags) <= 5),
    CONSTRAINT chk_directory_keywords_len CHECK (cardinality(keywords) <= 4),
    CONSTRAINT chk_directory_listed_not_delisted CHECK (NOT (is_listed AND delisted_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_directory_search_document
    ON server_directory_listings USING GIN (search_document)
    WHERE is_listed AND delisted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_directory_tags
    ON server_directory_listings USING GIN (tags)
    WHERE is_listed AND delisted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_directory_listed_newest
    ON server_directory_listings (listed_at DESC, server_id DESC)
    WHERE is_listed AND delisted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_directory_listed_nsfw
    ON server_directory_listings (effective_nsfw, listed_at DESC, server_id DESC)
    WHERE is_listed AND delisted_at IS NULL;
