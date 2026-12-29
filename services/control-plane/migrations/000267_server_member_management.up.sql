-- One aggregate per current membership. Neither private last_seen data nor
-- retained messages provide a reliable backfill for these observations.
-- Avoid a redundant unique index on the hot server_members table. Writers
-- lock the current membership and readers match joined_at exactly so evidence
-- from an earlier membership cannot be returned or authorize a removal.
CREATE TABLE server_member_activity (
    server_id UUID NOT NULL,
    user_id UUID NOT NULL,
    joined_at TIMESTAMPTZ NOT NULL,
    last_visible_online_at TIMESTAMPTZ,
    last_server_activity_at TIMESTAMPTZ,
    PRIMARY KEY (server_id, user_id),
    FOREIGN KEY (server_id, user_id) REFERENCES server_members (server_id, user_id) ON DELETE CASCADE
);

-- A missing row is unavailable. A writer must establish a fresh interval.
CREATE TABLE member_activity_coverage (
    basis TEXT PRIMARY KEY CHECK (basis IN ('visible_online', 'server_activity')),
    observed_since TIMESTAMPTZ NOT NULL,
    fresh_until TIMESTAMPTZ NOT NULL CHECK (fresh_until >= observed_since),
    generation BIGINT NOT NULL DEFAULT 0 CHECK (generation >= 0)
);

CREATE TABLE member_prune_previews (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    actor_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    basis TEXT NOT NULL CHECK (basis IN ('visible_online', 'server_activity')),
    period TEXT NOT NULL CHECK (period IN ('7d','15d','30d','60d','90d','6mo','1y')),
    cutoff TIMESTAMPTZ NOT NULL,
    generation BIGINT NOT NULL CHECK (generation >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > created_at),
    confirmed_at TIMESTAMPTZ,
    selection JSONB,
    CHECK ((confirmed_at IS NULL) = (selection IS NULL)),
    CHECK (selection IS NULL OR (jsonb_typeof(selection) = 'array' AND jsonb_array_length(selection) BETWEEN 1 AND 25))
);

CREATE INDEX member_prune_expiry_idx ON member_prune_previews (expires_at) WHERE confirmed_at IS NULL;
CREATE INDEX member_prune_receipt_idx ON member_prune_previews (confirmed_at) WHERE confirmed_at IS NOT NULL;
CREATE INDEX member_prune_server_idx ON member_prune_previews (server_id);
CREATE INDEX member_prune_actor_idx ON member_prune_previews (actor_id);

-- Receipts must survive a kick. Account erasure still clears the target.
CREATE TABLE member_prune_targets (
    preview_id UUID NOT NULL REFERENCES member_prune_previews(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    joined_at TIMESTAMPTZ NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    outcome TEXT CHECK (outcome IN ('removed','delivery_pending','skipped','failed','unconfirmed')),
    PRIMARY KEY (preview_id, user_id)
);

CREATE INDEX member_prune_targets_user_id_idx ON member_prune_targets (user_id);
