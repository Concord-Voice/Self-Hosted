-- Custom vanity invite links (Mach 2+ / selfhost entitlement) with
-- 30-day downgrade grace, 24h per-server cooldown, and 7-day anti-hijack holdbacks.
SET LOCAL lock_timeout = '3s';

CREATE TABLE server_vanity_invites (
    server_id        UUID        PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    slug             VARCHAR(32) NULL,
    use_count        BIGINT      NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    created_by       UUID        NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    grace_expires_at TIMESTAMPTZ NULL,
    cooldown_until   TIMESTAMPTZ NULL,
    CONSTRAINT server_vanity_invites_slug_format CHECK (
        slug IS NULL OR (
            char_length(slug) BETWEEN 3 AND 32
            AND slug ~ '^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])$'
            AND slug !~ '--'
        )
    ),
    CONSTRAINT server_vanity_invites_cleared_invariants CHECK (
        slug IS NOT NULL OR (use_count = 0 AND grace_expires_at IS NULL)
    )
);

-- Hot lookup and global uniqueness for active or in-grace vanity slugs.
CREATE UNIQUE INDEX idx_server_vanity_invites_slug
    ON server_vanity_invites (slug)
    WHERE slug IS NOT NULL;

-- Supports bounded sweeps of past-grace rows.
CREATE INDEX idx_server_vanity_invites_grace_expires
    ON server_vanity_invites (grace_expires_at)
    WHERE slug IS NOT NULL AND grace_expires_at IS NOT NULL;

CREATE TABLE server_vanity_invite_holdbacks (
    slug               VARCHAR(32) PRIMARY KEY,
    previous_server_id UUID        NULL REFERENCES servers(id) ON DELETE SET NULL,
    held_until         TIMESTAMPTZ NOT NULL,
    reason             VARCHAR(32) NOT NULL CHECK (reason IN ('deleted', 'changed', 'server_deleted')),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT server_vanity_invite_holdbacks_slug_format CHECK (
        char_length(slug) BETWEEN 3 AND 32
        AND slug ~ '^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])$'
        AND slug !~ '--'
    )
);

CREATE INDEX idx_server_vanity_invite_holdbacks_held_until
    ON server_vanity_invite_holdbacks (held_until);

-- Automatically places an active or in-grace vanity slug into a 7-day holdback
-- whenever its owning server is deleted (covers DeleteServer and account erasure).
CREATE OR REPLACE FUNCTION record_deleted_server_vanity_holdback()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    PERFORM 1
    FROM public.server_vanity_invites svi
    WHERE svi.server_id = OLD.id
    FOR UPDATE;

    INSERT INTO public.server_vanity_invite_holdbacks (slug, previous_server_id, held_until, reason, created_at)
    SELECT svi.slug, NULL, NOW() + INTERVAL '7 days', 'server_deleted', NOW()
    FROM public.server_vanity_invites svi
    WHERE svi.server_id = OLD.id
      AND svi.slug IS NOT NULL
      AND (svi.grace_expires_at IS NULL OR svi.grace_expires_at > NOW())
    ON CONFLICT (slug) DO UPDATE SET
        previous_server_id = NULL,
        held_until         = GREATEST(public.server_vanity_invite_holdbacks.held_until, EXCLUDED.held_until),
        reason             = 'server_deleted',
        created_at         = NOW();
    RETURN OLD;
END;
$$;

CREATE TRIGGER trg_servers_record_vanity_holdback
    BEFORE DELETE ON servers
    FOR EACH ROW
    EXECUTE FUNCTION record_deleted_server_vanity_holdback();
