-- Service admission invite ledger and service-scoped operator/owner/admin roles
-- (Concord-Voice/Self-Hosted#115, Option A).
--
-- Keeps service admission completely separate from community `server_invites` and
-- `redemption_codes`. FKs to existing live tables (`users`, `admin_users`) are
-- added NOT VALID under a short lock_timeout and validated in 000284 so table
-- locks remain brief.

SET LOCAL lock_timeout = '3s';

CREATE TABLE service_roles (
    user_id UUID PRIMARY KEY,
    role VARCHAR(32) NOT NULL
        CONSTRAINT service_roles_role_check
        CHECK (role IN ('owner', 'admin')),
    granted_via VARCHAR(32) NOT NULL
        CONSTRAINT service_roles_granted_via_check
        CHECK (granted_via IN ('cli', 'admin_user', 'owner_bootstrap', 'service_owner')),
    granted_by_user_id UUID,
    granted_by_admin_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT service_roles_provenance_check CHECK (
        (granted_via = 'admin_user' AND granted_by_admin_id IS NOT NULL AND granted_by_user_id IS NULL)
        OR (granted_via = 'service_owner' AND granted_by_user_id IS NOT NULL AND granted_by_admin_id IS NULL)
        OR (granted_via IN ('cli', 'owner_bootstrap') AND granted_by_user_id IS NULL AND granted_by_admin_id IS NULL)
    )
);

-- Plain CREATE UNIQUE INDEX: service_roles is new and empty.
CREATE UNIQUE INDEX idx_service_roles_single_owner
    ON service_roles ((TRUE))
    WHERE role = 'owner';

ALTER TABLE service_roles
    ADD CONSTRAINT service_roles_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID,
    ADD CONSTRAINT service_roles_granted_by_user_id_fkey
        FOREIGN KEY (granted_by_user_id) REFERENCES users(id) ON DELETE SET NULL NOT VALID,
    ADD CONSTRAINT service_roles_granted_by_admin_id_fkey
        FOREIGN KEY (granted_by_admin_id) REFERENCES admin_users(id) ON DELETE SET NULL NOT VALID;

CREATE TABLE service_invites (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    public_service_id UUID NOT NULL,
    invite_kind VARCHAR(32) NOT NULL
        CONSTRAINT service_invites_kind_check
        CHECK (invite_kind IN ('member', 'owner_bootstrap')),
    code_digest BYTEA NOT NULL UNIQUE
        CONSTRAINT service_invites_code_digest_check
        CHECK (octet_length(code_digest) = 32),
    -- Independent non-secret display handle (never derived from secret or digest).
    code_hint VARCHAR(16) NOT NULL,
    note VARCHAR(160),
    status VARCHAR(16) NOT NULL DEFAULT 'active'
        CONSTRAINT service_invites_status_check
        CHECK (status IN ('active', 'reserved', 'consumed', 'revoked')),
    expires_at TIMESTAMPTZ NOT NULL,

    -- Inline 1:1 reservation state (local pending registration or SSO ceremony).
    reservation_id UUID,
    reservation_kind VARCHAR(32)
        CONSTRAINT service_invites_reservation_kind_check
        CHECK (reservation_kind IS NULL OR reservation_kind IN ('local_pending', 'sso_ceremony')),
    reservation_owner_digest BYTEA
        CONSTRAINT service_invites_reservation_owner_digest_check
        CHECK (reservation_owner_digest IS NULL OR octet_length(reservation_owner_digest) = 32),
    reserved_at TIMESTAMPTZ,
    reservation_expires_at TIMESTAMPTZ,
    reservation_count INTEGER NOT NULL DEFAULT 0
        CONSTRAINT service_invites_reservation_count_check
        CHECK (reservation_count >= 0 AND reservation_count <= 10),

    -- Consumption provenance.
    consumed_at TIMESTAMPTZ,
    consumed_by_user_id UUID,
    consumed_via VARCHAR(32)
        CONSTRAINT service_invites_consumed_via_check
        CHECK (consumed_via IS NULL OR consumed_via IN ('local_register', 'sso_new_account', 'sso_existing_fallback')),

    -- Revocation provenance.
    revoked_at TIMESTAMPTZ,
    revoked_by_user_id UUID,
    revoked_by_admin_id UUID,
    revoked_via VARCHAR(16)
        CONSTRAINT service_invites_revoked_via_check
        CHECK (revoked_via IS NULL OR revoked_via IN ('cli', 'admin_user', 'service_role')),

    -- Issuance provenance.
    issued_by_user_id UUID,
    issued_by_admin_id UUID,
    issued_via VARCHAR(16) NOT NULL
        CONSTRAINT service_invites_issued_via_check
        CHECK (issued_via IN ('cli', 'admin_user', 'service_role')),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Only host-shell CLI may mint owner_bootstrap invites.
    CONSTRAINT service_invites_owner_bootstrap_cli_only
        CHECK (invite_kind <> 'owner_bootstrap' OR issued_via = 'cli'),

    -- Exact tuple shapes for each state machine status.
    CONSTRAINT service_invites_status_shape_check CHECK (
        (
            status = 'active'
            AND reservation_id IS NULL
            AND reservation_kind IS NULL
            AND reservation_owner_digest IS NULL
            AND reserved_at IS NULL
            AND reservation_expires_at IS NULL
            AND consumed_at IS NULL
            AND consumed_by_user_id IS NULL
            AND consumed_via IS NULL
            AND revoked_at IS NULL
            AND revoked_by_user_id IS NULL
            AND revoked_by_admin_id IS NULL
            AND revoked_via IS NULL
        )
        OR (
            status = 'reserved'
            AND reservation_id IS NOT NULL
            AND reservation_kind IS NOT NULL
            AND reservation_owner_digest IS NOT NULL
            AND reserved_at IS NOT NULL
            AND reservation_expires_at IS NOT NULL
            AND reservation_expires_at > reserved_at
            AND consumed_at IS NULL
            AND consumed_by_user_id IS NULL
            AND consumed_via IS NULL
            AND revoked_at IS NULL
            AND revoked_by_user_id IS NULL
            AND revoked_by_admin_id IS NULL
            AND revoked_via IS NULL
        )
        OR (
            status = 'consumed'
            AND reservation_id IS NULL
            AND reservation_kind IS NULL
            AND reservation_owner_digest IS NULL
            AND reserved_at IS NULL
            AND reservation_expires_at IS NULL
            AND consumed_at IS NOT NULL
            AND consumed_via IS NOT NULL
            AND revoked_at IS NULL
            AND revoked_by_user_id IS NULL
            AND revoked_by_admin_id IS NULL
            AND revoked_via IS NULL
        )
        OR (
            status = 'revoked'
            AND reservation_id IS NULL
            AND reservation_kind IS NULL
            AND reservation_owner_digest IS NULL
            AND reserved_at IS NULL
            AND reservation_expires_at IS NULL
            AND consumed_at IS NULL
            AND consumed_by_user_id IS NULL
            AND consumed_via IS NULL
            AND revoked_at IS NOT NULL
            AND revoked_via IS NOT NULL
        )
    )
);

-- Plain CREATE INDEX: service_invites is new and empty.
CREATE UNIQUE INDEX idx_service_invites_reservation_id
    ON service_invites (reservation_id)
    WHERE reservation_id IS NOT NULL;
CREATE INDEX idx_service_invites_reserved_expiry
    ON service_invites (reservation_expires_at)
    WHERE status = 'reserved';
CREATE INDEX idx_service_invites_owner_digest
    ON service_invites (reservation_owner_digest)
    WHERE status = 'reserved';
CREATE INDEX idx_service_invites_created_at
    ON service_invites (created_at DESC);
CREATE UNIQUE INDEX idx_service_invites_one_live_owner_bootstrap
    ON service_invites (public_service_id)
    WHERE invite_kind = 'owner_bootstrap' AND status IN ('active', 'reserved');

ALTER TABLE service_invites
    ADD CONSTRAINT service_invites_consumed_by_user_id_fkey
        FOREIGN KEY (consumed_by_user_id) REFERENCES users(id) ON DELETE SET NULL NOT VALID,
    ADD CONSTRAINT service_invites_revoked_by_user_id_fkey
        FOREIGN KEY (revoked_by_user_id) REFERENCES users(id) ON DELETE SET NULL NOT VALID,
    ADD CONSTRAINT service_invites_revoked_by_admin_id_fkey
        FOREIGN KEY (revoked_by_admin_id) REFERENCES admin_users(id) ON DELETE SET NULL NOT VALID,
    ADD CONSTRAINT service_invites_issued_by_user_id_fkey
        FOREIGN KEY (issued_by_user_id) REFERENCES users(id) ON DELETE SET NULL NOT VALID,
    ADD CONSTRAINT service_invites_issued_by_admin_id_fkey
        FOREIGN KEY (issued_by_admin_id) REFERENCES admin_users(id) ON DELETE SET NULL NOT VALID;

-- Immutability guard: block transitions out of terminal states and prevent
-- mutation of immutable provenance/binding fields.
CREATE OR REPLACE FUNCTION service_invites_terminal_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF OLD.status IN ('consumed', 'revoked') THEN
        RAISE EXCEPTION 'service_invites row % is terminal (%)', OLD.id, OLD.status
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.public_service_id IS DISTINCT FROM OLD.public_service_id
       OR NEW.invite_kind IS DISTINCT FROM OLD.invite_kind
       OR NEW.code_digest IS DISTINCT FROM OLD.code_digest
       OR NEW.issued_via IS DISTINCT FROM OLD.issued_via
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'immutable column changed on service_invites row %', OLD.id
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_service_invites_terminal_guard
    BEFORE UPDATE ON service_invites
    FOR EACH ROW
    EXECUTE FUNCTION service_invites_terminal_guard();
ALTER TABLE service_invites ENABLE ALWAYS TRIGGER trg_service_invites_terminal_guard;

-- 000229/000230 runtime-role hardening: service_invites is an append/transition
-- ledger — the runtime role may SELECT, INSERT, and UPDATE rows, never DELETE.
DO $$
DECLARE
    h text := left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    r text;
    p text;
BEGIN
    REVOKE ALL ON TABLE service_invites FROM PUBLIC;
    EXECUTE format('REVOKE DELETE, TRUNCATE, TRIGGER, REFERENCES ON TABLE service_invites FROM %I', 'concord_rt_' || h);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE service_invites TO %I', 'concord_rt_' || h);

    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h] LOOP
        FOREACH p IN ARRAY ARRAY['DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES'] LOOP
            IF has_table_privilege(r, 'service_invites', p) THEN
                RAISE EXCEPTION 'runtime role set holds forbidden privilege % on service_invites', p USING ERRCODE = '55000';
            END IF;
        END LOOP;
        IF NOT has_table_privilege(r, 'service_invites', 'SELECT')
           OR NOT has_table_privilege(r, 'service_invites', 'INSERT')
           OR NOT has_table_privilege(r, 'service_invites', 'UPDATE') THEN
            RAISE EXCEPTION 'runtime role set cannot use service_invites' USING ERRCODE = '55000';
        END IF;
    END LOOP;
END
$$;
