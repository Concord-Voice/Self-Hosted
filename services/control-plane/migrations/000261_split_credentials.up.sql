-- 000261_split_credentials.up.sql
-- Storage for the split login credential of ADR-0051 (design:
-- docs/superpowers/specs/2026-12-24-split-credential-server-design.md,
-- section 2). Only server_identity is in use from the start.
--
-- users gets the protocol that selects the verifier, the credential descriptor
-- and the credential generation. All three are constant defaults, so the
-- ALTER rewrites no row. The two CHECKs stay NOT VALID: they hold for every
-- write from now on, and the defaults satisfy them on every older row, so a
-- scan under ACCESS EXCLUSIVE would find nothing.
--
-- The guard trigger makes a missed writer fail instead of locking its user
-- out. If any credential column changes and the old or the new row is split,
-- the new row must be split, one generation later, with another hash and
-- another descriptor. So a split account never returns to legacy, and a hash
-- never changes without the descriptor that its owner needs to sign in.
--
-- A second trigger covers sign-up. An older server knows no descriptor, so it
-- would turn a pending split sign-up into a legacy account that nobody can sign
-- in to. The insert fails instead, and the sign-up stays pending.
--
-- server_identity is one row that never changes: the id that credentials are
-- tied to, and the key for the made-up settings of unknown email addresses.
-- The key is no secret from a reader of this database, who sees the accounts
-- themselves.
--
-- credential_upgrade_tickets holds digests only. A row with a replay_marker is
-- consumed.
SET LOCAL lock_timeout = '3s';

-- Sign-up locks a pending registration and then inserts the user. Taking both
-- locks in that order here avoids a deadlock with it, and the wait for a slow
-- sign-up happens before users is blocked.
LOCK TABLE pending_registrations, users IN ACCESS EXCLUSIVE MODE;

ALTER TABLE users
    ADD COLUMN credential_protocol TEXT NOT NULL DEFAULT 'legacy',
    ADD COLUMN credential_descriptor TEXT,
    ADD COLUMN credential_generation BIGINT NOT NULL DEFAULT 0,
    ADD CONSTRAINT users_credential_protocol_check
        CHECK (credential_protocol IN ('legacy', 'split-auth-wrap-v1')) NOT VALID,
    ADD CONSTRAINT users_credential_shape CHECK (
        CASE credential_protocol
            WHEN 'legacy' THEN credential_descriptor IS NULL AND credential_generation = 0
            ELSE credential_descriptor IS NOT NULL
                 AND octet_length(credential_descriptor) BETWEEN 1 AND 256
                 AND credential_generation BETWEEN 1 AND 9007199254740991
        END) NOT VALID;

CREATE FUNCTION account_credential_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF (OLD.credential_protocol <> 'legacy' OR NEW.credential_protocol <> 'legacy')
       AND (NEW.password_hash, NEW.credential_protocol, NEW.credential_descriptor, NEW.credential_generation)
           IS DISTINCT FROM
           (OLD.password_hash, OLD.credential_protocol, OLD.credential_descriptor, OLD.credential_generation)
       AND (NEW.credential_protocol = 'legacy'
            OR NEW.credential_generation <> OLD.credential_generation + 1
            OR NEW.password_hash IS NOT DISTINCT FROM OLD.password_hash
            OR NEW.credential_descriptor IS NOT DISTINCT FROM OLD.credential_descriptor) THEN
        -- Fixed text: the message must carry no credential value.
        RAISE EXCEPTION 'account_credential_guard' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

-- The name sorts before accountguard_material, so a refused write stamps nothing.
CREATE TRIGGER account_credential_guard
    BEFORE UPDATE OF password_hash, credential_protocol, credential_descriptor, credential_generation
    ON users
    FOR EACH ROW EXECUTE FUNCTION account_credential_guard();

-- ALWAYS, so session_replication_role = replica cannot skip it (as in 000189).
ALTER TABLE users ENABLE ALWAYS TRIGGER account_credential_guard;

-- NULL is a sign-up from an app that predates the split credential.
ALTER TABLE pending_registrations
    ADD COLUMN credential_descriptor TEXT
        CONSTRAINT pending_registrations_credential_descriptor_check
        CHECK (octet_length(credential_descriptor) BETWEEN 1 AND 256);

CREATE FUNCTION account_credential_insert_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    -- lower(email) uses idx_pending_registrations_email_lower. The salted hash
    -- names the exact sign-up, so another account for the address may go in.
    IF NEW.credential_protocol = 'legacy' AND EXISTS (
        SELECT 1 FROM pending_registrations
         WHERE lower(email) = lower(NEW.email)
           AND password_hash = NEW.password_hash
           AND credential_descriptor IS NOT NULL) THEN
        RAISE EXCEPTION 'account_credential_guard' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER account_credential_insert_guard
    BEFORE INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION account_credential_insert_guard();
ALTER TABLE users ENABLE ALWAYS TRIGGER account_credential_insert_guard;

CREATE TABLE server_identity (
    singleton        BOOLEAN     PRIMARY KEY DEFAULT TRUE
                         CONSTRAINT server_identity_singleton_check CHECK (singleton),
    credential_realm UUID        NOT NULL,
    synthetic_key    BYTEA       NOT NULL
                         CONSTRAINT server_identity_synthetic_key_check
                         CHECK (octet_length(synthetic_key) = 32)
);

CREATE TABLE credential_upgrade_tickets (
    ticket_digest          BYTEA       PRIMARY KEY
                               CONSTRAINT credential_upgrade_tickets_digest_check
                               CHECK (octet_length(ticket_digest) = 32),
    user_id                UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- What must still match when the upgrade commits. NULL is a value here: no
    -- epoch yet, or MFA off.
    credential_epoch       TEXT,
    account_key_generation INTEGER     NOT NULL,
    mfa_enabled_at         TIMESTAMPTZ,
    expires_at             TIMESTAMPTZ NOT NULL,
    replay_marker          BYTEA
                               CONSTRAINT credential_upgrade_tickets_replay_marker_check
                               CHECK (octet_length(replay_marker) = 32)
);

-- Plain CREATE INDEX: the table is new and empty.
CREATE INDEX idx_credential_upgrade_tickets_user ON credential_upgrade_tickets (user_id);

-- 000229's default privileges give the runtime every right on a new table. The
-- server identity must never change, so only SELECT and INSERT stay.
DO $$
DECLARE
    h text := left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    r text;
    p text;
BEGIN
    REVOKE ALL ON TABLE server_identity FROM PUBLIC;
    EXECUTE format('REVOKE ALL ON TABLE server_identity FROM %I', 'concord_rt_' || h);
    EXECUTE format('GRANT SELECT, INSERT ON TABLE server_identity TO %I', 'concord_rt_' || h);

    -- Check by effective privilege, whatever its source (as in 000260).
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h, 'concord_admin_rt_' || h] LOOP
        FOREACH p IN ARRAY ARRAY['UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES'] LOOP
            IF has_table_privilege(r, 'server_identity', p) THEN
                RAISE EXCEPTION 'runtime role set can change server_identity' USING ERRCODE = '55000';
            END IF;
        END LOOP;
        IF has_any_column_privilege(r, 'server_identity', 'UPDATE') THEN
            RAISE EXCEPTION 'runtime role set can change server_identity' USING ERRCODE = '55000';
        END IF;
    END LOOP;
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h] LOOP
        IF NOT has_table_privilege(r, 'server_identity', 'SELECT')
           OR NOT has_table_privilege(r, 'server_identity', 'INSERT') THEN
            RAISE EXCEPTION 'runtime role set cannot use server_identity' USING ERRCODE = '55000';
        END IF;
    END LOOP;
END
$$;
