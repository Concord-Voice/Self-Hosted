-- 000261_split_credentials.down.sql
-- Drops the split credential storage. Rollback refuses while an account or a
-- pending sign-up has a split credential: an older server would check its login
-- secret as a password, and nobody could sign in to it again.
--
-- Stop the control plane first: the down takes ACCESS EXCLUSIVE on users.
--
-- The down loses the server identity. No credential is tied to its realm, which
-- the check proves, and the next up makes a new one. The made-up settings of
-- unknown email addresses change with it, so whoever compares the answers from
-- before and after can tell them from real ones.
--
-- An expired sign-up also blocks the down, because the stopped control plane no
-- longer sweeps it. Delete the pending_registrations rows whose expires_at has
-- passed, then retry.
--
-- Recovery after a refused down: golang-migrate stamps the target version
-- (260) dirty before it runs this file, and the file rolls back whole, so the
-- schema is still at 261. Confirm that server_identity exists, then force 261,
-- never 260.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    s         TEXT := current_schema();
    has_split BOOLEAN;
BEGIN
    -- Lock before the check, so no split credential can commit in between. Same
    -- order as the up.
    EXECUTE format('LOCK TABLE %I.pending_registrations, %I.users IN ACCESS EXCLUSIVE MODE', s, s);
    IF EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_schema = s AND table_name = 'users' AND column_name = 'credential_protocol') THEN
        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.users WHERE credential_protocol <> %L)
                 OR EXISTS (SELECT 1 FROM %I.pending_registrations WHERE credential_descriptor IS NOT NULL)',
            s, 'legacy', s)
            INTO has_split;
        IF has_split THEN
            RAISE EXCEPTION 'cannot drop split credential storage while an account or a pending sign-up uses it'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    EXECUTE format('DROP TABLE IF EXISTS %I.credential_upgrade_tickets', s);
    EXECUTE format('DROP TABLE IF EXISTS %I.server_identity', s);
    EXECUTE format('DROP TRIGGER IF EXISTS account_credential_insert_guard ON %I.users', s);
    EXECUTE format('DROP FUNCTION IF EXISTS %I.account_credential_insert_guard()', s);
    EXECUTE format('ALTER TABLE %I.pending_registrations DROP COLUMN IF EXISTS credential_descriptor', s);
    EXECUTE format('DROP TRIGGER IF EXISTS account_credential_guard ON %I.users', s);
    EXECUTE format('DROP FUNCTION IF EXISTS %I.account_credential_guard()', s);
    -- The CHECKs name only these columns and go with them.
    EXECUTE format('ALTER TABLE %I.users
        DROP COLUMN IF EXISTS credential_generation,
        DROP COLUMN IF EXISTS credential_descriptor,
        DROP COLUMN IF EXISTS credential_protocol', s);
END
$$;
