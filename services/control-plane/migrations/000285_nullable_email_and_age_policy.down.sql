-- Fail-closed rollback for 000285: refuses to restore NOT NULL on users.email
-- if any account without an email address exists.
SET LOCAL lock_timeout = '3s';

LOCK TABLE users IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE email IS NULL) THEN
        RAISE EXCEPTION 'cannot rollback 000285 while users with NULL email exist'
            USING ERRCODE = '23502';
    END IF;
END
$$;

DROP TABLE IF EXISTS local_recovery_tokens;

ALTER TABLE users
    DROP CONSTRAINT IF EXISTS chk_users_email_non_empty,
    DROP COLUMN IF EXISTS age_acknowledged_at,
    ALTER COLUMN email SET NOT NULL;
