-- Nullable users.email, age acknowledgement timestamp, and operator-issued
-- local recovery token ledger (Concord-Voice/Self-Hosted#116).
--
-- Keeps existing users(email) UNIQUE constraint intact (PostgreSQL allows
-- multiple NULL values in a UNIQUE constraint). New CHECK and FK constraints
-- are added NOT VALID under a short lock_timeout and validated in 000286.

SET LOCAL lock_timeout = '3s';

-- Self-Hosted#116 intentionally allows NULL users.email for no-email accounts;
-- all control-plane readers were updated to handle NULL in the same PR.
-- squawk-ignore ban-drop-not-null
ALTER TABLE users ALTER COLUMN email DROP NOT NULL;

ALTER TABLE users
    ADD COLUMN age_acknowledged_at TIMESTAMPTZ,
    ADD CONSTRAINT chk_users_email_non_empty
        CHECK (email IS NULL OR length(btrim(email)) > 0) NOT VALID;

CREATE TABLE local_recovery_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE
        CONSTRAINT local_recovery_tokens_hash_len_check
        CHECK (octet_length(token_hash) = 32),
    credential_epoch TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CONSTRAINT local_recovery_tokens_expiry_check CHECK (expires_at > created_at)
);

-- Plain CREATE INDEX: local_recovery_tokens is new and empty.
CREATE INDEX idx_local_recovery_tokens_user_active
    ON local_recovery_tokens (user_id, expires_at)
    WHERE consumed_at IS NULL;

ALTER TABLE local_recovery_tokens
    ADD CONSTRAINT fk_local_recovery_tokens_user
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID;

-- 000229/000230 runtime-role hardening: local_recovery_tokens holds one-time
-- operator-issued recovery digests. The runtime role may SELECT, INSERT, and
-- UPDATE rows (to consume/revoke), never DELETE.
DO $$
DECLARE
    h text := left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    r text;
    p text;
BEGIN
    REVOKE ALL ON TABLE local_recovery_tokens FROM PUBLIC;
    EXECUTE format('REVOKE DELETE, TRUNCATE, TRIGGER, REFERENCES ON TABLE local_recovery_tokens FROM %I', 'concord_rt_' || h);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE local_recovery_tokens TO %I', 'concord_rt_' || h);

    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h] LOOP
        FOREACH p IN ARRAY ARRAY['DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES'] LOOP
            IF has_table_privilege(r, 'local_recovery_tokens', p) THEN
                RAISE EXCEPTION 'runtime role set holds forbidden privilege % on local_recovery_tokens', p USING ERRCODE = '55000';
            END IF;
        END LOOP;
        IF NOT has_table_privilege(r, 'local_recovery_tokens', 'SELECT')
           OR NOT has_table_privilege(r, 'local_recovery_tokens', 'INSERT')
           OR NOT has_table_privilege(r, 'local_recovery_tokens', 'UPDATE') THEN
            RAISE EXCEPTION 'runtime role set cannot use local_recovery_tokens' USING ERRCODE = '55000';
        END IF;
    END LOOP;
END
$$;
