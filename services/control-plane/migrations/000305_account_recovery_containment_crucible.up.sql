-- 000305_account_recovery_containment_crucible.up.sql
-- Hardened containment gate, authentication crucible, remediation ledger,
-- durable anti-griefing attempt budgets, 48h session anomaly snapshots, and
-- append-only IOC evidence tables for Self-Hosted #937.
-- Does not alter users or phone_mfa_operations (reuses 'recovery_challenge').

SET LOCAL lock_timeout = '3s';

ALTER TABLE account_recovery_states
    ADD COLUMN containment_snapshot_id   UUID,
    ADD COLUMN containment_device_hash   BYTEA,
    ADD COLUMN containment_reason        VARCHAR(64),
    ADD COLUMN crucible_stage            VARCHAR(32) NOT NULL DEFAULT 'none',
    ADD COLUMN crucible_passed_at        TIMESTAMPTZ,
    ADD COLUMN crucible_channels_verified TEXT[]     NOT NULL DEFAULT '{}',
    ADD COLUMN crucible_required_channels TEXT[]     NOT NULL DEFAULT '{}',
    ADD COLUMN remediation_completed_at  TIMESTAMPTZ;

-- Added NOT VALID so no full-table scan runs under ACCESS EXCLUSIVE;
-- 000303 validates these constraints in a separate transaction.
ALTER TABLE account_recovery_states
    ADD CONSTRAINT account_recovery_states_containment_snapshot_fkey
        FOREIGN KEY (containment_snapshot_id)
        REFERENCES account_recovery_snapshots(id)
        ON DELETE SET NULL
        NOT VALID,
    ADD CONSTRAINT account_recovery_states_containment_device_hash_check
        CHECK (
            containment_device_hash IS NULL
            OR octet_length(containment_device_hash) = 32
        ) NOT VALID,
    ADD CONSTRAINT account_recovery_states_crucible_stage_check
        CHECK (
            crucible_stage IN (
                'none',
                'pending_channels',
                'channels_verified',
                'pending_remediation',
                'completed'
            )
        ) NOT VALID,
    ADD CONSTRAINT account_recovery_states_crucible_passed_check
        CHECK (
            crucible_stage NOT IN ('channels_verified', 'pending_remediation', 'completed')
            OR crucible_passed_at IS NOT NULL
        ) NOT VALID;

-- account_recovery_states holds only accounts with recovery state; partial index
-- for in_recovery lockdown checks is built under the 3s lock_timeout.
-- squawk-ignore require-concurrent-index-creation
CREATE INDEX idx_account_recovery_states_in_recovery
    ON account_recovery_states (user_id)
    WHERE state = 'in_recovery';

CREATE TABLE recovery_portal_sessions (
    id                     UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash             BYTEA       NOT NULL UNIQUE,
    user_id                UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    snapshot_id            UUID        NOT NULL REFERENCES account_recovery_snapshots(id) ON DELETE CASCADE,
    device_credential_hash BYTEA       NOT NULL,
    credential_epoch       TEXT        NOT NULL DEFAULT '',
    purpose                VARCHAR(32) NOT NULL,
    crucible_verified_at   TIMESTAMPTZ,
    password_remediated_at TIMESTAMPTZ,
    origin_ip              INET,
    user_agent             TEXT,
    last_seen_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at             TIMESTAMPTZ,
    expires_at             TIMESTAMPTZ NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT recovery_portal_sessions_token_hash_len_check
        CHECK (octet_length(token_hash) = 32),
    CONSTRAINT recovery_portal_sessions_device_hash_len_check
        CHECK (octet_length(device_credential_hash) = 32),
    CONSTRAINT recovery_portal_sessions_credential_epoch_check
        CHECK (credential_epoch = '' OR credential_epoch ~ '^[0-9a-f]{32}$'),
    CONSTRAINT recovery_portal_sessions_purpose_check
        CHECK (purpose IN ('containment', 'crucible', 'remediation')),
    CONSTRAINT recovery_portal_sessions_user_agent_len_check
        CHECK (user_agent IS NULL OR octet_length(user_agent) <= 512),
    CONSTRAINT recovery_portal_sessions_deadline_check
        CHECK (expires_at > created_at)
);

CREATE INDEX idx_recovery_portal_sessions_user_active
    ON recovery_portal_sessions (user_id, expires_at DESC)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_recovery_portal_sessions_expires_at
    ON recovery_portal_sessions (expires_at);

CREATE TABLE account_recovery_crucible_challenges (
    id                 UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    portal_session_id  UUID        NOT NULL REFERENCES recovery_portal_sessions(id) ON DELETE CASCADE,
    snapshot_id        UUID        NOT NULL REFERENCES account_recovery_snapshots(id) ON DELETE CASCADE,
    channel            VARCHAR(32) NOT NULL,
    destination_digest TEXT,
    code_hash          BYTEA,
    send_count         INTEGER     NOT NULL DEFAULT 0,
    failed_attempts    INTEGER     NOT NULL DEFAULT 0,
    verified_at        TIMESTAMPTZ,
    consumed_at        TIMESTAMPTZ,
    expires_at         TIMESTAMPTZ NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT account_recovery_crucible_challenges_channel_check
        CHECK (
            channel IN (
                'primary_email',
                'backup_email',
                'phone',
                'totp',
                'webauthn',
                'backup_code',
                'old_password'
            )
        ),
    CONSTRAINT account_recovery_crucible_challenges_code_hash_len_check
        CHECK (code_hash IS NULL OR octet_length(code_hash) = 32),
    CONSTRAINT account_recovery_crucible_challenges_attempts_check
        CHECK (send_count BETWEEN 0 AND 3 AND failed_attempts BETWEEN 0 AND 5),
    CONSTRAINT account_recovery_crucible_challenges_deadline_check
        CHECK (expires_at > created_at)
);

CREATE INDEX idx_account_recovery_crucible_challenges_session
    ON account_recovery_crucible_challenges (portal_session_id, channel, created_at DESC);

CREATE INDEX idx_account_recovery_crucible_challenges_expires_at
    ON account_recovery_crucible_challenges (expires_at);

CREATE TABLE account_recovery_attempt_budgets (
    identifier_hmac   BYTEA       NOT NULL,
    device_credential BYTEA       NOT NULL,
    scope             VARCHAR(32) NOT NULL,
    attempts          INTEGER     NOT NULL DEFAULT 0,
    max_attempts      INTEGER     NOT NULL,
    locked_until      TIMESTAMPTZ,
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    window_expires_at TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (identifier_hmac, device_credential, scope),
    CONSTRAINT account_recovery_attempt_budgets_identifier_len_check
        CHECK (octet_length(identifier_hmac) = 32),
    CONSTRAINT account_recovery_attempt_budgets_device_len_check
        CHECK (octet_length(device_credential) = 32),
    CONSTRAINT account_recovery_attempt_budgets_scope_check
        CHECK (scope IN ('containment', 'crucible')),
    CONSTRAINT account_recovery_attempt_budgets_attempts_check
        CHECK (attempts >= 0 AND max_attempts > 0),
    CONSTRAINT account_recovery_attempt_budgets_window_check
        CHECK (window_expires_at > window_started_at)
);

CREATE INDEX idx_account_recovery_attempt_budgets_expires_at
    ON account_recovery_attempt_budgets (window_expires_at);

CREATE TABLE account_recovery_session_anomalies (
    id                      UUID    PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id             UUID    NOT NULL REFERENCES account_recovery_snapshots(id) ON DELETE CASCADE,
    user_id                 UUID    NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id              UUID,
    family_id               UUID,
    device_name             TEXT,
    user_agent              TEXT,
    ip_prefix               TEXT,
    device_fingerprint_hmac BYTEA,
    session_created_at      TIMESTAMPTZ,
    last_used_at            TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    used_new_credentials    BOOLEAN NOT NULL DEFAULT FALSE,
    is_suspicious           BOOLEAN NOT NULL DEFAULT FALSE,
    CONSTRAINT account_recovery_session_anomalies_fp_len_check
        CHECK (device_fingerprint_hmac IS NULL OR octet_length(device_fingerprint_hmac) = 32)
);

CREATE INDEX idx_account_recovery_session_anomalies_snapshot
    ON account_recovery_session_anomalies (snapshot_id);

CREATE TABLE account_recovery_iocs (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    snapshot_id       UUID        REFERENCES account_recovery_snapshots(id) ON DELETE SET NULL,
    evidence_ref      UUID        NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    kind              VARCHAR(32) NOT NULL,
    value_digest      BYTEA       NOT NULL,
    metadata_redacted JSONB       NOT NULL DEFAULT '{}'::jsonb,
    observed_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reported_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at        TIMESTAMPTZ NOT NULL,
    CONSTRAINT account_recovery_iocs_kind_check
        CHECK (
            kind IN (
                'email_change',
                'backup_email',
                'phone',
                'mfa_factor',
                'session',
                'sso_identity'
            )
        ),
    CONSTRAINT account_recovery_iocs_value_digest_len_check
        CHECK (octet_length(value_digest) = 32),
    CONSTRAINT account_recovery_iocs_metadata_object_check
        CHECK (jsonb_typeof(metadata_redacted) = 'object'),
    CONSTRAINT account_recovery_iocs_deadline_check
        CHECK (expires_at > reported_at)
);

CREATE INDEX idx_account_recovery_iocs_user_reported
    ON account_recovery_iocs (user_id, reported_at DESC);

CREATE INDEX idx_account_recovery_iocs_expires_at
    ON account_recovery_iocs (expires_at);

CREATE TABLE account_recovery_remediations (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    snapshot_id       UUID        NOT NULL REFERENCES account_recovery_snapshots(id) ON DELETE CASCADE,
    portal_session_id UUID        REFERENCES recovery_portal_sessions(id) ON DELETE SET NULL,
    action            VARCHAR(48) NOT NULL,
    completed_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT account_recovery_remediations_action_check
        CHECK (
            action IN (
                'restore_primary_email',
                'restore_backup_email',
                'restore_phone',
                'change_password',
                'rewrap_e2ee_key',
                'reset_e2ee_key',
                'add_mfa_factor',
                'update_mfa_factor',
                'remove_mfa_factor',
                'revoke_sessions',
                'revoke_sso_identities',
                'enter_post_recovery'
            )
        )
);

CREATE INDEX idx_account_recovery_remediations_user_completed
    ON account_recovery_remediations (user_id, completed_at DESC);

-- Runtime-role grants matching 000296_runtime_table_grants.up.sql.
-- account_recovery_iocs and account_recovery_remediations are append-only.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format($q$GRANT SELECT, INSERT, UPDATE, DELETE ON
        recovery_portal_sessions,
        account_recovery_crucible_challenges,
        account_recovery_attempt_budgets,
        account_recovery_session_anomalies
    TO %I$q$, rt);
    EXECUTE format($q$GRANT SELECT, INSERT ON
        account_recovery_iocs,
        account_recovery_remediations
    TO %I$q$, rt);
    EXECUTE format($q$REVOKE UPDATE, DELETE ON
        account_recovery_iocs,
        account_recovery_remediations
    FROM %I$q$, rt);
END
$$;
