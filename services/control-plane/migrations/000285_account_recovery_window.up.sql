-- 000285_account_recovery_window.up.sql
-- Account recovery window state, credential snapshots, secondary-factor
-- account-change challenges, single-use SSO reauth proofs, and widened
-- phone MFA operation purpose CHECK for secondary MFA checks.
-- Does not alter the users table.

SET LOCAL lock_timeout = '3s';

CREATE TABLE account_recovery_states (
    user_id               UUID        PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    state                 VARCHAR(32) NOT NULL DEFAULT 'none',
    eligible_opened_at    TIMESTAMPTZ,
    eligible_expires_at   TIMESTAMPTZ,
    recovery_started_at   TIMESTAMPTZ,
    recovery_completed_at TIMESTAMPTZ,
    post_recovery_until   TIMESTAMPTZ,
    last_trigger_kind     VARCHAR(32),
    active_snapshot_id    UUID,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT account_recovery_states_state_check
        CHECK (state IN ('none', 'recovery_eligible', 'in_recovery', 'post_recovery')),
    CONSTRAINT account_recovery_states_eligible_window_check
        CHECK (
            state <> 'recovery_eligible'
            OR (
                eligible_opened_at IS NOT NULL
                AND eligible_expires_at IS NOT NULL
                AND eligible_expires_at > eligible_opened_at
            )
        ),
    CONSTRAINT account_recovery_states_in_recovery_check
        CHECK (state <> 'in_recovery' OR recovery_started_at IS NOT NULL),
    CONSTRAINT account_recovery_states_post_recovery_check
        CHECK (state <> 'post_recovery' OR post_recovery_until IS NOT NULL),
    CONSTRAINT account_recovery_states_last_trigger_kind_check
        CHECK (
            last_trigger_kind IS NULL
            OR last_trigger_kind IN (
                'email_change',
                'password_change',
                'forgot_password_change',
                'forgot_password_reset'
            )
        )
);

CREATE INDEX idx_account_recovery_states_eligible_exp
    ON account_recovery_states (eligible_expires_at)
    WHERE state = 'recovery_eligible';

CREATE INDEX idx_account_recovery_states_post_until
    ON account_recovery_states (post_recovery_until)
    WHERE state = 'post_recovery';

CREATE TABLE account_recovery_snapshots (
    id                            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                       UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    trigger_kind                  VARCHAR(32)  NOT NULL,
    old_username                  VARCHAR(50)  NOT NULL,
    new_username                  VARCHAR(50)  NOT NULL,
    old_primary_email             VARCHAR(255) NOT NULL,
    new_primary_email             VARCHAR(255) NOT NULL,
    old_primary_email_norm        VARCHAR(255) NOT NULL,
    new_primary_email_norm        VARCHAR(255) NOT NULL,
    old_password_hash             TEXT         NOT NULL,
    new_password_hash             TEXT         NOT NULL,
    backup_emails_snapshot        JSONB        NOT NULL DEFAULT '[]'::jsonb,
    mfa_methods_snapshot          TEXT[]       NOT NULL DEFAULT '{}',
    totp_secret_enc               BYTEA,
    totp_secret_nonce             BYTEA,
    totp_key_version              INTEGER,
    totp_last_used_step           BIGINT,
    backup_codes_hash             TEXT[]       NOT NULL DEFAULT '{}',
    backup_codes_used             BOOLEAN[]    NOT NULL DEFAULT '{}',
    webauthn_credentials_snapshot JSONB        NOT NULL DEFAULT '[]'::jsonb,
    phone_factor_id               UUID,
    phone_factor_revision         UUID,
    phone_ciphertext              BYTEA,
    phone_nonce                   BYTEA,
    phone_encryption_key_version  INTEGER,
    phone_destination_digest      TEXT,
    phone_selected_route          TEXT,
    sso_identities_snapshot       JSONB        NOT NULL DEFAULT '[]'::jsonb,
    expires_at                    TIMESTAMPTZ  NOT NULL,
    consumed_at                   TIMESTAMPTZ,
    created_at                    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT account_recovery_snapshots_trigger_kind_check
        CHECK (
            trigger_kind IN (
                'email_change',
                'password_change',
                'forgot_password_change',
                'forgot_password_reset'
            )
        ),
    CONSTRAINT account_recovery_snapshots_backup_emails_array_check
        CHECK (jsonb_typeof(backup_emails_snapshot) = 'array'),
    CONSTRAINT account_recovery_snapshots_webauthn_array_check
        CHECK (jsonb_typeof(webauthn_credentials_snapshot) = 'array'),
    CONSTRAINT account_recovery_snapshots_sso_array_check
        CHECK (jsonb_typeof(sso_identities_snapshot) = 'array'),
    CONSTRAINT account_recovery_snapshots_totp_tuple_check
        CHECK (
            (
                totp_secret_enc IS NULL
                AND totp_secret_nonce IS NULL
                AND totp_key_version IS NULL
                AND totp_last_used_step IS NULL
            )
            OR (
                totp_secret_enc IS NOT NULL
                AND totp_secret_nonce IS NOT NULL
                AND totp_key_version IS NOT NULL
                AND totp_key_version > 0
            )
        ),
    CONSTRAINT account_recovery_snapshots_phone_tuple_check
        CHECK (
            (
                phone_factor_id IS NULL
                AND phone_factor_revision IS NULL
                AND phone_ciphertext IS NULL
                AND phone_nonce IS NULL
                AND phone_encryption_key_version IS NULL
                AND phone_destination_digest IS NULL
                AND phone_selected_route IS NULL
            )
            OR (
                phone_factor_id IS NOT NULL
                AND phone_factor_revision IS NOT NULL
                AND phone_ciphertext IS NOT NULL
                AND phone_nonce IS NOT NULL
                AND phone_encryption_key_version IS NOT NULL
                AND phone_encryption_key_version > 0
                AND phone_destination_digest IS NOT NULL
                AND phone_selected_route IS NOT NULL
                AND phone_selected_route IN ('text', 'whatsapp')
            )
        ),
    CONSTRAINT account_recovery_snapshots_deadline_check
        CHECK (expires_at > created_at)
);

CREATE INDEX idx_account_recovery_snapshots_user_expires
    ON account_recovery_snapshots (user_id, expires_at DESC);

CREATE INDEX idx_account_recovery_snapshots_old_email_exp
    ON account_recovery_snapshots (old_primary_email_norm, expires_at)
    WHERE consumed_at IS NULL;

CREATE INDEX idx_account_recovery_snapshots_expires_at
    ON account_recovery_snapshots (expires_at);

ALTER TABLE account_recovery_states
    ADD CONSTRAINT account_recovery_states_active_snapshot_fkey
    FOREIGN KEY (active_snapshot_id)
    REFERENCES account_recovery_snapshots(id)
    ON DELETE SET NULL;

CREATE TABLE account_change_challenges (
    id                        UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                   UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action_kind               VARCHAR(32)  NOT NULL,
    credential_epoch          TEXT         NOT NULL DEFAULT '',
    login_family_id           UUID         NOT NULL,
    target_email_norm         VARCHAR(255),
    primary_method            VARCHAR(32),
    allowed_secondary_methods TEXT[]       NOT NULL DEFAULT '{}',
    code_hash                 BYTEA,
    delivery_channel          VARCHAR(32),
    delivery_target_id        UUID,
    send_count                INTEGER      NOT NULL DEFAULT 0,
    failed_attempts           INTEGER      NOT NULL DEFAULT 0,
    primary_verified_at       TIMESTAMPTZ,
    consumed_at               TIMESTAMPTZ,
    expires_at                TIMESTAMPTZ  NOT NULL,
    created_at                TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT account_change_challenges_action_kind_check
        CHECK (
            action_kind IN (
                'email_change_secondary',
                'password_change_secondary',
                'password_forgot_email',
                'password_forgot_secondary'
            )
        ),
    CONSTRAINT account_change_challenges_credential_epoch_check
        CHECK (credential_epoch = '' OR credential_epoch ~ '^[0-9a-f]{32}$'),
    CONSTRAINT account_change_challenges_code_hash_len_check
        CHECK (code_hash IS NULL OR octet_length(code_hash) = 32),
    CONSTRAINT account_change_challenges_delivery_channel_check
        CHECK (
            delivery_channel IS NULL
            OR delivery_channel IN ('primary_email', 'backup_email', 'phone')
        ),
    CONSTRAINT account_change_challenges_attempts_check
        CHECK (send_count BETWEEN 0 AND 3 AND failed_attempts BETWEEN 0 AND 5),
    CONSTRAINT account_change_challenges_deadline_check
        CHECK (expires_at > created_at)
);

CREATE INDEX idx_account_change_challenges_user_action_exp
    ON account_change_challenges (user_id, action_kind, expires_at)
    WHERE consumed_at IS NULL;

CREATE INDEX idx_account_change_challenges_expires_at
    ON account_change_challenges (expires_at);

CREATE TABLE sso_reauth_proofs (
    token_hash       BYTEA       PRIMARY KEY,
    user_id          UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider         VARCHAR(32) NOT NULL,
    purpose          VARCHAR(64) NOT NULL,
    credential_epoch TEXT        NOT NULL DEFAULT '',
    login_family_id  UUID        NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT sso_reauth_proofs_token_hash_len_check
        CHECK (octet_length(token_hash) = 32),
    CONSTRAINT sso_reauth_proofs_provider_check
        CHECK (provider IN ('google', 'apple')),
    CONSTRAINT sso_reauth_proofs_purpose_check
        CHECK (purpose IN ('account.email_change', 'account.password_change')),
    CONSTRAINT sso_reauth_proofs_credential_epoch_check
        CHECK (credential_epoch = '' OR credential_epoch ~ '^[0-9a-f]{32}$'),
    CONSTRAINT sso_reauth_proofs_deadline_check
        CHECK (expires_at > created_at)
);

CREATE INDEX idx_sso_reauth_proofs_user_expires
    ON sso_reauth_proofs (user_id, expires_at);

CREATE INDEX idx_sso_reauth_proofs_expires_at
    ON sso_reauth_proofs (expires_at);

-- Widen phone_mfa_operations_purpose_check without scanning under ACCESS EXCLUSIVE;
-- 000286 validates the constraint in a separate transaction.
ALTER TABLE phone_mfa_operations
    ADD CONSTRAINT phone_mfa_operations_purpose_check_v2
        CHECK (
            purpose IN (
                'enrollment',
                'login',
                'suspicious_refresh',
                'mfa_upgrade',
                'recovery_challenge',
                'secondary_mfa'
            )
        ) NOT VALID;

ALTER TABLE phone_mfa_operations
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT phone_mfa_operations_purpose_check;

ALTER TABLE phone_mfa_operations
-- squawk-ignore renaming-object
    RENAME CONSTRAINT phone_mfa_operations_purpose_check_v2
        TO phone_mfa_operations_purpose_check;
