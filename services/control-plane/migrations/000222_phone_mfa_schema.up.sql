-- #616 durable state for optional Twilio Verify phone MFA. All relations start empty.
CREATE TABLE phone_mfa_provider_generations (
 generation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 service_namespace TEXT NOT NULL,
 provider_service_sid TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'active',
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 activated_at TIMESTAMPTZ,
 retired_at TIMESTAMPTZ,
 CONSTRAINT phone_mfa_provider_generations_state_check CHECK (state IN ('active','draining','disabled','retired')),
 CONSTRAINT phone_mfa_provider_generations_dates_check CHECK (retired_at IS NULL OR retired_at >= created_at)
);
COMMENT ON TABLE phone_mfa_provider_generations IS 'Provider configuration generations fencing phone operations across replicas and rollouts.';
COMMENT ON COLUMN phone_mfa_provider_generations.service_namespace IS 'Stable deployment namespace used with destination digests; never a credential.';
COMMENT ON COLUMN phone_mfa_provider_generations.provider_service_sid IS 'Twilio Verify Service SID; credentials are never stored in the database.';
COMMENT ON COLUMN phone_mfa_provider_generations.state IS 'Whether this generation can admit new work or only drain existing work.';

CREATE TABLE user_mfa_phone_factors (
 factor_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 phone_ciphertext BYTEA NOT NULL,
 phone_nonce BYTEA NOT NULL,
 encryption_key_version INTEGER NOT NULL,
 destination_digest TEXT NOT NULL,
 factor_revision UUID NOT NULL DEFAULT gen_random_uuid(),
 enabled BOOLEAN NOT NULL DEFAULT FALSE,
 consent_version TEXT NOT NULL,
 consented_at TIMESTAMPTZ NOT NULL,
 selected_route TEXT NOT NULL,
 enabled_at TIMESTAMPTZ,
 disabled_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CONSTRAINT user_mfa_phone_factors_encryption_version_check CHECK (encryption_key_version > 0),
 CONSTRAINT user_mfa_phone_factors_route_check CHECK (selected_route IN ('text','whatsapp')),
 CONSTRAINT user_mfa_phone_factors_state_dates_check CHECK ((enabled = FALSE AND enabled_at IS NULL) OR (enabled = TRUE AND enabled_at IS NOT NULL))
);
COMMENT ON TABLE user_mfa_phone_factors IS 'Encrypted, verified phone factors. The application owns normalization, encryption and keyed lookup.';
COMMENT ON COLUMN user_mfa_phone_factors.phone_ciphertext IS 'Authenticated ciphertext of normalized E.164; never log or return it.';
COMMENT ON COLUMN user_mfa_phone_factors.phone_nonce IS 'Nonce paired with phone_ciphertext under encryption_key_version.';
COMMENT ON COLUMN user_mfa_phone_factors.destination_digest IS 'Keyed digest of normalized destination for equality and abuse controls.';
COMMENT ON COLUMN user_mfa_phone_factors.factor_revision IS 'Random incarnation identifier changed on replacement or re-enrollment.';
COMMENT ON COLUMN user_mfa_phone_factors.enabled IS 'True only after provider-approved enrollment commits under the users lock.';
CREATE UNIQUE INDEX user_mfa_phone_factors_user_active_key ON user_mfa_phone_factors (user_id);
CREATE INDEX user_mfa_phone_factors_destination_idx ON user_mfa_phone_factors (destination_digest);

CREATE TABLE phone_mfa_consent_events (
 consent_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id UUID REFERENCES users(id) ON DELETE SET NULL,
 factor_id UUID REFERENCES user_mfa_phone_factors(factor_id) ON DELETE SET NULL,
 destination_digest TEXT NOT NULL,
 action TEXT NOT NULL,
 route TEXT NOT NULL,
 consent_version TEXT NOT NULL,
 terms_url TEXT NOT NULL,
 privacy_url TEXT NOT NULL,
 captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 retained_until TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 retention_days INTEGER NOT NULL DEFAULT 30,
 CONSTRAINT phone_mfa_consent_events_action_check CHECK (action IN ('grant','withdraw')),
 CONSTRAINT phone_mfa_consent_events_route_check CHECK (route IN ('text','whatsapp')),
 CONSTRAINT phone_mfa_consent_events_retention_check CHECK (retained_until IS NULL OR retained_until >= captured_at),
 CONSTRAINT phone_mfa_consent_events_retention_days_check CHECK (retention_days BETWEEN 1 AND 3650)
);
COMMENT ON TABLE phone_mfa_consent_events IS 'Consent and withdrawal receipts without OTPs or plaintext phone numbers.';
COMMENT ON COLUMN phone_mfa_consent_events.retention_days IS
    'Retention period used to stamp retained_until when a grant loses its user or factor reference.';
COMMENT ON COLUMN phone_mfa_consent_events.destination_digest IS 'Keyed destination digest; routable number is intentionally absent.';
COMMENT ON COLUMN phone_mfa_consent_events.retained_until IS 'Operator-configured retention deadline for this pseudonymous receipt.';
CREATE INDEX phone_mfa_consent_events_user_idx ON phone_mfa_consent_events (user_id, captured_at DESC);
CREATE INDEX phone_mfa_consent_events_retention_idx ON phone_mfa_consent_events (retained_until) WHERE retained_until IS NOT NULL;

CREATE TABLE phone_mfa_destination_claims (
 service_namespace TEXT NOT NULL,
 destination_digest TEXT NOT NULL,
 owner_operation_id UUID,
 owner_generation UUID,
 claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 safe_reuse_after TIMESTAMPTZ NOT NULL,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 PRIMARY KEY (service_namespace, destination_digest),
 CONSTRAINT phone_mfa_destination_claims_digest_check CHECK (length(destination_digest) >= 32),
 CONSTRAINT phone_mfa_destination_claims_reuse_check CHECK (safe_reuse_after >= claimed_at)
);
COMMENT ON TABLE phone_mfa_destination_claims IS 'Cross-account destination fence for provider overlap and ambiguous outcomes.';
COMMENT ON COLUMN phone_mfa_destination_claims.owner_operation_id IS 'Opaque owner, deliberately not a foreign key so the fence survives account erasure.';
COMMENT ON COLUMN phone_mfa_destination_claims.safe_reuse_after IS 'Earliest safe reuse deadline after provider validity and transport ambiguity.';
CREATE INDEX phone_mfa_destination_claims_reuse_idx ON phone_mfa_destination_claims (safe_reuse_after);

CREATE TABLE phone_mfa_operations (
 operation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 purpose TEXT NOT NULL,
 challenge_jti TEXT,
 factor_id UUID REFERENCES user_mfa_phone_factors(factor_id) ON DELETE SET NULL,
 factor_revision UUID NOT NULL,
 destination_digest TEXT NOT NULL,
 provider_generation UUID NOT NULL REFERENCES phone_mfa_provider_generations(generation_id) ON DELETE RESTRICT,
 credential_epoch TEXT NOT NULL DEFAULT '',
 auth_session_id TEXT,
 state TEXT NOT NULL DEFAULT 'issuing',
 send_attempts INTEGER NOT NULL DEFAULT 0,
 check_attempts INTEGER NOT NULL DEFAULT 0,
 next_send_at TIMESTAMPTZ,
 expires_at TIMESTAMPTZ NOT NULL,
 quarantine_until TIMESTAMPTZ,
 consumed_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CONSTRAINT phone_mfa_operations_purpose_check CHECK (purpose IN ('enrollment','login','suspicious_refresh','mfa_upgrade','recovery_challenge')),
 CONSTRAINT phone_mfa_operations_state_check CHECK (state IN ('issuing','pending','send_unknown','approved','consumed','revoked','expired','canceled')),
 CONSTRAINT phone_mfa_operations_attempts_check CHECK (send_attempts BETWEEN 0 AND 3 AND check_attempts BETWEEN 0 AND 5),
 CONSTRAINT phone_mfa_operations_deadline_check CHECK (expires_at > created_at),
 CONSTRAINT phone_mfa_operations_quarantine_check CHECK (quarantine_until IS NULL OR quarantine_until >= created_at),
 CONSTRAINT phone_mfa_operations_consumed_check CHECK (state <> 'consumed' OR consumed_at IS NOT NULL),
 phone_ciphertext BYTEA,
 phone_nonce BYTEA,
 encryption_key_version INTEGER,
 consent_version TEXT,
 terms_url TEXT,
 privacy_url TEXT,
 send_nonce UUID NOT NULL DEFAULT gen_random_uuid(),
 dispatch_generation UUID NOT NULL DEFAULT gen_random_uuid(),
 dispatch_state TEXT NOT NULL DEFAULT 'idle',
 CONSTRAINT phone_mfa_operations_candidate_payload_check
        CHECK (
            (phone_ciphertext IS NULL AND phone_nonce IS NULL AND encryption_key_version IS NULL)
            OR (
                phone_ciphertext IS NOT NULL
                AND phone_nonce IS NOT NULL
                AND encryption_key_version IS NOT NULL
                AND encryption_key_version > 0
            )
        ),
 CONSTRAINT phone_mfa_operations_consent_snapshot_check
        CHECK (
            (consent_version IS NULL AND terms_url IS NULL AND privacy_url IS NULL)
            OR (
                consent_version IS NOT NULL
                AND terms_url IS NOT NULL
                AND privacy_url IS NOT NULL
            )
        ),
 CONSTRAINT phone_mfa_operations_dispatch_state_check
        CHECK (dispatch_state IN ('idle', 'in_flight', 'unknown', 'completed'))
);
COMMENT ON TABLE phone_mfa_operations IS 'Account- and purpose-bound local phone operations with budgets and provider-generation fencing.';
COMMENT ON COLUMN phone_mfa_operations.challenge_jti IS 'Signed challenge identity when answering an existing MFA or recovery challenge.';
COMMENT ON COLUMN phone_mfa_operations.factor_revision IS 'Expected phone-factor incarnation checked before every protected effect.';
COMMENT ON COLUMN phone_mfa_operations.state IS 'Provider responses grant no authority without a matching conditional local transition.';
COMMENT ON COLUMN phone_mfa_operations.quarantine_until IS 'Safety deadline after an unknown provider outcome.';
CREATE UNIQUE INDEX phone_mfa_operations_challenge_jti_key ON phone_mfa_operations (challenge_jti) WHERE challenge_jti IS NOT NULL;
CREATE INDEX phone_mfa_operations_user_idx ON phone_mfa_operations (user_id, created_at DESC);
CREATE INDEX phone_mfa_operations_expiry_idx ON phone_mfa_operations (expires_at) WHERE state IN ('issuing','pending','send_unknown','approved');

CREATE TABLE phone_mfa_challenges (
 challenge_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 operation_id UUID NOT NULL REFERENCES phone_mfa_operations(operation_id) ON DELETE CASCADE,
 provider_generation UUID NOT NULL REFERENCES phone_mfa_provider_generations(generation_id) ON DELETE RESTRICT,
 provider_verification_sid TEXT,
 route TEXT NOT NULL,
 provider_state TEXT NOT NULL DEFAULT 'pending',
 sent_at TIMESTAMPTZ,
 approved_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CONSTRAINT phone_mfa_challenges_route_check CHECK (route IN ('text','whatsapp')),
 CONSTRAINT phone_mfa_challenges_provider_state_check CHECK (provider_state IN ('pending','approved','canceled','max_attempts_reached','deleted','failed','expired')),
 CONSTRAINT phone_mfa_challenges_sid_check CHECK (provider_verification_sid IS NULL OR length(provider_verification_sid) BETWEEN 2 AND 128),
 CONSTRAINT phone_mfa_challenges_approval_check CHECK (provider_state <> 'approved' OR approved_at IS NOT NULL)
);
COMMENT ON TABLE phone_mfa_challenges IS 'Provider verification attempts pinned to one local operation and generation.';
COMMENT ON COLUMN phone_mfa_challenges.provider_verification_sid IS 'Opaque provider identifier; checks use only the server-pinned value.';
CREATE UNIQUE INDEX phone_mfa_challenges_operation_route_key ON phone_mfa_challenges (operation_id, route);
CREATE INDEX phone_mfa_challenges_sid_idx ON phone_mfa_challenges (provider_verification_sid) WHERE provider_verification_sid IS NOT NULL;

CREATE TABLE mfa_recovery_phone_proofs (
 recovery_jti TEXT PRIMARY KEY,
 user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 operation_id UUID REFERENCES phone_mfa_operations(operation_id) ON DELETE SET NULL,
 factor_id UUID REFERENCES user_mfa_phone_factors(factor_id) ON DELETE SET NULL,
 factor_revision UUID NOT NULL,
 credential_epoch TEXT NOT NULL DEFAULT '',
 required_inline_methods TEXT[] NOT NULL DEFAULT '{}',
 email_proved_at TIMESTAMPTZ,
 phone_proved_at TIMESTAMPTZ,
 consumed_at TIMESTAMPTZ,
 expires_at TIMESTAMPTZ NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CONSTRAINT mfa_recovery_phone_proofs_deadline_check CHECK (expires_at > created_at),
 CONSTRAINT mfa_recovery_phone_proofs_consumed_check CHECK (consumed_at IS NULL OR consumed_at >= created_at),
 CONSTRAINT mfa_recovery_phone_proofs_phone_order_check CHECK (phone_proved_at IS NULL OR email_proved_at IS NOT NULL),
 email_fingerprint TEXT,
 email_proof_id TEXT,
 proved_inline_methods TEXT[] NOT NULL DEFAULT '{}',
 inline_proved_at TIMESTAMPTZ,
 CONSTRAINT mfa_recovery_phone_proofs_email_anchor_check
        CHECK (
            email_proved_at IS NULL
            OR (email_fingerprint IS NOT NULL AND email_proof_id IS NOT NULL)
        ),
 CONSTRAINT mfa_recovery_phone_proofs_inline_subset_check
        CHECK (proved_inline_methods <@ required_inline_methods),
 CONSTRAINT mfa_recovery_phone_proofs_inline_time_check
        CHECK (
            (cardinality(proved_inline_methods) = 0 AND inline_proved_at IS NULL)
            OR (cardinality(proved_inline_methods) > 0 AND inline_proved_at IS NOT NULL)
        )
);
COMMENT ON TABLE mfa_recovery_phone_proofs IS 'Epoch- and factor-bound composite recovery proof requiring email and verified phone evidence.';
COMMENT ON COLUMN mfa_recovery_phone_proofs.recovery_jti IS 'Versioned recovery challenge identity; no OTP or recovery token is stored.';
COMMENT ON COLUMN mfa_recovery_phone_proofs.required_inline_methods IS 'Additional reserved TOTP/WebAuthn proof groups preserved by recovery policy.';
CREATE INDEX mfa_recovery_phone_proofs_user_idx ON mfa_recovery_phone_proofs (user_id, expires_at);
CREATE INDEX mfa_recovery_phone_proofs_expiry_idx ON mfa_recovery_phone_proofs (expires_at) WHERE consumed_at IS NULL;

COMMENT ON COLUMN phone_mfa_operations.phone_ciphertext IS
    'Encrypted candidate E.164 value for enrollment or replacement; never log or return.';
COMMENT ON COLUMN phone_mfa_operations.phone_nonce IS
    'Nonce paired with phone_ciphertext under encryption_key_version.';
COMMENT ON COLUMN phone_mfa_operations.encryption_key_version IS
    'MFA key version used for the candidate phone ciphertext.';
COMMENT ON COLUMN phone_mfa_operations.consent_version IS
    'Consent/disclosure revision accepted for this bounded operation.';
COMMENT ON COLUMN phone_mfa_operations.send_nonce IS
    'Stable per-operation nonce used to fence retries and late provider responses.';
COMMENT ON COLUMN phone_mfa_operations.dispatch_generation IS
    'Random in-flight dispatch generation that invalidates stale workers.';
COMMENT ON COLUMN phone_mfa_operations.dispatch_state IS
    'Local dispatch state used to serialize provider calls and preserve unknown outcomes.';
COMMENT ON COLUMN mfa_recovery_phone_proofs.email_fingerprint IS
    'Keyed fingerprint of the primary email bound when the email proof was accepted.';
COMMENT ON COLUMN mfa_recovery_phone_proofs.email_proof_id IS
    'Opaque single-use email-proof identity bound to this recovery JTI.';
COMMENT ON COLUMN mfa_recovery_phone_proofs.proved_inline_methods IS
    'Required inline factors already proven for this recovery transaction.';
COMMENT ON COLUMN mfa_recovery_phone_proofs.inline_proved_at IS
    'Database timestamp at which the recorded inline proof set became complete.';


-- #616: singleton deployment state for optional phone MFA.
CREATE TABLE phone_mfa_deployment_state (
    singleton           BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    generation_id       UUID REFERENCES phone_mfa_provider_generations(generation_id) ON DELETE SET NULL,
    config_fingerprint  TEXT NOT NULL,
    lookup_fingerprint  TEXT NOT NULL
);

COMMENT ON TABLE phone_mfa_deployment_state IS
    'One deployment-wide phone MFA state row binding active configuration to a provider generation.';
COMMENT ON COLUMN phone_mfa_deployment_state.singleton IS
    'Guard column. CHECK(singleton) and the primary key permit at most one state row.';
COMMENT ON COLUMN phone_mfa_deployment_state.generation_id IS
    'Serving provider generation, or NULL while phone MFA is disabled.';
COMMENT ON COLUMN phone_mfa_deployment_state.config_fingerprint IS
    'Opaque fingerprint of the non-secret provider configuration generation.';
COMMENT ON COLUMN phone_mfa_deployment_state.lookup_fingerprint IS
    'Opaque fingerprint of the destination-lookup key generation.';

CREATE FUNCTION phone_mfa_stamp_termination_retention()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.action = 'grant'
       AND NEW.retained_until IS NULL
       AND (
           (OLD.user_id IS NOT NULL AND NEW.user_id IS NULL)
           OR (OLD.factor_id IS NOT NULL AND NEW.factor_id IS NULL)
       )
    THEN
        NEW.retained_until := clock_timestamp()
            + (NEW.retention_days * INTERVAL '1 day');
    END IF;
    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION phone_mfa_stamp_termination_retention() IS
    'Stamps the configured retention deadline when a grant becomes pseudonymous after termination.';

CREATE TRIGGER phone_mfa_consent_termination_retention
    BEFORE UPDATE OF user_id, factor_id
    ON phone_mfa_consent_events
    FOR EACH ROW
    EXECUTE FUNCTION phone_mfa_stamp_termination_retention();

CREATE FUNCTION phone_mfa_clear_deleted_operation_claim()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    -- Use the claim PK plus both exact owner values; a replacement survives.
    UPDATE phone_mfa_destination_claims AS claim
    SET owner_operation_id = NULL,
        owner_generation = NULL,
        updated_at = clock_timestamp()
    FROM phone_mfa_provider_generations AS generation
    WHERE claim.service_namespace = generation.service_namespace
      AND claim.destination_digest = OLD.destination_digest
      AND claim.owner_operation_id = OLD.operation_id
      AND claim.owner_generation = OLD.provider_generation
      AND generation.generation_id = OLD.provider_generation;
    RETURN OLD;
END;
$$;

CREATE TRIGGER phone_mfa_clear_deleted_operation_claim
AFTER DELETE ON phone_mfa_operations
FOR EACH ROW EXECUTE FUNCTION phone_mfa_clear_deleted_operation_claim();
