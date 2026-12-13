-- #616 guarded rollback of the consolidated optional phone-MFA schema.
DO $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('concord.phone_mfa_schema_rollback', 0));
    LOCK TABLE
        phone_mfa_deployment_state, mfa_recovery_phone_proofs,
        phone_mfa_challenges, phone_mfa_operations,
        phone_mfa_destination_claims, phone_mfa_consent_events,
        user_mfa_phone_factors, phone_mfa_provider_generations
    IN ACCESS EXCLUSIVE MODE;

    IF EXISTS (SELECT 1 FROM user_mfa_phone_factors)
       OR EXISTS (SELECT 1 FROM phone_mfa_operations
                  WHERE state IN ('issuing','pending','send_unknown','approved'))
       OR EXISTS (SELECT 1 FROM phone_mfa_challenges
                  WHERE provider_state IN ('pending','approved'))
       OR EXISTS (SELECT 1 FROM mfa_recovery_phone_proofs
                  WHERE consumed_at IS NULL)
       OR EXISTS (SELECT 1 FROM phone_mfa_consent_events)
       OR EXISTS (SELECT 1 FROM phone_mfa_destination_claims
                  WHERE owner_operation_id IS NOT NULL
                     OR safe_reuse_after > clock_timestamp())
       OR EXISTS (SELECT 1 FROM phone_mfa_provider_generations
                  WHERE state IN ('active','draining'))
       OR EXISTS (SELECT 1 FROM phone_mfa_deployment_state
                  WHERE generation_id IS NOT NULL)
    THEN
        RAISE EXCEPTION
            'cannot roll back consolidated phone MFA while live authority, receipts, factors, or quarantine remain'
            USING ERRCODE = 'restrict_violation';
    END IF;
END
$$;

DROP TRIGGER IF EXISTS phone_mfa_clear_deleted_operation_claim ON phone_mfa_operations;
DROP FUNCTION IF EXISTS phone_mfa_clear_deleted_operation_claim();
DROP TRIGGER IF EXISTS phone_mfa_consent_termination_retention ON phone_mfa_consent_events;
DROP FUNCTION IF EXISTS phone_mfa_stamp_termination_retention();
DROP TABLE IF EXISTS phone_mfa_deployment_state;
DROP TABLE IF EXISTS mfa_recovery_phone_proofs;
DROP TABLE IF EXISTS phone_mfa_challenges;
DROP TABLE IF EXISTS phone_mfa_operations;
DROP TABLE IF EXISTS phone_mfa_destination_claims;
DROP TABLE IF EXISTS phone_mfa_consent_events;
DROP TABLE IF EXISTS user_mfa_phone_factors;
DROP TABLE IF EXISTS phone_mfa_provider_generations;
