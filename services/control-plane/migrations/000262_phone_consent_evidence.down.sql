-- Migration: phone_consent_evidence (down)
-- Guarded: refuses while any row holds consent evidence, because dropping the columns would destroy
-- a record that must outlive the account. Once a consent is recorded, recover by rolling forward.
--
-- The lock comes BEFORE the check, so a row that commits while this file waits is seen. After a
-- refusal golang-migrate records the version below as dirty while the schema is still at this one:
-- confirm that phone_mfa_consent_events.phone_ciphertext exists, then force THIS migration's number,
-- never the one below.
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    LOCK TABLE phone_mfa_consent_events IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (
        SELECT 1 FROM phone_mfa_consent_events
        WHERE num_nonnulls(phone_ciphertext, phone_nonce, encryption_key_version, ip_address,
            client_application, client_version, grant_consent_id) > 0
    ) THEN
        RAISE EXCEPTION 'cannot roll back phone consent evidence while a record holds it'
            USING ERRCODE = 'restrict_violation';
    END IF;
END
$$;

ALTER TABLE phone_mfa_consent_events
    DROP CONSTRAINT phone_mfa_consent_events_grant_check,
    DROP CONSTRAINT phone_mfa_consent_events_version_check,
    DROP CONSTRAINT phone_mfa_consent_events_application_check,
    DROP CONSTRAINT phone_mfa_consent_events_phone_check,
    DROP COLUMN grant_consent_id,
    DROP COLUMN client_version,
    DROP COLUMN client_application,
    DROP COLUMN ip_address,
    DROP COLUMN encryption_key_version,
    DROP COLUMN phone_nonce,
    DROP COLUMN phone_ciphertext;

COMMENT ON TABLE phone_mfa_consent_events IS 'Consent and withdrawal receipts without OTPs or plaintext phone numbers.';
COMMENT ON COLUMN phone_mfa_consent_events.destination_digest IS 'Keyed destination digest; routable number is intentionally absent.';
COMMENT ON COLUMN phone_mfa_consent_events.retained_until IS 'Operator-configured retention deadline for this pseudonymous receipt.';
COMMENT ON FUNCTION phone_mfa_stamp_termination_retention() IS
    'Stamps the configured retention deadline when a grant becomes pseudonymous after termination.';
