-- Migration: phone_consent_evidence (up)
-- Purpose: complete the phone consent record (#615). A grant keeps the consented number, sealed with
-- the phone key and bound to its consent_id, and every event keeps the request's IP address, client
-- application and client version. A withdrawal names the grant it ends.
--
-- Every column is nullable, so rows from before this change stay valid and are not backfilled. The
-- columns are new, so no existing row can violate the CHECKs. They are NOT VALID, which already covers
-- every new and updated row, and no later migration needs to validate them.
SET LOCAL lock_timeout = '3s';

ALTER TABLE phone_mfa_consent_events
    ADD COLUMN phone_ciphertext BYTEA,
    ADD COLUMN phone_nonce BYTEA,
    ADD COLUMN encryption_key_version INTEGER,
    ADD COLUMN ip_address INET,
    ADD COLUMN client_application TEXT,
    ADD COLUMN client_version TEXT,
    ADD COLUMN grant_consent_id UUID,
    ADD CONSTRAINT phone_mfa_consent_events_phone_check CHECK (
        num_nulls(phone_ciphertext, phone_nonce, encryption_key_version) = 3
        OR (num_nulls(phone_ciphertext, phone_nonce, encryption_key_version) = 0
            AND encryption_key_version > 0 AND action = 'grant')
    ) NOT VALID,
    ADD CONSTRAINT phone_mfa_consent_events_application_check
        CHECK (client_application IN ('desktop', 'ios', 'android', 'web')) NOT VALID,
    ADD CONSTRAINT phone_mfa_consent_events_version_check
        CHECK (octet_length(client_version) BETWEEN 1 AND 32) NOT VALID,
    ADD CONSTRAINT phone_mfa_consent_events_grant_check
        CHECK (grant_consent_id IS NULL OR action = 'withdraw') NOT VALID;

COMMENT ON TABLE phone_mfa_consent_events IS
    'Consent and withdrawal records. A grant holds the number only in sealed form; no OTP is stored.';
COMMENT ON COLUMN phone_mfa_consent_events.destination_digest IS
    'Keyed destination digest for equality; the routable number is only in phone_ciphertext.';
COMMENT ON COLUMN phone_mfa_consent_events.retained_until IS
    'Operator-configured retention deadline for this record, sealed number included.';
COMMENT ON COLUMN phone_mfa_consent_events.phone_ciphertext IS
    'Consented E.164 number under the phone key, bound to consent_id; grants only.';
COMMENT ON COLUMN phone_mfa_consent_events.phone_nonce IS
    'Nonce paired with phone_ciphertext under encryption_key_version.';
COMMENT ON COLUMN phone_mfa_consent_events.encryption_key_version IS
    'MFA key version that sealed phone_ciphertext; mfa-rekey moves it forward.';
COMMENT ON COLUMN phone_mfa_consent_events.ip_address IS
    'Client address of the request, by the trusted-proxy setting; NULL when unknown.';
COMMENT ON COLUMN phone_mfa_consent_events.client_application IS
    'Client application as claimed by the request; evidence, never authority.';
COMMENT ON COLUMN phone_mfa_consent_events.client_version IS
    'Client version as claimed by the request; NULL when absent or malformed.';
COMMENT ON COLUMN phone_mfa_consent_events.grant_consent_id IS
    'Grant that this withdrawal ends. Not a foreign key, so purging the grant never touches this row.';
COMMENT ON FUNCTION phone_mfa_stamp_termination_retention() IS
    'Stamps the configured retention deadline when a grant loses its account or factor link.';
