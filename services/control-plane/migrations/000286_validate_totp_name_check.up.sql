-- Validate the authenticator_name CHECK constraint added NOT VALID in 000285.
-- Runs in a separate transaction (SHARE UPDATE EXCLUSIVE).

SET LOCAL lock_timeout = '5s';

ALTER TABLE user_mfa_totp
    VALIDATE CONSTRAINT user_mfa_totp_authenticator_name_check;
