-- Migration: add_totp_name_and_last_used (down)
-- Unguarded by design: loses the names users chose and the last-used times, never credential
-- material. Stop the control plane first, because its queries name both columns.
--
-- After a failed down golang-migrate records the version below as dirty while the schema is still at
-- this one: confirm that user_mfa_totp.authenticator_name exists, then force THIS migration's number.
SET LOCAL lock_timeout = '3s';

ALTER TABLE user_mfa_totp
    DROP CONSTRAINT user_mfa_totp_authenticator_name_check,
    DROP COLUMN last_used_at,
    DROP COLUMN authenticator_name;
