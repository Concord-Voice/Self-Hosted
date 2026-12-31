-- Separate transaction releases 000285's locks before validating constraints
-- against existing live tables (SHARE UPDATE EXCLUSIVE).
SET LOCAL lock_timeout = '5s';

ALTER TABLE users
    VALIDATE CONSTRAINT chk_users_email_non_empty;

ALTER TABLE local_recovery_tokens
    VALIDATE CONSTRAINT fk_local_recovery_tokens_user;
