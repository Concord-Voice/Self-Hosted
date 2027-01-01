-- 000304_validate_cvnet_oidc_sso_constraints.up.sql
-- Validates chk_user_sso_identities_cvnet_issuer from 000302, promotes the
-- concurrently built index from 000303 to a UNIQUE constraint, and drops the
-- legacy (provider, provider_user_id) constraint.

ALTER TABLE user_sso_identities VALIDATE CONSTRAINT chk_user_sso_identities_cvnet_issuer;

ALTER TABLE user_sso_identities
    ADD CONSTRAINT user_sso_identities_provider_issuer_user_id_key
        UNIQUE USING INDEX idx_user_sso_identities_provider_issuer_user_id;

-- squawk-ignore ban-drop-constraint
ALTER TABLE user_sso_identities DROP CONSTRAINT IF EXISTS user_sso_identities_provider_provider_user_id_key;
