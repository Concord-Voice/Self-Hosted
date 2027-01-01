-- 000304_validate_cvnet_oidc_sso_constraints.down.sql
-- Restores the legacy UNIQUE (provider, provider_user_id) constraint and
-- detaches the issuer-scoped constraint so 000303 down can drop the index.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM user_sso_identities GROUP BY provider, provider_user_id HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'cannot roll back 000304 while issuer-scoped duplicate SSO identities exist'
            USING ERRCODE = '23505';
    END IF;
END
$$;

ALTER TABLE user_sso_identities
    ADD CONSTRAINT user_sso_identities_provider_provider_user_id_key
        UNIQUE (provider, provider_user_id);

ALTER TABLE user_sso_identities
    DROP CONSTRAINT IF EXISTS user_sso_identities_provider_issuer_user_id_key;

-- Recreate the standalone unique index expected at version 000303 so
-- reapplying 000304 succeeds without a missing-index error.
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_sso_identities_provider_issuer_user_id
    ON user_sso_identities (provider, provider_issuer, provider_user_id);
