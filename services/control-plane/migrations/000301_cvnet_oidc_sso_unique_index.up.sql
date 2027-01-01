-- 000301_cvnet_oidc_sso_unique_index.up.sql
-- Builds the composite unique index on user_sso_identities outside a
-- transaction block so concurrent reads/writes are never blocked (see 000298).
-- 000302 promotes this index to the table's UNIQUE constraint and drops the
-- legacy (provider, provider_user_id) constraint.
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_user_sso_identities_provider_issuer_user_id
    ON user_sso_identities (provider, provider_issuer, provider_user_id);
