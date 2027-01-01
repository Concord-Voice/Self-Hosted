-- CVNet OIDC identity provider tables and provider_issuer binding on
-- user_sso_identities (Concord-Voice/Self-Hosted#117).
--
-- Adds:
--   1. cvnet_oidc_clients — registered self-hosted relying services (no DCR).
--   2. cvnet_oidc_signing_keys — ES384 (ECDSA P-384) signing keys encrypted at
--      rest with a dedicated AES-256-GCM keyring (single active key index).
--   3. user_sso_identities.provider_issuer — binds local SSO links to
--      (provider, provider_issuer, provider_user_id) and updates the 000189
--      accountguard trigger so issuer changes reset credential maturity.
--   4. Runtime-role hardening matching 000229/000230/000285 (no DELETE/TRUNCATE).

SET LOCAL lock_timeout = '3s';

CREATE TABLE cvnet_oidc_clients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id TEXT NOT NULL UNIQUE
        CONSTRAINT chk_cvnet_oidc_clients_client_id_len
        CHECK (length(btrim(client_id)) BETWEEN 8 AND 128),
    public_service_id UUID NOT NULL UNIQUE,
    display_name TEXT NOT NULL
        CONSTRAINT chk_cvnet_oidc_clients_display_name_len
        CHECK (length(btrim(display_name)) BETWEEN 1 AND 80),
    service_origin TEXT NOT NULL
        CONSTRAINT chk_cvnet_oidc_clients_service_origin_len
        CHECK (length(btrim(service_origin)) BETWEEN 1 AND 255),
    redirect_policy TEXT NOT NULL DEFAULT 'loopback_only'
        CONSTRAINT chk_cvnet_oidc_clients_redirect_policy
        CHECK (redirect_policy IN ('loopback_only', 'explicit')),
    allowed_redirect_uris TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    pairwise_sector_salt BYTEA NOT NULL
        CONSTRAINT chk_cvnet_oidc_clients_sector_salt_len
        CHECK (octet_length(pairwise_sector_salt) = 32),
    allow_email_claim BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active'
        CONSTRAINT chk_cvnet_oidc_clients_status
        CHECK (status IN ('active', 'suspended', 'revoked')),
    revoked_at TIMESTAMPTZ,
    revoked_reason TEXT,
    created_by TEXT NOT NULL
        CONSTRAINT chk_cvnet_oidc_clients_created_by_non_empty
        CHECK (length(btrim(created_by)) > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_cvnet_oidc_clients_revoked_consistency
        CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE FUNCTION prevent_cvnet_oidc_client_identity_mutation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.client_id IS DISTINCT FROM OLD.client_id
       OR NEW.public_service_id IS DISTINCT FROM OLD.public_service_id
       OR NEW.pairwise_sector_salt IS DISTINCT FROM OLD.pairwise_sector_salt THEN
        RAISE EXCEPTION 'cvnet_oidc_clients identity fields (client_id, public_service_id, pairwise_sector_salt) are immutable'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_cvnet_oidc_clients_immutable_identity
    BEFORE UPDATE ON cvnet_oidc_clients
    FOR EACH ROW EXECUTE FUNCTION prevent_cvnet_oidc_client_identity_mutation();

CREATE TABLE cvnet_oidc_signing_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kid TEXT NOT NULL UNIQUE
        CONSTRAINT chk_cvnet_oidc_signing_keys_kid_len
        CHECK (length(btrim(kid)) BETWEEN 8 AND 128),
    alg TEXT NOT NULL DEFAULT 'ES384'
        CONSTRAINT chk_cvnet_oidc_signing_keys_alg
        CHECK (alg = 'ES384'),
    public_jwk JSONB NOT NULL,
    private_key_enc BYTEA NOT NULL
        CONSTRAINT chk_cvnet_oidc_signing_keys_priv_non_empty
        CHECK (octet_length(private_key_enc) > 0),
    private_key_nonce BYTEA NOT NULL
        CONSTRAINT chk_cvnet_oidc_signing_keys_nonce_len
        CHECK (octet_length(private_key_nonce) = 12),
    kek_version INT NOT NULL
        CONSTRAINT chk_cvnet_oidc_signing_keys_kek_version
        CHECK (kek_version >= 1 AND kek_version <= 32767),
    status TEXT NOT NULL
        CONSTRAINT chk_cvnet_oidc_signing_keys_status
        CHECK (status IN ('staged', 'active', 'verify_only', 'revoked')),
    activated_at TIMESTAMPTZ,
    retired_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Plain CREATE UNIQUE INDEX: cvnet_oidc_signing_keys is new and empty.
CREATE UNIQUE INDEX idx_cvnet_oidc_signing_keys_single_active
    ON cvnet_oidc_signing_keys ((status))
    WHERE status = 'active';

-- Add provider_issuer to user_sso_identities so CVNet SSO links are scoped by
-- (provider, verified_issuer, pairwise_sub). Legacy Google/Apple rows stay ''.
-- squawk-ignore adding-field-with-default
ALTER TABLE user_sso_identities ADD COLUMN IF NOT EXISTS provider_issuer TEXT NOT NULL DEFAULT '';

ALTER TABLE user_sso_identities
    ADD CONSTRAINT chk_user_sso_identities_cvnet_issuer
        CHECK (provider <> 'cvnet' OR length(btrim(provider_issuer)) > 0) NOT VALID;

-- Update the 000189 accountguard trigger so mutating provider_issuer moves
-- material_version and re-stamps maturity just like provider/provider_user_id.
CREATE OR REPLACE FUNCTION accountguard_material_user_sso_identities() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.material_version := nextval(format('%I.accountguard_material_version_seq', TG_TABLE_SCHEMA)::regclass);
        RETURN NEW;
    END IF;

    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.provider IS DISTINCT FROM OLD.provider
       OR NEW.provider_issuer IS DISTINCT FROM OLD.provider_issuer
       OR NEW.provider_user_id IS DISTINCT FROM OLD.provider_user_id THEN
        NEW.material_version := nextval(format('%I.accountguard_material_version_seq', TG_TABLE_SCHEMA)::regclass);
        IF NEW.matures_at IS NOT DISTINCT FROM OLD.matures_at THEN
            NEW.matures_at := accountguard_maturity_stamp();
        END IF;
        IF NEW.enrolled_at IS NOT DISTINCT FROM OLD.enrolled_at THEN
            NEW.enrolled_at := now();
            IF NEW.enrol_class IS NOT DISTINCT FROM OLD.enrol_class THEN
                NEW.enrol_class := NULL;
            END IF;
        END IF;
    ELSE
        NEW.material_version := OLD.material_version;
    END IF;

    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS accountguard_material ON user_sso_identities;

CREATE TRIGGER accountguard_material
    BEFORE INSERT OR UPDATE OF id, user_id, provider, provider_issuer, provider_user_id, material_version ON user_sso_identities
    FOR EACH ROW EXECUTE FUNCTION accountguard_material_user_sso_identities();

ALTER TABLE user_sso_identities ENABLE ALWAYS TRIGGER accountguard_material;

-- 000229/000230 runtime-role hardening: revocations use status = 'revoked', so
-- runtime roles may SELECT, INSERT, and UPDATE, never DELETE/TRUNCATE.
DO $$
DECLARE
    h text := left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    tbl text;
    r text;
    p text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['cvnet_oidc_clients', 'cvnet_oidc_signing_keys'] LOOP
        EXECUTE format('REVOKE ALL ON TABLE %I FROM PUBLIC', tbl);
        EXECUTE format('REVOKE DELETE, TRUNCATE, TRIGGER, REFERENCES ON TABLE %I FROM %I', tbl, 'concord_rt_' || h);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE %I TO %I', tbl, 'concord_rt_' || h);

        FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h] LOOP
            FOREACH p IN ARRAY ARRAY['DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES'] LOOP
                IF has_table_privilege(r, tbl, p) THEN
                    RAISE EXCEPTION 'runtime role set holds forbidden privilege % on %', p, tbl USING ERRCODE = '55000';
                END IF;
            END LOOP;
            IF NOT has_table_privilege(r, tbl, 'SELECT')
               OR NOT has_table_privilege(r, tbl, 'INSERT')
               OR NOT has_table_privilege(r, tbl, 'UPDATE') THEN
                RAISE EXCEPTION 'runtime role set cannot use %', tbl USING ERRCODE = '55000';
            END IF;
        END LOOP;
    END LOOP;
END
$$;
