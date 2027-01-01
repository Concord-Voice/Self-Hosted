-- Guarded down migration for 000300_cvnet_oidc_sso.
-- Refuses to drop issuer tables or provider_issuer while any CVNet SSO row,
-- registered OIDC client, or OIDC signing key exists.

LOCK TABLE cvnet_oidc_clients, cvnet_oidc_signing_keys, user_sso_identities IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM cvnet_oidc_clients) THEN
        RAISE EXCEPTION 'cannot roll back 000300 while cvnet_oidc_clients contains rows'
            USING ERRCODE = '23001';
    END IF;
    IF EXISTS (SELECT 1 FROM cvnet_oidc_signing_keys) THEN
        RAISE EXCEPTION 'cannot roll back 000300 while cvnet_oidc_signing_keys contains rows'
            USING ERRCODE = '23001';
    END IF;
    IF EXISTS (SELECT 1 FROM user_sso_identities WHERE provider = 'cvnet' OR provider_issuer <> '') THEN
        RAISE EXCEPTION 'cannot roll back 000300 while user_sso_identities contains issuer-scoped rows'
            USING ERRCODE = '23001';
    END IF;
END
$$;

-- Restore 000189 trigger without provider_issuer.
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
    BEFORE INSERT OR UPDATE OF id, user_id, provider, provider_user_id, material_version ON user_sso_identities
    FOR EACH ROW EXECUTE FUNCTION accountguard_material_user_sso_identities();

ALTER TABLE user_sso_identities ENABLE ALWAYS TRIGGER accountguard_material;

ALTER TABLE user_sso_identities
    DROP CONSTRAINT IF EXISTS chk_user_sso_identities_cvnet_issuer;

ALTER TABLE user_sso_identities
    DROP COLUMN IF EXISTS provider_issuer;

DROP TABLE IF EXISTS cvnet_oidc_signing_keys;
DROP TRIGGER IF EXISTS trg_cvnet_oidc_clients_immutable_identity ON cvnet_oidc_clients;
DROP TABLE IF EXISTS cvnet_oidc_clients;
DROP FUNCTION IF EXISTS prevent_cvnet_oidc_client_identity_mutation();
