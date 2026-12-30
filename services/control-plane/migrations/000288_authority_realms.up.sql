-- 000288_authority_realms.up.sql
-- The account authority realms that must not be used again (design:
-- docs/superpowers/specs/2026-12-24-split-credential-server-design.md,
-- section 2). The first authority setup takes the server's credential realm,
-- unless that id existed before this migration. A later one must not: it has other root keys, and apps would read the old
-- realm with new keys as an attack. This table tells the two apart, so a row
-- is never changed or removed.
SET LOCAL lock_timeout = '3s';

CREATE TABLE authority_realms (
    realm_id UUID PRIMARY KEY
);

-- The server id, if it exists already, counts as used: this database cannot
-- tell whether an authority has used it. An upgrade from before 000261 has none
-- yet; the control plane adds the configured authority's realm on its next
-- start, before it stores the server id. Other realms were random, so no setup
-- can take them again.
INSERT INTO authority_realms (realm_id)
SELECT credential_realm FROM server_identity;

-- Default grants of 000229 give the runtime role set all four rights; only
-- SELECT and INSERT stay.
DO $$
DECLARE
    h text := left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    r text;
    p text;
BEGIN
    REVOKE ALL ON TABLE authority_realms FROM PUBLIC;
    EXECUTE format('REVOKE ALL ON TABLE authority_realms FROM %I', 'concord_rt_' || h);
    EXECUTE format('GRANT SELECT, INSERT ON TABLE authority_realms TO %I', 'concord_rt_' || h);

    -- Check by effective privilege, whatever its source (as in 000260).
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h, 'concord_admin_rt_' || h] LOOP
        FOREACH p IN ARRAY ARRAY['UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES'] LOOP
            IF has_table_privilege(r, 'authority_realms', p) THEN
                RAISE EXCEPTION 'runtime role set can change authority_realms' USING ERRCODE = '55000';
            END IF;
        END LOOP;
        IF has_any_column_privilege(r, 'authority_realms', 'UPDATE') THEN
            RAISE EXCEPTION 'runtime role set can change authority_realms' USING ERRCODE = '55000';
        END IF;
    END LOOP;
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h] LOOP
        IF NOT has_table_privilege(r, 'authority_realms', 'SELECT')
           OR NOT has_table_privilege(r, 'authority_realms', 'INSERT') THEN
            RAISE EXCEPTION 'runtime role set cannot use authority_realms' USING ERRCODE = '55000';
        END IF;
    END LOOP;
END
$$;
