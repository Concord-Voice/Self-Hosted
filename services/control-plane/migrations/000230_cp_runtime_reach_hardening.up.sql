-- 000230: narrow what the control-plane runtime role can reach.
--
-- * No TEMPORARY: a temporary relation or type can shadow a name that an
--   owner-rights trigger resolves.
-- * No sequence UPDATE (setval would rewind the 000159 revision sequence) and
--   no TRIGGER, TRUNCATE or REFERENCES on any relation, default ACLs included.
-- * Every function in public runs with a pinned search_path.
-- * The operations metrics reader credential lasts one day; the control plane
--   renews it while the reader is enabled.
-- The runtime roles are the per-database names 000229 creates.
-- Every check fails closed with SQLSTATE 55000.

DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC, %I', current_database(), rt);
    EXECUTE format('REVOKE UPDATE ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, %I', rt);
    EXECUTE format('REVOKE TRIGGER, TRUNCATE, REFERENCES ON ALL TABLES IN SCHEMA public FROM PUBLIC, %I', rt);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public '
                   'REVOKE TRIGGER, TRUNCATE, REFERENCES ON TABLES FROM PUBLIC, %I', rt);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public '
                   'REVOKE UPDATE ON SEQUENCES FROM PUBLIC, %I', rt);
END
$$;

-- Pin search_path on every function in public that no extension owns.
DO $$
DECLARE
    f regprocedure;
BEGIN
    FOR f IN
        SELECT p.oid::regprocedure FROM pg_proc p
        WHERE p.pronamespace = 'public'::regnamespace
          AND p.prokind IN ('f', 'p')
          AND NOT EXISTS (SELECT 1 FROM pg_depend d
                          WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
          AND NOT (COALESCE(p.proconfig, '{}') @> ARRAY['search_path=pg_catalog, public, pg_temp'])
    LOOP
        EXECUTE format('ALTER ROUTINE %s SET search_path = pg_catalog, public, pg_temp', f);
    END LOOP;
END
$$;

-- Fail closed on anything the revokes above could not remove (a grant to a
-- role the runtime reaches, or a default ACL for another grantor's objects).
DO $$
DECLARE
    app oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    rt oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    adm oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)] LOOP
        IF has_database_privilege(r, current_database(), 'TEMPORARY') THEN
            RAISE EXCEPTION 'runtime role set can create temporary objects'
                USING ERRCODE = '55000';
        END IF;
        IF EXISTS (
            SELECT 1 FROM pg_class c
            WHERE c.relnamespace = 'public'::regnamespace
              AND ((c.relkind = 'S' AND has_sequence_privilege(r, c.oid, 'UPDATE'))
                OR (c.relkind IN ('r', 'p', 'v', 'm', 'f')
                    AND (has_table_privilege(r, c.oid, 'TRIGGER')
                      OR has_table_privilege(r, c.oid, 'TRUNCATE')
                      OR has_any_column_privilege(r, c.oid, 'REFERENCES'))))
        ) THEN
            RAISE EXCEPTION 'runtime role set holds sequence UPDATE, TRIGGER, TRUNCATE or REFERENCES'
                USING ERRCODE = '55000';
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_default_acl d, aclexplode(d.defaclacl) a
        WHERE a.grantee IN (0, app, rt, adm)
          AND (a.privilege_type IN ('TRIGGER', 'TRUNCATE', 'REFERENCES')
            OR (d.defaclobjtype = 'S' AND a.privilege_type = 'UPDATE'))
    ) THEN
        RAISE EXCEPTION 'a default ACL grants TRIGGER, TRUNCATE, REFERENCES or sequence UPDATE'
            USING ERRCODE = '55000';
    END IF;
END
$$;

-- The reader credential now expires one day after it is minted.
CREATE OR REPLACE FUNCTION public.concord_rt_ops_reader_enable()
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    reader text := 'concord_ops_metrics_reader_' || md5(current_database());
    secret text := left(encode(sha512(convert_to(
        gen_random_uuid()::text || gen_random_uuid()::text ||
        gen_random_uuid()::text || gen_random_uuid()::text, 'UTF8')), 'hex'), 96);
BEGIN
    BEGIN
        EXECUTE format('ALTER ROLE %I LOGIN PASSWORD %L VALID UNTIL %L',
                       reader, secret, (now() + interval '1 day')::text);
    EXCEPTION WHEN OTHERS THEN
        -- Never pass on SQLERRM: its context can carry the statement.
        RAISE EXCEPTION 'operations metrics reader activation refused'
            USING ERRCODE = '55000';
    END;
    RETURN secret;
END
$$;

-- Moves the reader's expiry to one day from now. It refuses a reader that
-- cannot log in, so a renewal never revives a disabled credential.
CREATE OR REPLACE FUNCTION public.concord_rt_ops_reader_renew()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    reader text := 'concord_ops_metrics_reader_' || md5(current_database());
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = reader AND rolcanlogin) THEN
        RAISE EXCEPTION 'operations metrics reader is not enabled'
            USING ERRCODE = '55000';
    END IF;
    EXECUTE format('ALTER ROLE %I VALID UNTIL %L', reader, (now() + interval '1 day')::text);
END
$$;

REVOKE ALL ON FUNCTION public.concord_rt_ops_reader_renew() FROM PUBLIC;
DO $$
BEGIN
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.concord_rt_ops_reader_renew() TO %I',
                   'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
END
$$;
