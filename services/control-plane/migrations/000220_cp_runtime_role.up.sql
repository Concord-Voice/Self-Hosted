-- 000220: control-plane runtime roles.
--
-- concord_rt is a NOLOGIN group that holds every runtime grant: table
-- read/write, no DDL, no object ownership. concord_app is the login identity
-- and a member of it. The role that runs migrations stays the owner of every
-- object. This file never sets LOGIN or a password, and a re-run never
-- changes concord_app's LOGIN, password or VALID UNTIL: the deploy tooling
-- sets those. Every check below fails closed with SQLSTATE 55000.

-- Roles. Create once; on a re-run re-pin only the attributes that are never
-- legitimate on these roles.
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['concord_rt', 'concord_app'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            BEGIN
                EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
                               'NOREPLICATION NOBYPASSRLS PASSWORD NULL', r);
            EXCEPTION WHEN duplicate_object THEN
                NULL; -- another database on this cluster created it first
            END;
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r
                   AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
            EXECUTE format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
        END IF;
    END LOOP;
    -- The group never logs in.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'concord_rt' AND rolcanlogin) THEN
        ALTER ROLE concord_rt NOLOGIN;
    END IF;
END
$$;

-- Memberships. The audit path (SET LOCAL ROLE concord_admin_rt) works through
-- the chain concord_app -> concord_rt -> concord_admin_rt, by SET only.
GRANT concord_rt TO concord_app WITH INHERIT TRUE, SET TRUE;
GRANT concord_admin_rt TO concord_rt WITH INHERIT FALSE, SET TRUE;

-- Membership and reach checks. The three roles may be members of nothing but
-- the two edges above, each granted once and without ADMIN OPTION, so
-- concord_app reaches exactly {concord_app, concord_rt, concord_admin_rt}
-- (predefined roles count as any other role).
DO $$
DECLARE
    app oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_app');
    rt oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_rt');
    adm oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_admin_rt');
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_auth_members
        WHERE member IN (app, rt, adm)
          AND NOT ((member = app AND roleid = rt AND inherit_option AND set_option AND NOT admin_option)
                OR (member = rt AND roleid = adm AND NOT inherit_option AND set_option AND NOT admin_option))
    ) OR (SELECT count(*) FROM pg_auth_members WHERE member = app) <> 1
      OR (SELECT count(*) FROM pg_auth_members WHERE member = rt) <> 1 THEN
        RAISE EXCEPTION 'runtime role memberships or reach are not the expected set'
            USING ERRCODE = '55000';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_roles
        WHERE oid IN (app, rt, adm)
          AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
    ) OR EXISTS (SELECT 1 FROM pg_database WHERE datdba IN (app, rt, adm))
      OR EXISTS (SELECT 1 FROM pg_class WHERE relowner IN (app, rt, adm))
      OR EXISTS (SELECT 1 FROM pg_proc WHERE proowner IN (app, rt, adm))
      OR EXISTS (SELECT 1 FROM pg_namespace WHERE nspowner IN (app, rt, adm))
      OR EXISTS (SELECT 1 FROM pg_type WHERE typowner IN (app, rt, adm)) THEN
        RAISE EXCEPTION 'runtime role set holds an elevated attribute or owns an object'
            USING ERRCODE = '55000';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_class c, aclexplode(c.relacl) a
        WHERE a.grantee IN (app, rt, adm) AND a.is_grantable
        UNION ALL
        SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a
        WHERE a.grantee IN (app, rt, adm) AND a.is_grantable
        UNION ALL
        SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a
        WHERE a.grantee IN (app, rt, adm) AND a.is_grantable
        UNION ALL
        SELECT 1 FROM pg_database d, aclexplode(d.datacl) a
        WHERE a.grantee IN (app, rt, adm) AND a.is_grantable
    ) THEN
        RAISE EXCEPTION 'runtime role set holds a grant option'
            USING ERRCODE = '55000';
    END IF;
END
$$;

-- No role but the owner creates objects in public.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Grants. 000221 removes TEMPORARY again.
DO $$
BEGIN
    EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO concord_rt', current_database());
END
$$;
GRANT USAGE ON SCHEMA public TO concord_rt;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO concord_rt;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO concord_rt;
-- Objects later migrations create get the same grants, so they need no
-- grant lines of their own.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO concord_rt;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO concord_rt;

-- Carve-outs (the complete list). A writer that lowers the recorded version
-- would make the owner replay up-files; the audit log is append-only through
-- SET LOCAL ROLE concord_admin_rt (000077).
REVOKE INSERT, UPDATE, DELETE ON schema_migrations FROM concord_rt;
REVOKE INSERT, UPDATE, DELETE ON admin_audit_log FROM concord_rt;

-- Check the carve-outs by effective privilege, whatever its source (direct,
-- PUBLIC or a predefined role).
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['concord_app', 'concord_rt', 'concord_admin_rt'] LOOP
        IF has_any_column_privilege(r, 'public.schema_migrations', 'INSERT')
           OR has_any_column_privilege(r, 'public.schema_migrations', 'UPDATE')
           OR has_table_privilege(r, 'public.schema_migrations', 'DELETE')
           OR has_table_privilege(r, 'public.schema_migrations', 'TRUNCATE')
           OR has_any_column_privilege(r, 'public.admin_audit_log', 'UPDATE')
           OR has_table_privilege(r, 'public.admin_audit_log', 'DELETE')
           OR has_table_privilege(r, 'public.admin_audit_log', 'TRUNCATE') THEN
            RAISE EXCEPTION 'runtime role set can write a carved-out table'
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
END
$$;

-- Large objects. A REVOKE on a pg_catalog function by a non-owner only warns,
-- so the check after it fails closed.
REVOKE EXECUTE ON FUNCTION pg_catalog.lo_creat(integer),
    pg_catalog.lo_create(oid),
    pg_catalog.lo_from_bytea(oid, bytea) FROM PUBLIC;
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['concord_app', 'concord_rt', 'concord_admin_rt'] LOOP
        IF has_function_privilege(r, 'pg_catalog.lo_creat(integer)', 'EXECUTE')
           OR has_function_privilege(r, 'pg_catalog.lo_create(oid)', 'EXECUTE')
           OR has_function_privilege(r, 'pg_catalog.lo_from_bytea(oid, bytea)', 'EXECUTE') THEN
            RAISE EXCEPTION 'runtime role set can create large objects'
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
END
$$;

-- 000159 and 000189 granted their sequences to current_user; grant them to
-- the runtime group by name too. The current_user grants stay.
GRANT USAGE, SELECT ON SEQUENCE public.voice_authorization_revision_seq TO concord_rt;
GRANT USAGE ON SEQUENCE public.accountguard_material_version_seq TO concord_rt;

-- Wrappers for the operations metrics reader. Each takes no input, acts only
-- on the reader role derived from the database name, runs with the owner's
-- rights and is callable only by the runtime group.
CREATE OR REPLACE FUNCTION public.concord_rt_ops_reader_disable()
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    reader text := 'concord_ops_metrics_reader_' || md5(current_database());
BEGIN
    EXECUTE format('ALTER ROLE %I NOLOGIN PASSWORD NULL', reader);
    RETURN reader;
END
$$;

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
        EXECUTE format('ALTER ROLE %I LOGIN PASSWORD %L VALID UNTIL %L', reader, secret, 'infinity');
    EXCEPTION WHEN OTHERS THEN
        -- Never pass on SQLERRM: its context can carry the statement.
        RAISE EXCEPTION 'operations metrics reader activation refused'
            USING ERRCODE = '55000';
    END;
    RETURN secret;
END
$$;

CREATE OR REPLACE FUNCTION public.concord_rt_ops_reader_terminate()
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    reader text := 'concord_ops_metrics_reader_' || md5(current_database());
    attempted integer;
BEGIN
    SELECT count(*)::integer INTO attempted
    FROM (
        SELECT pg_terminate_backend(pid)
        FROM pg_stat_activity
        WHERE usename = reader AND pid <> pg_backend_pid()
    ) AS termination_attempts;
    RETURN attempted;
END
$$;

CREATE OR REPLACE FUNCTION public.concord_rt_ops_reader_password_is_null()
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    reader text := 'concord_ops_metrics_reader_' || md5(current_database());
BEGIN
    RETURN EXISTS (SELECT 1 FROM pg_authid WHERE rolname = reader AND rolpassword IS NULL);
END
$$;

REVOKE ALL ON FUNCTION public.concord_rt_ops_reader_disable(),
    public.concord_rt_ops_reader_enable(),
    public.concord_rt_ops_reader_terminate(),
    public.concord_rt_ops_reader_password_is_null() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.concord_rt_ops_reader_disable(),
    public.concord_rt_ops_reader_enable(),
    public.concord_rt_ops_reader_terminate(),
    public.concord_rt_ops_reader_password_is_null() TO concord_rt;
