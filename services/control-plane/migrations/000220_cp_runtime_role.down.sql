-- 000220 down: drop the wrappers and default privileges and revoke the runtime
-- grants. The roles are cluster-wide: each is dropped only when no other
-- database on the cluster still depends on it, and concord_app is kept while
-- it has LOGIN (the deploy tooling set it; this file never touches it).

DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_disable();
DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_enable();
DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_terminate();
DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_password_is_null();

GRANT EXECUTE ON FUNCTION pg_catalog.lo_creat(integer),
    pg_catalog.lo_create(oid),
    pg_catalog.lo_from_bytea(oid, bytea) TO PUBLIC;

DO $$
DECLARE
    this_db oid := (SELECT oid FROM pg_database WHERE datname = current_database());
    keep_app boolean;
    keep_rt boolean;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'concord_rt') THEN
        ALTER DEFAULT PRIVILEGES IN SCHEMA public
            REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM concord_rt;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public
            REVOKE USAGE, SELECT ON SEQUENCES FROM concord_rt;
        REVOKE ALL ON ALL TABLES IN SCHEMA public FROM concord_rt;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM concord_rt;
        REVOKE ALL ON SCHEMA public FROM concord_rt;
        EXECUTE format('REVOKE ALL ON DATABASE %I FROM concord_rt', current_database());
        IF EXISTS (SELECT 1 FROM pg_auth_members m
                   JOIN pg_roles r ON r.oid = m.roleid
                   JOIN pg_roles g ON g.oid = m.member
                   WHERE r.rolname = 'concord_admin_rt' AND g.rolname = 'concord_rt') THEN
            REVOKE concord_admin_rt FROM concord_rt;
        END IF;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'concord_app') THEN
        keep_app := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'concord_app' AND rolcanlogin)
            OR EXISTS (SELECT 1 FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid
                       WHERE d.refclassid = 'pg_authid'::regclass AND r.rolname = 'concord_app'
                         AND d.dbid <> this_db);
        IF NOT keep_app THEN
            DROP ROLE concord_app;
        END IF;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'concord_rt') THEN
        keep_rt := EXISTS (SELECT 1 FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid
                           WHERE d.refclassid = 'pg_authid'::regclass AND r.rolname = 'concord_rt'
                             AND d.dbid <> this_db);
        IF NOT keep_rt THEN
            DROP ROLE concord_rt;
        END IF;
    END IF;
END
$$;
