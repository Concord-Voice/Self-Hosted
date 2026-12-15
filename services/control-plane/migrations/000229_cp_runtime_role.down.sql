-- 000229 down: drop the wrappers and default privileges and revoke the runtime
-- grants. The roles are per database (concord_rt_<sha>, concord_app_<sha>,
-- concord_admin_rt_<sha>), and each is dropped only when runtime_role_registry
-- records it with the same oid and no other database depends on it. The
-- registry keeps the row of a role that is kept, and is dropped once empty. The login role is kept while it has LOGIN
-- (the deploy tooling set it; this file never touches it).

DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_disable();
DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_enable();
DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_terminate();
DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_password_is_null();

ALTER FUNCTION public.charge_message_id_reservation_quota()
    SECURITY INVOKER RESET search_path;
GRANT EXECUTE ON FUNCTION public.charge_message_id_reservation_quota() TO PUBLIC;

GRANT EXECUTE ON FUNCTION pg_catalog.lo_creat(integer),
    pg_catalog.lo_create(oid),
    pg_catalog.lo_from_bytea(oid, bytea) TO PUBLIC;

DO $$
DECLARE
    this_db oid := (SELECT oid FROM pg_database WHERE datname = current_database());
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    app text := 'concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    adm text := 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    -- Held to COMMIT, so no registry row can appear between the reads below
    -- and the DROP TABLE that ends this block.
    LOCK TABLE runtime_role_registry IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM pg_roles g JOIN runtime_role_registry x
               ON x.role_name = g.rolname AND x.role_oid = g.oid WHERE g.rolname = adm) THEN
        EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I', adm);
        EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', adm);
        EXECUTE format('DROP ROLE %I', adm);
        DELETE FROM runtime_role_registry WHERE role_name = adm;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = rt) THEN
        EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public '
                       'REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM %I', rt);
        EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public '
                       'REVOKE USAGE, SELECT ON SEQUENCES FROM %I', rt);
        EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I', rt);
        EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', rt);
        EXECUTE format('REVOKE ALL ON SCHEMA public FROM %I', rt);
        EXECUTE format('REVOKE ALL ON DATABASE %I FROM %I', current_database(), rt);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles g JOIN runtime_role_registry x
               ON x.role_name = g.rolname AND x.role_oid = g.oid
               WHERE g.rolname = app AND NOT g.rolcanlogin)
       AND NOT EXISTS (SELECT 1 FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid
                       WHERE d.refclassid = 'pg_authid'::regclass AND r.rolname = app
                         AND d.dbid <> this_db) THEN
        EXECUTE format('DROP ROLE %I', app);
        DELETE FROM runtime_role_registry WHERE role_name = app;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles g JOIN runtime_role_registry x
               ON x.role_name = g.rolname AND x.role_oid = g.oid WHERE g.rolname = rt)
       AND NOT EXISTS (SELECT 1 FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid
                       WHERE d.refclassid = 'pg_authid'::regclass AND r.rolname = rt
                         AND d.dbid <> this_db) THEN
        EXECUTE format('DROP ROLE %I', rt);
        DELETE FROM runtime_role_registry WHERE role_name = rt;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM runtime_role_registry) THEN
        DROP TABLE runtime_role_registry;
    END IF;
END
$$;
