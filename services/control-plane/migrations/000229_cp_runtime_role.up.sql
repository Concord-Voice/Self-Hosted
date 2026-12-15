-- 000229: control-plane runtime roles.
--
-- Both roles are per database, named from left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32) like the
-- operations metrics reader (000088): the runtime group
-- concord_rt_<sha> is a NOLOGIN role that holds every runtime grant (table
-- read/write, no DDL, no object ownership), and the login identity
-- concord_app_<sha> is a member of it. For the self-host database "concord"
-- the names are constant (internal/database.RuntimeRoleNames). The owner-only
-- table runtime_role_registry records the oid of each role this migration
-- created; a pre-existing role with a derived name that the registry does not
-- record is refused. (A role comment is no proof: any role with CREATEROLE can
-- set one.) The role that runs migrations stays
-- the owner of every object. This file never sets LOGIN or a password, and a
-- re-run never changes the login role's LOGIN, password or VALID UNTIL: the
-- deploy tooling sets those. Every check below fails closed with SQLSTATE
-- 55000.

-- The registry of the roles this migration created. Owner-only: the runtime
-- group keeps SELECT and loses every write below, checked by effective
-- privilege.
CREATE TABLE IF NOT EXISTS runtime_role_registry (
    role_name text PRIMARY KEY,
    role_oid oid NOT NULL
);
REVOKE ALL ON runtime_role_registry FROM PUBLIC;

-- Roles. Create once and record; adopt only a role the registry records with
-- the same oid. On a re-run re-pin only the attributes that are never
-- legitimate on these roles.
DO $$
DECLARE
    r text;
    found oid;
    recorded oid;
BEGIN
    FOREACH r IN ARRAY ARRAY['concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), 'concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)] LOOP
        SELECT oid INTO found FROM pg_roles WHERE rolname = r;
        SELECT role_oid INTO recorded FROM runtime_role_registry WHERE role_name = r;
        IF found IS NULL THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
                           'NOREPLICATION NOBYPASSRLS PASSWORD NULL', r);
            SELECT oid INTO found FROM pg_roles WHERE rolname = r;
            INSERT INTO runtime_role_registry (role_name, role_oid) VALUES (r, found)
            ON CONFLICT (role_name) DO UPDATE SET role_oid = EXCLUDED.role_oid;
        ELSIF recorded IS DISTINCT FROM found THEN
            RAISE EXCEPTION 'refusing to adopt a runtime role this migration did not create'
                USING ERRCODE = '55000';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r
                   AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
            EXECUTE format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
        END IF;
    END LOOP;
    -- The group and the audit role never log in.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32) AND rolcanlogin) THEN
        EXECUTE format('ALTER ROLE %I NOLOGIN', 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32) AND rolcanlogin) THEN
        EXECUTE format('ALTER ROLE %I NOLOGIN', 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    END IF;
END
$$;

-- The audit role. 000077's concord_admin_rt is one role for the whole cluster,
-- so a runtime that could SET it would reach every database's admin tables.
-- The audit role concord_admin_rt_<sha> holds 000077's grants in this database
-- only, and the control plane adopts it with SET LOCAL ROLE (internal/admin).
DO $$
DECLARE
    adm text := 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON admin_users TO %I', adm);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON admin_webauthn_credentials TO %I', adm);
    EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE admin_audit_log_id_seq TO %I', adm);
    EXECUTE format('GRANT SELECT, INSERT ON admin_audit_log TO %I', adm);
END
$$;

-- Memberships. The audit path works through the chain login role -> runtime
-- group -> audit role, by SET only. The owner keeps SET on the audit role so
-- a control plane that still runs as the owner can adopt it.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    app text := 'concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    adm text := 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format('GRANT %I TO %I WITH INHERIT TRUE, SET TRUE', rt, app);
    EXECUTE format('GRANT %I TO %I WITH INHERIT FALSE, SET TRUE', adm, rt);
    EXECUTE format('GRANT %I TO %I WITH INHERIT FALSE, SET TRUE', adm, current_user);
END
$$;

-- Membership and reach checks, in both directions. The three roles may be
-- members of nothing but the edges above, each granted once and without
-- ADMIN OPTION, so the login role reaches exactly {login role, runtime group,
-- audit role} (predefined roles count as any other role). No other role may be
-- a member of the runtime group or the login role, and the audit role has no
-- member but the runtime group and the owner. No other database's role is
-- accepted anywhere: the audit role is per database, so a peer database's
-- runtime never reaches this database's admin tables. The three roles hold no
-- privilege on any other database.
DO $$
DECLARE
    app oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    rt oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    adm oid := (SELECT oid FROM pg_roles WHERE rolname = 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    owner_role oid := (SELECT oid FROM pg_roles WHERE rolname = current_user);
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_auth_members
        WHERE (member IN (app, rt, adm) OR roleid IN (app, rt))
          AND NOT ((member = app AND roleid = rt AND inherit_option AND set_option AND NOT admin_option)
                OR (member = rt AND roleid = adm AND NOT inherit_option AND set_option AND NOT admin_option))
    ) OR EXISTS (
        SELECT 1 FROM pg_auth_members
        WHERE roleid = adm
          AND NOT (member IN (rt, owner_role)
                   AND NOT inherit_option AND set_option AND NOT admin_option)
    ) OR (SELECT count(*) FROM pg_auth_members WHERE roleid = adm) <> 2
      OR EXISTS (
        SELECT 1 FROM pg_database d, aclexplode(d.datacl) a
        WHERE d.datname <> current_database() AND a.grantee IN (app, rt, adm)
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

-- Grants. 000230 removes TEMPORARY again. Objects later migrations create
-- get the same grants through the default privileges, so they need no grant
-- lines of their own.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I', current_database(), rt);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', rt);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', rt);
    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', rt);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public '
                   'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', rt);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public '
                   'GRANT USAGE, SELECT ON SEQUENCES TO %I', rt);
END
$$;

-- Carve-outs (the complete list). The runtime keeps SELECT on each table.
-- * schema_migrations: a writer that lowers the recorded version would make
--   the owner replay up-files.
-- * admin_audit_log: append-only through SET LOCAL ROLE on the audit role,
--   so the group itself writes nothing.
-- * Owner-operated state: the message ID quota and reservation settings
--   (000206, 000208, 000215), written only by owner-operated functions, the
--   backfill tool and the charge trigger below; the account-guard activation
--   marker (000189); and the evidence and receipt tables that only migrations
--   write (000168, 000209, 000210). Tables that a runtime write reaches
--   through a trigger (the departed-member sanctions, message_id_reservations,
--   message_purges_kept_pins) and linked_chat_override_receipts, which the
--   cleanup step and account erasure write, keep their grants.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format($q$REVOKE INSERT, UPDATE, DELETE ON schema_migrations FROM %1$I$q$, rt);
    EXECUTE format($q$REVOKE INSERT, UPDATE, DELETE ON admin_audit_log FROM %1$I$q$, rt);
    EXECUTE format($q$REVOKE INSERT, UPDATE, DELETE ON
    accountguard_state,
    expiration_held_stamps_evidence,
    expiration_keep_pins_evidence,
    linked_chat_sync_receipts,
    message_id_quota_author_bindings,
    message_id_quota_capacity,
    message_id_quota_pool_shards,
    message_id_quota_pools,
    message_id_quota_server_bindings,
    message_id_reservation_account_usage,
    message_id_reservation_policy,
    message_id_reservation_quota,
    message_id_reservation_rollout,
    permission_override_strip_receipts,
    runtime_role_registry
FROM %1$I$q$, rt);
END
$$;

-- Every message insert charges the quota through this trigger. It writes only
-- the issued counters and takes FOR SHARE on the bindings, so it runs with the
-- owner's rights and the runtime holds no write on the quota tables. A trigger
-- function cannot be called directly, and firing a trigger checks no EXECUTE
-- privilege, so PUBLIC loses its default EXECUTE: the operations metrics
-- reader refuses to start while it can execute any security-definer function.
ALTER FUNCTION public.charge_message_id_reservation_quota()
    SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
REVOKE ALL ON FUNCTION public.charge_message_id_reservation_quota() FROM PUBLIC;

-- Check the carve-outs by effective privilege, whatever its source (direct,
-- PUBLIC or a predefined role).
DO $$
DECLARE
    r text;
    t text;
BEGIN
    FOREACH r IN ARRAY ARRAY['concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)] LOOP
        FOREACH t IN ARRAY ARRAY[
            'schema_migrations',
            'accountguard_state',
            'expiration_held_stamps_evidence',
            'expiration_keep_pins_evidence',
            'linked_chat_sync_receipts',
            'message_id_quota_author_bindings',
            'message_id_quota_capacity',
            'message_id_quota_pool_shards',
            'message_id_quota_pools',
            'message_id_quota_server_bindings',
            'message_id_reservation_account_usage',
            'message_id_reservation_policy',
            'message_id_reservation_quota',
            'message_id_reservation_rollout',
            'permission_override_strip_receipts',
            'runtime_role_registry'] LOOP
            IF has_any_column_privilege(r, 'public.' || t, 'INSERT')
               OR has_any_column_privilege(r, 'public.' || t, 'UPDATE')
               OR has_table_privilege(r, 'public.' || t, 'DELETE')
               OR has_table_privilege(r, 'public.' || t, 'TRUNCATE') THEN
                RAISE EXCEPTION 'runtime role set can write an owner-only table'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
        IF has_any_column_privilege(r, 'public.admin_audit_log', 'UPDATE')
           OR has_table_privilege(r, 'public.admin_audit_log', 'DELETE')
           OR has_table_privilege(r, 'public.admin_audit_log', 'TRUNCATE') THEN
            RAISE EXCEPTION 'runtime role set can rewrite the audit log'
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
    FOREACH r IN ARRAY ARRAY['concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)] LOOP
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
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format($q$GRANT USAGE, SELECT ON SEQUENCE public.voice_authorization_revision_seq TO %1$I$q$, rt);
    EXECUTE format($q$GRANT USAGE ON SEQUENCE public.accountguard_material_version_seq TO %1$I$q$, rt);
END
$$;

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
DO $$
BEGIN
    EXECUTE format($q$GRANT EXECUTE ON FUNCTION public.concord_rt_ops_reader_disable(),
    public.concord_rt_ops_reader_enable(),
    public.concord_rt_ops_reader_terminate(),
    public.concord_rt_ops_reader_password_is_null() TO %I$q$, 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
END
$$;
