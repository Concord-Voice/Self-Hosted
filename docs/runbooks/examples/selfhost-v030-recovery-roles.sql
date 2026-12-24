BEGIN;
DO $recovery$
DECLARE
    reader_name CONSTANT text := 'concord_ops_metrics_reader_' || md5(current_database());
    had_temp boolean;
    marker text;
BEGIN
    IF current_database() <> 'concord' OR current_user <> 'concord' OR to_regclass('public.schema_migrations') IS NOT NULL THEN
        RAISE EXCEPTION 'fresh recovery database required';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('concord_admin_rt',reader_name)) THEN
        RAISE EXCEPTION 'existing roles must not be adopted';
    END IF;
    SELECT EXISTS (
        SELECT 1 FROM pg_database AS db
        CROSS JOIN LATERAL aclexplode(COALESCE(db.datacl, acldefault('d',db.datdba))) AS priv
        WHERE db.datname=current_database() AND priv.grantee=0 AND priv.privilege_type='TEMPORARY'
    ) INTO had_temp;
    marker := 'concord-voice:ops-metrics-reader:v2:' || current_database() || ':public-temp=' ||
              CASE WHEN had_temp THEN '1' ELSE '0' END;
    EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2', reader_name);
    EXECUTE format('COMMENT ON ROLE %I IS %L', reader_name, marker);
    EXECUTE format('ALTER ROLE %I SET default_transaction_read_only = on', reader_name);
    EXECUTE format('ALTER ROLE %I SET statement_timeout = %L', reader_name, '3s');
    EXECUTE format('ALTER ROLE %I SET lock_timeout = %L', reader_name, '1s');
    EXECUTE format('ALTER ROLE %I SET idle_in_transaction_session_timeout = %L', reader_name, '5s');
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
    CREATE ROLE concord_admin_rt NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    GRANT concord_admin_rt TO concord;
END
$recovery$;
COMMIT;
