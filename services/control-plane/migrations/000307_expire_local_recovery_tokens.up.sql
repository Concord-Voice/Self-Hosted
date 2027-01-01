-- 000307_expire_local_recovery_tokens.up.sql
-- Operator-issued recovery tokens end one hour after their deadline (#882).
-- 000285 keeps DELETE from the runtime, and that stays. This function takes no
-- input and removes only tokens past their stored deadline. The issue of a token
-- stays in the audit log for its own period.
SET LOCAL lock_timeout = '3s';

CREATE FUNCTION public.expire_local_recovery_tokens()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH gone AS (
        DELETE FROM public.local_recovery_tokens
        WHERE id IN (
            SELECT id FROM public.local_recovery_tokens
            WHERE expires_at <= now() - interval '1 hour'
            LIMIT 1000 FOR UPDATE SKIP LOCKED)
        RETURNING 1
    )
    SELECT count(*) FROM gone
$$;

DO $$
BEGIN
    REVOKE ALL ON FUNCTION public.expire_local_recovery_tokens() FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.expire_local_recovery_tokens() TO %I',
        'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
END
$$;
