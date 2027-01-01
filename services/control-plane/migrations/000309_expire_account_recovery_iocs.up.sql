-- 000309_expire_account_recovery_iocs.up.sql
-- "This wasn't me" reports of the recovery portal end at their stored deadline (#72).
-- 000305 keeps UPDATE and DELETE from the runtime, and that stays. This function
-- takes no input and removes only reports past that deadline. The array makes the
-- limit hold whatever the planner believes about the size of the table.
SET LOCAL lock_timeout = '3s';

-- Reports stored before this version had 90 days. Hours, because a calendar day
-- depends on the session's time zone. A report with an impossible time is left
-- alone, so that it cannot stop the upgrade.
UPDATE public.account_recovery_iocs
SET expires_at = reported_at + interval '1080 hours'
WHERE CASE WHEN isfinite(reported_at) AND reported_at < now() + interval '1 day'
    THEN expires_at > reported_at + interval '1080 hours' ELSE false END;

CREATE FUNCTION public.expire_account_recovery_iocs()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH gone AS (
        DELETE FROM public.account_recovery_iocs
        WHERE id = ANY (ARRAY(
            SELECT id FROM public.account_recovery_iocs
            WHERE expires_at <= now()
            LIMIT 1000 FOR UPDATE SKIP LOCKED))
        RETURNING 1
    )
    SELECT count(*) FROM gone
$$;

DO $$
BEGIN
    REVOKE ALL ON FUNCTION public.expire_account_recovery_iocs() FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.expire_account_recovery_iocs() TO %I',
        'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
END
$$;
