-- 000303_expire_authority_requests.up.sql
-- Answered requests to the account authority end after 30 days (#884). The
-- authority keeps its own record of an answered request for the same time.
-- 000258 keeps DELETE from the runtime, and that stays. This function takes no
-- input and decides the age itself, in hours, because a calendar day follows the
-- caller's TimeZone. It also reads created_at, which the runtime
-- cannot change, so a forged resolved_at cannot end a row before it is 30 days old.
--
-- A pending request stays: it was not answered yet. The answer to an enrollment
-- also stays while its binding is pending, because the sweep reads it again.
SET LOCAL lock_timeout = '3s';

CREATE FUNCTION public.expire_authority_requests()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH gone AS (
        DELETE FROM public.authority_outbox
        WHERE (account_id, request_id) IN (
            SELECT o.account_id, o.request_id FROM public.authority_outbox o
            WHERE o.state <> 'pending'
              AND GREATEST(o.created_at, o.resolved_at) <= now() - interval '720 hours'
              AND NOT EXISTS (
                  SELECT 1 FROM public.account_key_bindings b
                  WHERE b.user_id = o.account_id AND b.request_id = o.request_id AND b.status = 'pending')
            LIMIT 1000 FOR UPDATE OF o SKIP LOCKED)
        RETURNING 1
    )
    SELECT count(*) FROM gone
$$;

DO $$
BEGIN
    REVOKE ALL ON FUNCTION public.expire_authority_requests() FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.expire_authority_requests() TO %I',
        'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
END
$$;
