-- 000296_audit_expiry.up.sql
-- Audit records end 45 days after the event (#875). The writers stay
-- append-only: this migration takes UPDATE and DELETE on audit_log from the
-- runtime, as 000229 did for admin_audit_log. The only way to remove a row is
-- expire_audit_records, which decides the age itself and takes no input but a
-- batch size, so its caller cannot choose what goes. The foreign keys still act:
-- deleting a server deletes its rows, and deleting an account clears its link.
SET LOCAL lock_timeout = '3s';

CREATE FUNCTION public.expire_audit_records(batch integer)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    -- Hours, not days: a calendar day follows the caller's TimeZone, which any
    -- role may set, and could move the cutoff by almost 14 days.
    cutoff timestamptz := now() - interval '1080 hours';
    removed bigint;
    total bigint := 0;
BEGIN
    IF batch IS NULL OR batch NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'batch must be between 1 and 10000' USING ERRCODE = '22023';
    END IF;
    DELETE FROM public.admin_audit_log WHERE id IN (
        SELECT id FROM public.admin_audit_log WHERE ts <= cutoff
        ORDER BY ts LIMIT batch FOR UPDATE SKIP LOCKED);
    GET DIAGNOSTICS removed = ROW_COUNT;
    total := total + removed;
    -- A row without a time has no provable age, so it goes too.
    DELETE FROM public.audit_log WHERE id IN (
        SELECT id FROM public.audit_log WHERE created_at <= cutoff OR created_at IS NULL
        LIMIT batch FOR UPDATE SKIP LOCKED);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN total + removed;
END
$$;

-- A hold is a separate copy, so the ordinary record still ends on time, and a
-- deleted server or account does not take the evidence with it. Only the
-- database owner can read or write it. Deleting the row releases the hold.
CREATE TABLE audit_holds (
    hold_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store      TEXT NOT NULL CHECK (store IN ('admin_audit_log', 'audit_log')),
    record_id  TEXT NOT NULL,
    record     JSONB NOT NULL,
    basis      TEXT NOT NULL CHECK (btrim(basis) <> ''),
    custodian  TEXT NOT NULL CHECK (btrim(custodian) <> ''),
    review_at  TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store, record_id)
);

-- The sign-in notice counted from audit rows alone. This column keeps, per
-- admin, when they last saw it, so expiry never hides an admin added while
-- they were away.
ALTER TABLE admin_users ADD COLUMN signin_notice_at TIMESTAMPTZ;

-- Start from the newest sign-in that had nothing to show, was acknowledged, or
-- predates the acknowledgement. The ALTER above blocks admin sign-in until this
-- commits. That is short: there are few admins, and idx_admin_audit_event_result_ts
-- finds their rows.
UPDATE admin_users u SET signin_notice_at = seen.at
FROM (
    SELECT l.admin_id, max(l.ts) AS at FROM admin_audit_log l
    WHERE l.event_type = 'login_success' AND l.result = 'success'
      AND (NOT COALESCE(l.detail ? 'notice_session', false)
           OR l.detail->>'admins_added' = '0'
           OR EXISTS (SELECT FROM admin_audit_log a
                      WHERE a.admin_id = l.admin_id AND a.event_type = 'signin_notice_ack'
                        AND a.result = 'success' AND a.ts >= l.ts
                        AND a.detail->>'notice_cursor' = l.detail->>'notice_cursor'))
    GROUP BY l.admin_id
) seen WHERE seen.admin_id = u.id;

DO $$
DECLARE
    h text := left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    r text;
BEGIN
    REVOKE ALL ON TABLE audit_holds FROM PUBLIC;
    EXECUTE format('REVOKE ALL ON TABLE audit_holds FROM %I', 'concord_rt_' || h);
    EXECUTE format('REVOKE UPDATE, DELETE ON TABLE audit_log FROM %I', 'concord_rt_' || h);
    REVOKE ALL ON FUNCTION public.expire_audit_records(integer) FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.expire_audit_records(integer) TO %I', 'concord_rt_' || h);

    -- Check by effective privilege, whatever its source (as in 000260).
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h, 'concord_admin_rt_' || h] LOOP
        IF has_any_column_privilege(r, 'public.audit_log', 'UPDATE')
           OR has_table_privilege(r, 'public.audit_log', 'DELETE')
           OR has_table_privilege(r, 'public.audit_log', 'TRUNCATE')
           OR has_any_column_privilege(r, 'public.audit_holds', 'SELECT')
           OR has_any_column_privilege(r, 'public.audit_holds', 'INSERT')
           OR has_any_column_privilege(r, 'public.audit_holds', 'UPDATE')
           OR has_table_privilege(r, 'public.audit_holds', 'DELETE') THEN
            RAISE EXCEPTION 'runtime role set can rewrite audit records or read holds' USING ERRCODE = '55000';
        END IF;
    END LOOP;
    IF has_function_privilege('concord_admin_rt_' || h, 'public.expire_audit_records(integer)', 'EXECUTE') THEN
        RAISE EXCEPTION 'the audit writer can expire audit records' USING ERRCODE = '55000';
    END IF;
END
$$;
