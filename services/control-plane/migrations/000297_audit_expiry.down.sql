-- 000297_audit_expiry.down.sql
-- Expired records do not come back. An older server counts its sign-in notice
-- from the remaining audit rows only.
SET LOCAL lock_timeout = '3s';

LOCK TABLE audit_holds IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM audit_holds) THEN
        RAISE EXCEPTION 'audit holds exist: export or release them first' USING ERRCODE = '55000';
    END IF;
    EXECUTE format('GRANT UPDATE, DELETE ON TABLE audit_log TO %I',
        'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
END
$$;
DROP TABLE audit_holds;
DROP FUNCTION public.expire_audit_records(integer);
ALTER TABLE admin_users DROP COLUMN signin_notice_at;
