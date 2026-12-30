-- Guarded down migration for 000283_service_admission_invites.
-- Locks both tables before checking emptiness so concurrent inserts cannot race
-- past the check. Force-recovery clean version is 283 (never 282).

SET LOCAL lock_timeout = '3s';

LOCK TABLE service_invites, service_roles IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM service_invites) OR EXISTS (SELECT 1 FROM service_roles) THEN
        RAISE EXCEPTION 'refusing to drop non-empty service_invites or service_roles'
            USING ERRCODE = 'restrict_violation';
    END IF;
END
$$;

DROP TRIGGER IF EXISTS trg_service_invites_terminal_guard ON service_invites;
DROP FUNCTION IF EXISTS service_invites_terminal_guard();
DROP TABLE IF EXISTS service_invites;
DROP TABLE IF EXISTS service_roles;
