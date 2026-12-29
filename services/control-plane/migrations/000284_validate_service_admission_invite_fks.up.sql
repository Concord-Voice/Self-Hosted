-- Separate transaction releases 000283's locks before validating FKs against
-- existing live tables (SHARE UPDATE EXCLUSIVE).
SET LOCAL lock_timeout = '5s';

ALTER TABLE service_roles
    VALIDATE CONSTRAINT service_roles_user_id_fkey,
    VALIDATE CONSTRAINT service_roles_granted_by_user_id_fkey,
    VALIDATE CONSTRAINT service_roles_granted_by_admin_id_fkey;

ALTER TABLE service_invites
    VALIDATE CONSTRAINT service_invites_consumed_by_user_id_fkey,
    VALIDATE CONSTRAINT service_invites_revoked_by_user_id_fkey,
    VALIDATE CONSTRAINT service_invites_revoked_by_admin_id_fkey,
    VALIDATE CONSTRAINT service_invites_issued_by_user_id_fkey,
    VALIDATE CONSTRAINT service_invites_issued_by_admin_id_fkey;
