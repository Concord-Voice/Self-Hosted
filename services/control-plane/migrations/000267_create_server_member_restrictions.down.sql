-- Rolling back 000267 discards departed members' stored restrictions.
-- Refuse while any live mute, deafen, or unexpired timeout remains so a
-- rollback cannot silently drop active moderation enforcement.
SET LOCAL lock_timeout = '3s';

LOCK TABLE server_member_restrictions IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM server_member_restrictions
        WHERE server_muted OR server_deafened OR timed_out_until > NOW()
    ) THEN
        RAISE EXCEPTION
            'cannot roll back 000267 while a departed member still has a live restriction'
            USING ERRCODE = 'check_violation';
    END IF;
END
$$;

DROP TABLE server_member_restrictions;
