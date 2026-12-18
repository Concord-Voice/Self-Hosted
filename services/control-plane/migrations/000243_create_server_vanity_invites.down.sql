SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_active_count   BIGINT := 0;
    v_holdback_count BIGINT := 0;
BEGIN
    LOCK TABLE servers IN SHARE ROW EXCLUSIVE MODE;

    IF to_regclass('public.server_vanity_invites') IS NOT NULL THEN
        LOCK TABLE server_vanity_invites IN ACCESS EXCLUSIVE MODE;
        SELECT COUNT(*) INTO v_active_count
        FROM server_vanity_invites
        WHERE slug IS NOT NULL;
    END IF;

    IF to_regclass('public.server_vanity_invite_holdbacks') IS NOT NULL THEN
        LOCK TABLE server_vanity_invite_holdbacks IN ACCESS EXCLUSIVE MODE;
        SELECT COUNT(*) INTO v_holdback_count
        FROM server_vanity_invite_holdbacks
        WHERE held_until > NOW();
    END IF;

    IF v_active_count > 0 OR v_holdback_count > 0 THEN
        RAISE EXCEPTION
            'Refusing to drop vanity invite tables: % active/held slugs and % unexpired holdbacks remain',
            v_active_count, v_holdback_count;
    END IF;
END;
$$;

DROP TRIGGER IF EXISTS trg_servers_record_vanity_holdback ON servers;
DROP FUNCTION IF EXISTS record_deleted_server_vanity_holdback();
DROP TABLE IF EXISTS server_vanity_invite_holdbacks;
DROP TABLE IF EXISTS server_vanity_invites;
