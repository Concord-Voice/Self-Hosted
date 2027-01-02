SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = current_schema() AND table_name = 'server_reserved_term_allowlist'
    ) THEN
        LOCK TABLE server_reserved_term_allowlist IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM server_reserved_term_allowlist) THEN
            RAISE EXCEPTION 'cannot roll back server_reserved_term_allowlist: table contains persisted rows'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
END $$;

DROP TABLE IF EXISTS server_reserved_term_allowlist;
