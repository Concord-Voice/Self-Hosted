-- Refusals raise restrict_violation. A refused down leaves the previous
-- version recorded dirty while the schema is still at 234: force 234, never
-- the previous version (migrations/README.md).
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    gate_open BOOLEAN;
    permit_count BIGINT;
BEGIN
    IF to_regclass(format('%I.phone_mfa_dispatch_gate', migration_schema)) IS NULL
       OR to_regclass(format('%I.phone_mfa_dispatch_permits', migration_schema)) IS NULL THEN
        RAISE EXCEPTION 'cannot roll back phone dispatch gate: migration objects are missing'
            USING ERRCODE = 'restrict_violation';
    END IF;
    -- Gate first, then permits: the order every gate transaction takes them.
    -- An admission reads the gate (OpenRevision) before Admit inserts its
    -- permit, so taking permits first could deadlock against a live one.
    EXECUTE format(
        'LOCK TABLE %I.phone_mfa_dispatch_gate, %I.phone_mfa_dispatch_permits IN ACCESS EXCLUSIVE MODE',
        migration_schema, migration_schema);
    EXECUTE format(
        'SELECT admission_open FROM %I.phone_mfa_dispatch_gate WHERE singleton = TRUE',
        migration_schema)
        INTO gate_open;
    IF gate_open IS NULL THEN
        RAISE EXCEPTION 'cannot roll back phone dispatch gate: singleton row is missing'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT gate_open THEN
        RAISE EXCEPTION 'cannot roll back phone dispatch gate: admission is closed'
            USING ERRCODE = 'restrict_violation';
    END IF;
    EXECUTE format(
        'SELECT count(*) FROM %I.phone_mfa_dispatch_permits',
        migration_schema)
        INTO permit_count;
    IF permit_count <> 0 THEN
        RAISE EXCEPTION
            'cannot roll back phone dispatch gate: % unresolved permit(s)',
            permit_count
            USING ERRCODE = 'restrict_violation';
    END IF;
    EXECUTE format('DROP TABLE %I.phone_mfa_dispatch_permits', migration_schema);
    EXECUTE format('DROP TABLE %I.phone_mfa_dispatch_gate', migration_schema);
END
$$;
