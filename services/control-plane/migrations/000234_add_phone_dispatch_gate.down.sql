DO $$
DECLARE
    gate_open BOOLEAN;
    permit_count BIGINT;
BEGIN
    IF to_regclass('public.phone_mfa_dispatch_gate') IS NULL
       OR to_regclass('public.phone_mfa_dispatch_permits') IS NULL THEN
        RAISE EXCEPTION 'cannot roll back phone dispatch gate: migration objects are missing';
    END IF;

    -- Keep teardown lock order identical to the runtime order: gate first,
    -- then permits. A closed gate or unresolved permit is unsafe to remove.
    LOCK TABLE phone_mfa_dispatch_gate, phone_mfa_dispatch_permits
        IN ACCESS EXCLUSIVE MODE;

    SELECT admission_open
      INTO gate_open
      FROM phone_mfa_dispatch_gate
     WHERE singleton = TRUE;
    IF gate_open IS NULL THEN
        RAISE EXCEPTION 'cannot roll back phone dispatch gate: singleton row is missing';
    END IF;
    IF NOT gate_open THEN
        RAISE EXCEPTION 'cannot roll back phone dispatch gate: admission is closed';
    END IF;

    SELECT count(*)
      INTO permit_count
      FROM phone_mfa_dispatch_permits;
    IF permit_count <> 0 THEN
        RAISE EXCEPTION
            'cannot roll back phone dispatch gate: % unresolved permit(s)',
            permit_count;
    END IF;

    DROP TABLE phone_mfa_dispatch_permits;
    DROP TABLE phone_mfa_dispatch_gate;
END
$$;
