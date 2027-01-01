-- 000303_validate_account_recovery_containment_checks.up.sql
-- Validate the NOT VALID constraints added to account_recovery_states in 000302
-- in a separate transaction so 000302 releases its ACCESS EXCLUSIVE lock first.

SET LOCAL lock_timeout = '3s';

ALTER TABLE account_recovery_states
    VALIDATE CONSTRAINT account_recovery_states_containment_snapshot_fkey;

ALTER TABLE account_recovery_states
    VALIDATE CONSTRAINT account_recovery_states_containment_device_hash_check;

ALTER TABLE account_recovery_states
    VALIDATE CONSTRAINT account_recovery_states_crucible_stage_check;

ALTER TABLE account_recovery_states
    VALIDATE CONSTRAINT account_recovery_states_crucible_passed_check;
