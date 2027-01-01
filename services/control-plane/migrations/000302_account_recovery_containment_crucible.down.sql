-- 000302_account_recovery_containment_crucible.down.sql
-- Guarded rollback: refuse downgrade while any account is in_recovery or mid-crucible,
-- any unexpired unrevoked recovery portal session exists, or any append-only IOC or
-- remediation record exists. Stop the control plane first.

SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    -- Canonical lock order: users first, then account_recovery_states.
    EXECUTE 'LOCK TABLE users IN ACCESS EXCLUSIVE MODE';

    IF to_regclass('account_recovery_states') IS NOT NULL THEN
        EXECUTE 'LOCK TABLE account_recovery_states IN ACCESS EXCLUSIVE MODE';
        IF EXISTS (
            SELECT 1
            FROM account_recovery_states
            WHERE state = 'in_recovery'
               OR crucible_stage <> 'none'
        ) THEN
            RAISE EXCEPTION 'active account recovery containment or crucible state remains, refusing downgrade'
                USING ERRCODE = '55000';
        END IF;
    END IF;

    IF to_regclass('recovery_portal_sessions') IS NOT NULL THEN
        EXECUTE 'LOCK TABLE recovery_portal_sessions IN ACCESS EXCLUSIVE MODE';
        IF EXISTS (
            SELECT 1
            FROM recovery_portal_sessions
            WHERE revoked_at IS NULL
              AND expires_at > clock_timestamp()
        ) THEN
            RAISE EXCEPTION 'active recovery portal sessions remain, refusing downgrade'
                USING ERRCODE = '55000';
        END IF;
    END IF;

    IF to_regclass('account_recovery_iocs') IS NOT NULL THEN
        EXECUTE 'LOCK TABLE account_recovery_iocs IN ACCESS EXCLUSIVE MODE';
        IF EXISTS (SELECT 1 FROM account_recovery_iocs) THEN
            RAISE EXCEPTION 'account recovery IOC evidence remains, refusing downgrade'
                USING ERRCODE = '55000';
        END IF;
    END IF;

    IF to_regclass('account_recovery_remediations') IS NOT NULL THEN
        EXECUTE 'LOCK TABLE account_recovery_remediations IN ACCESS EXCLUSIVE MODE';
        IF EXISTS (SELECT 1 FROM account_recovery_remediations) THEN
            RAISE EXCEPTION 'account recovery remediation records remain, refusing downgrade'
                USING ERRCODE = '55000';
        END IF;
    END IF;
END $$;

DROP TABLE IF EXISTS account_recovery_remediations;
DROP TABLE IF EXISTS account_recovery_iocs;
DROP TABLE IF EXISTS account_recovery_session_anomalies;
DROP TABLE IF EXISTS account_recovery_attempt_budgets;
DROP TABLE IF EXISTS account_recovery_crucible_challenges;
DROP TABLE IF EXISTS recovery_portal_sessions;

DROP INDEX IF EXISTS idx_account_recovery_states_in_recovery;

ALTER TABLE account_recovery_states
    DROP CONSTRAINT IF EXISTS account_recovery_states_crucible_passed_check,
    DROP CONSTRAINT IF EXISTS account_recovery_states_crucible_stage_check,
    DROP CONSTRAINT IF EXISTS account_recovery_states_containment_device_hash_check,
    DROP CONSTRAINT IF EXISTS account_recovery_states_containment_snapshot_fkey;

ALTER TABLE account_recovery_states
    DROP COLUMN IF EXISTS remediation_completed_at,
    DROP COLUMN IF EXISTS crucible_required_channels,
    DROP COLUMN IF EXISTS crucible_channels_verified,
    DROP COLUMN IF EXISTS crucible_passed_at,
    DROP COLUMN IF EXISTS crucible_stage,
    DROP COLUMN IF EXISTS containment_reason,
    DROP COLUMN IF EXISTS containment_device_hash,
    DROP COLUMN IF EXISTS containment_snapshot_id;
