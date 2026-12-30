-- 000287_account_recovery_window.down.sql
-- Guarded rollback: refuse downgrade while active recovery window state or
-- secondary_mfa phone operations remain. Restore and validate the original
-- 5-value phone_mfa_operations_purpose_check before dropping new tables.

SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regclass('account_recovery_states') IS NOT NULL THEN
        EXECUTE 'LOCK TABLE account_recovery_states IN ACCESS EXCLUSIVE MODE';
        IF EXISTS (
            SELECT 1
            FROM account_recovery_states
            WHERE state IN ('recovery_eligible', 'in_recovery')
               OR (state = 'post_recovery' AND post_recovery_until > clock_timestamp())
        ) THEN
            RAISE EXCEPTION 'active account recovery window state remains, refusing downgrade'
                USING ERRCODE = '55000';
        END IF;
    END IF;

    IF to_regclass('phone_mfa_operations') IS NOT NULL THEN
        EXECUTE 'LOCK TABLE phone_mfa_operations IN ACCESS EXCLUSIVE MODE';
        IF EXISTS (
            SELECT 1
            FROM phone_mfa_operations
            WHERE purpose = 'secondary_mfa'
        ) THEN
            RAISE EXCEPTION 'secondary_mfa phone operations remain, refusing downgrade'
                USING ERRCODE = '55000';
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_constraint
            WHERE conname = 'phone_mfa_operations_purpose_check_v2'
              AND conrelid = 'phone_mfa_operations'::regclass
        ) THEN
            EXECUTE 'ALTER TABLE phone_mfa_operations DROP CONSTRAINT phone_mfa_operations_purpose_check_v2';
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_constraint
            WHERE conname = 'phone_mfa_operations_purpose_check'
              AND conrelid = 'phone_mfa_operations'::regclass
        ) THEN
            EXECUTE 'ALTER TABLE phone_mfa_operations DROP CONSTRAINT phone_mfa_operations_purpose_check';
        END IF;

        EXECUTE $ddl$
            ALTER TABLE phone_mfa_operations
                ADD CONSTRAINT phone_mfa_operations_purpose_check
                    CHECK (
                        purpose IN (
                            'enrollment',
                            'login',
                            'suspicious_refresh',
                            'mfa_upgrade',
                            'recovery_challenge'
                        )
                    ) NOT VALID
        $ddl$;

        EXECUTE 'ALTER TABLE phone_mfa_operations VALIDATE CONSTRAINT phone_mfa_operations_purpose_check';
    END IF;
END $$;

DROP TABLE IF EXISTS sso_reauth_proofs;
DROP TABLE IF EXISTS account_change_challenges;
DROP TABLE IF EXISTS account_recovery_states;
DROP TABLE IF EXISTS account_recovery_snapshots;
