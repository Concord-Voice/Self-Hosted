SET LOCAL lock_timeout = '3s';

-- Increasing VARCHAR(16) to VARCHAR(32) is metadata-only in PostgreSQL 16 (no table rewrite).
ALTER TABLE subscriptions
-- squawk-ignore changing-column-type
    ALTER COLUMN plan TYPE VARCHAR(32),
-- squawk-ignore changing-column-type
    ALTER COLUMN pending_plan TYPE VARCHAR(32);

-- Replaced in the next statement within the same transaction by widened plan allowlists.
ALTER TABLE subscriptions
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS subscriptions_plan_check,
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS subscriptions_pending_plan_check;

ALTER TABLE subscriptions
    ADD CONSTRAINT subscriptions_plan_check
        CHECK (plan IS NULL OR plan IN (
            'supersonic', 'wing',
            'hypersonic_mach1', 'hypersonic_mach2', 'hypersonic_mach3',
            'wing_mach1', 'wing_mach2', 'wing_mach3',
            'squadron4_mach1', 'squadron4_mach2', 'squadron4_mach3',
            'squadron8_mach1', 'squadron8_mach2', 'squadron8_mach3',
            'squadron12_mach1', 'squadron12_mach2', 'squadron12_mach3'
        )) NOT VALID,
    ADD CONSTRAINT subscriptions_pending_plan_check
        CHECK (pending_plan IS NULL OR pending_plan IN (
            'supersonic', 'wing',
            'hypersonic_mach1', 'hypersonic_mach2', 'hypersonic_mach3',
            'wing_mach1', 'wing_mach2', 'wing_mach3',
            'squadron4_mach1', 'squadron4_mach2', 'squadron4_mach3',
            'squadron8_mach1', 'squadron8_mach2', 'squadron8_mach3',
            'squadron12_mach1', 'squadron12_mach2', 'squadron12_mach3'
        )) NOT VALID;
