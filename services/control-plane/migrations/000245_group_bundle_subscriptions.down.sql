SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regclass('public.subscriptions') IS NOT NULL THEN
        LOCK TABLE subscriptions IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (
            SELECT 1 FROM subscriptions
            WHERE (plan IS NOT NULL AND plan NOT IN ('supersonic', 'wing'))
               OR (pending_plan IS NOT NULL AND pending_plan NOT IN ('supersonic', 'wing'))
        ) THEN
            RAISE EXCEPTION 'Refusing to narrow subscriptions.plan: group/bundle plan rows exist';
        END IF;
    END IF;
END;
$$;

ALTER TABLE subscriptions
    DROP CONSTRAINT IF EXISTS subscriptions_plan_check,
    DROP CONSTRAINT IF EXISTS subscriptions_pending_plan_check;

ALTER TABLE subscriptions
    ALTER COLUMN plan TYPE VARCHAR(16),
    ALTER COLUMN pending_plan TYPE VARCHAR(16);

ALTER TABLE subscriptions
    ADD CONSTRAINT subscriptions_plan_check CHECK (plan IN ('supersonic', 'wing')),
    ADD CONSTRAINT subscriptions_pending_plan_check CHECK (pending_plan IN ('supersonic', 'wing'));
