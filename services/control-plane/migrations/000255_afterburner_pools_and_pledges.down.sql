SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regclass('public.servers') IS NOT NULL THEN
        IF EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = 'servers'
              AND column_name = 'allow_afterburner'
        ) THEN
            LOCK TABLE servers IN ACCESS EXCLUSIVE MODE;
            IF EXISTS (SELECT 1 FROM servers WHERE allow_afterburner = TRUE) THEN
                RAISE EXCEPTION 'Refusing to drop servers.allow_afterburner: servers have allow_afterburner enabled';
            END IF;
        END IF;
    END IF;

    IF to_regclass('public.server_subscriptions') IS NOT NULL THEN
        IF EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = 'server_subscriptions'
              AND column_name = 'afterburner_pool_id'
        ) THEN
            LOCK TABLE server_subscriptions IN ACCESS EXCLUSIVE MODE;
            IF EXISTS (SELECT 1 FROM server_subscriptions WHERE afterburner_pool_id IS NOT NULL) THEN
                RAISE EXCEPTION 'Refusing to drop server_subscriptions.afterburner_pool_id: rows remain';
            END IF;
        END IF;
    END IF;

    IF to_regclass('public.afterburner_stripe_outbox') IS NOT NULL THEN
        LOCK TABLE afterburner_stripe_outbox IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM afterburner_stripe_outbox) THEN
            RAISE EXCEPTION 'Refusing to drop afterburner_stripe_outbox: rows remain';
        END IF;
    END IF;

    IF to_regclass('public.afterburner_pledges') IS NOT NULL THEN
        LOCK TABLE afterburner_pledges IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM afterburner_pledges) THEN
            RAISE EXCEPTION 'Refusing to drop afterburner_pledges: rows remain';
        END IF;
    END IF;

    IF to_regclass('public.afterburner_pools') IS NOT NULL THEN
        LOCK TABLE afterburner_pools IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM afterburner_pools) THEN
            RAISE EXCEPTION 'Refusing to drop afterburner_pools: rows remain';
        END IF;
    END IF;
END;
$$;

ALTER TABLE server_subscriptions
    DROP CONSTRAINT IF EXISTS server_subscriptions_afterburner_pool_check,
    DROP CONSTRAINT IF EXISTS server_subscriptions_afterburner_pool_id_fkey;

ALTER TABLE server_subscriptions
    DROP COLUMN IF EXISTS afterburner_pool_id;

DROP TABLE IF EXISTS afterburner_stripe_outbox;
DROP TABLE IF EXISTS afterburner_pledges;
DROP TABLE IF EXISTS afterburner_pools;

ALTER TABLE servers
    DROP COLUMN IF EXISTS allow_afterburner;
