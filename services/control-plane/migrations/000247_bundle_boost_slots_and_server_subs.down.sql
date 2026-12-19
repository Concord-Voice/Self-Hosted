SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regclass('public.server_subscriptions') IS NOT NULL THEN
        LOCK TABLE server_subscriptions IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (
            SELECT 1 FROM server_subscriptions
            WHERE source IN ('bundle_slot', 'afterburner')
        ) THEN
            RAISE EXCEPTION 'Refusing to drop bundle_slot support: bundle_slot or afterburner server_subscriptions rows remain';
        END IF;
    END IF;

    IF to_regclass('public.bundle_boost_slot_requests') IS NOT NULL THEN
        LOCK TABLE bundle_boost_slot_requests IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM bundle_boost_slot_requests) THEN
            RAISE EXCEPTION 'Refusing to drop bundle_boost_slot_requests: rows remain';
        END IF;
    END IF;

    IF to_regclass('public.bundle_boost_slots') IS NOT NULL THEN
        LOCK TABLE bundle_boost_slots IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM bundle_boost_slots) THEN
            RAISE EXCEPTION 'Refusing to drop bundle_boost_slots: rows remain';
        END IF;
    END IF;
END;
$$;

ALTER TABLE server_subscriptions
    DROP CONSTRAINT IF EXISTS server_subscriptions_bundle_slot_check,
    DROP CONSTRAINT IF EXISTS server_subscriptions_source_check;

ALTER TABLE server_subscriptions
    DROP COLUMN IF EXISTS bundle_slot_id;

ALTER TABLE server_subscriptions
    ADD CONSTRAINT server_subscriptions_source_check
        CHECK (source IN ('stripe', 'code'));

DROP TABLE IF EXISTS bundle_boost_slot_requests;
DROP TABLE IF EXISTS bundle_boost_slots;
