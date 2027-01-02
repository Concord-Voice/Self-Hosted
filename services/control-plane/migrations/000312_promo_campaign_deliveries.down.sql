SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regclass('promo_campaign_deliveries') IS NOT NULL THEN
        LOCK TABLE promo_campaign_deliveries IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM promo_campaign_deliveries WHERE status = 'sent') THEN
            RAISE EXCEPTION 'refusing to drop promo_campaign_deliveries with sent audit rows'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
END
$$;

DROP TABLE IF EXISTS promo_campaign_deliveries;
