SET LOCAL lock_timeout = '5s';

ALTER TABLE redemption_codes
    VALIDATE CONSTRAINT redemption_codes_target_user_id_fkey;

ALTER TABLE promo_campaign_deliveries
    VALIDATE CONSTRAINT promo_campaign_deliveries_user_id_fkey,
    VALIDATE CONSTRAINT promo_campaign_deliveries_code_id_fkey;
