SET LOCAL lock_timeout = '3s';

CREATE TABLE IF NOT EXISTS promo_campaign_deliveries (
    campaign_id      VARCHAR(64) NOT NULL,
    user_id          UUID        NOT NULL,
    code_id          UUID        NOT NULL,
    status           VARCHAR(16) NOT NULL
                         CONSTRAINT promo_campaign_deliveries_status_check
                         CHECK (status IN ('minted', 'sent', 'failed')),
    attempts         INT         NOT NULL DEFAULT 0
                         CONSTRAINT promo_campaign_deliveries_attempts_check
                         CHECK (attempts >= 0),
    last_error_class VARCHAR(64) NULL,
    sent_at          TIMESTAMPTZ NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (campaign_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_promo_campaign_deliveries_campaign_status
    ON promo_campaign_deliveries (campaign_id, status);

ALTER TABLE promo_campaign_deliveries
    ADD CONSTRAINT promo_campaign_deliveries_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID,
    ADD CONSTRAINT promo_campaign_deliveries_code_id_fkey
        FOREIGN KEY (code_id) REFERENCES redemption_codes(id) ON DELETE CASCADE NOT VALID;
