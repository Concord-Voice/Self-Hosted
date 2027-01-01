SET LOCAL lock_timeout = '3s';

ALTER TABLE redemption_codes
    ADD COLUMN IF NOT EXISTS target_user_id UUID NULL;

ALTER TABLE redemption_codes
    ADD CONSTRAINT redemption_codes_target_user_id_fkey
        FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID;
