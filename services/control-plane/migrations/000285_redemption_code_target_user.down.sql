SET LOCAL lock_timeout = '3s';

ALTER TABLE redemption_codes
    DROP CONSTRAINT IF EXISTS redemption_codes_target_user_id_fkey;

ALTER TABLE redemption_codes
    DROP COLUMN IF EXISTS target_user_id;
