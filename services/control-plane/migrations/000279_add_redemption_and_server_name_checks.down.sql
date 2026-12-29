-- Drop check constraints added by 000279 in canonical table order.
SET LOCAL lock_timeout = '5s';

ALTER TABLE redemption_codes
    DROP CONSTRAINT IF EXISTS chk_redemption_codes_single_use_max_redemptions,
    DROP CONSTRAINT IF EXISTS chk_redemption_codes_max_redemptions_positive;

ALTER TABLE servers
    DROP CONSTRAINT IF EXISTS chk_servers_name_valid;
