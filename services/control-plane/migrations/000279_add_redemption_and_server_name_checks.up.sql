-- Add NOT VALID check constraints for redemption code limits and server names
-- so new writes are guarded without scanning existing rows.
SET LOCAL lock_timeout = '5s';

ALTER TABLE redemption_codes
    ADD CONSTRAINT chk_redemption_codes_single_use_max_redemptions
        CHECK (NOT single_use OR (max_redemptions IS NOT NULL AND max_redemptions = 1)) NOT VALID,
    ADD CONSTRAINT chk_redemption_codes_max_redemptions_positive
        CHECK (max_redemptions IS NULL OR max_redemptions >= 1) NOT VALID;

ALTER TABLE servers
    ADD CONSTRAINT chk_servers_name_valid
        CHECK (
            name !~ E'[\u0001-\u001f\u007f-\u009f\u2028\u2029]'
            AND name = btrim(name)
            AND char_length(name) BETWEEN 3 AND 100
        ) NOT VALID;
