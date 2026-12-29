-- Validate redemption code and server name check constraints in a separate
-- transaction (SHARE UPDATE EXCLUSIVE) after 000279 releases its lock.
SET LOCAL lock_timeout = '5s';

ALTER TABLE redemption_codes
    VALIDATE CONSTRAINT chk_redemption_codes_single_use_max_redemptions,
    VALIDATE CONSTRAINT chk_redemption_codes_max_redemptions_positive;

ALTER TABLE servers
    VALIDATE CONSTRAINT chk_servers_name_valid;
