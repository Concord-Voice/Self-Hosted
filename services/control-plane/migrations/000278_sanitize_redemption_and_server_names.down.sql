-- 000278_sanitize_redemption_and_server_names.down.sql
-- WARNING: this data normalization is intentionally irreversible because
-- prior redemption_codes limit/revocation state and unnormalized server names
-- (along with their derived search_document values) are not retained.
SELECT 1;
