-- 000288_authority_realms.down.sql
-- Drops the record of used account authority realms. The next up records the
-- realms that account_key_bindings still names and the server id, so the next
-- authority setup takes a new realm. Any other realm is forgotten, which is
-- safe: a new realm is random, so only the server id could be taken again.
SET LOCAL lock_timeout = '3s';

DROP TABLE IF EXISTS authority_realms;
