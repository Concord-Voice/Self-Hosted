-- 000288_authority_realms.down.sql
-- Drops the record of used account authority realms. The next up records the
-- server id, so the next authority setup takes a new realm. Any other realm is
-- forgotten, which is safe: a new realm is random, so only the server id could
-- be taken again.
-- A failed down leaves 287 dirty with the schema still at 288: confirm that
-- authority_realms exists, then force 288, never 287.
SET LOCAL lock_timeout = '3s';

DROP TABLE IF EXISTS authority_realms;
