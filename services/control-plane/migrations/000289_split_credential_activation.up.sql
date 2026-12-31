-- 000289_split_credential_activation.up.sql
-- From this version on the server creates split credentials (ADR-0051). An
-- older server cannot sign those accounts in. It does not have this file, so it
-- refuses to start on this schema.
--
-- The CHECKs of 000261 held for every write since then, and the column defaults
-- satisfy them on every older row. VALIDATE only reads, and takes no lock that
-- blocks reads or writes.
SET LOCAL lock_timeout = '3s';

ALTER TABLE users VALIDATE CONSTRAINT users_credential_protocol_check;
ALTER TABLE users VALIDATE CONSTRAINT users_credential_shape;
