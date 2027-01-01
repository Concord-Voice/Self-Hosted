-- 000307_expire_local_recovery_tokens.down.sql
-- Deleted tokens do not come back. They had already ended.
SET LOCAL lock_timeout = '3s';

DROP FUNCTION public.expire_local_recovery_tokens();
