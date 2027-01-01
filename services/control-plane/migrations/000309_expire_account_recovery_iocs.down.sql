-- 000309_expire_account_recovery_iocs.down.sql
-- Deleted reports do not come back, and shortened deadlines stay short.
SET LOCAL lock_timeout = '3s';

DROP FUNCTION public.expire_account_recovery_iocs();
