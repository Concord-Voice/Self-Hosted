-- 000306_expire_authority_requests.down.sql
-- Deleted requests do not come back. The authority had answered them all.
SET LOCAL lock_timeout = '3s';

DROP FUNCTION public.expire_authority_requests();
