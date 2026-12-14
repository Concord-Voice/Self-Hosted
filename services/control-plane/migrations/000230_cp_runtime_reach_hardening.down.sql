-- 000230 down: restore only what 000229 granted. TEMPORARY returns to the
-- runtime group (never to PUBLIC), the reader is minted without an expiry
-- again and renew is dropped. Pinned search_path settings stay: their earlier
-- values are not recorded, and a pinned path changes no resolution.

DROP FUNCTION IF EXISTS public.concord_rt_ops_reader_renew();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)) THEN
        EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO %I', current_database(), 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32));
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION public.concord_rt_ops_reader_enable()
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    reader text := 'concord_ops_metrics_reader_' || md5(current_database());
    secret text := left(encode(sha512(convert_to(
        gen_random_uuid()::text || gen_random_uuid()::text ||
        gen_random_uuid()::text || gen_random_uuid()::text, 'UTF8')), 'hex'), 96);
BEGIN
    BEGIN
        EXECUTE format('ALTER ROLE %I LOGIN PASSWORD %L VALID UNTIL %L', reader, secret, 'infinity');
    EXCEPTION WHEN OTHERS THEN
        -- Never pass on SQLERRM: its context can carry the statement.
        RAISE EXCEPTION 'operations metrics reader activation refused'
            USING ERRCODE = '55000';
    END;
    RETURN secret;
END
$$;
