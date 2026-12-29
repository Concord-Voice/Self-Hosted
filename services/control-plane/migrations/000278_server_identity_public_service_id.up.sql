-- squawk-ignore adding-field-with-default
ALTER TABLE server_identity
    ADD COLUMN IF NOT EXISTS public_service_id UUID NOT NULL DEFAULT gen_random_uuid();
