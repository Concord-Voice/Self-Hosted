-- 000260_account_key_bindings.up.sql
-- The control plane's record of an account's E2EE key enrollment with the
-- account authority, and a fence that keeps a bound key from changing (design:
-- docs/superpowers/specs/2026-12-22-authority-enroll-new-design.md, section 4).
--
-- One row per account, written at sign-up while the authority client is
-- configured (status 'unenrolled', registered_at set: the registration
-- marker). No backfill: an account with no row reads 'unenrolled' and has no
-- marker.
--
-- The bound statuses are 'pending', 'active' and 'blocked'. While a binding is
-- bound, the fence trigger refuses a change of public_keys.public_key,
-- key_version or user_id, and a second key row. 'suspended' is reserved and
-- never written.
--
-- Apply before the binary: sign-up writes the marker. The inline foreign key
-- takes SHARE ROW EXCLUSIVE on users, then CREATE TRIGGER takes the same on
-- public_keys, so users is locked first, under the 3 s timeout below.
--
-- The runtime's grants on the new table come from default privileges (000229).
-- Nothing is granted to current_user. The trigger function is not SECURITY
-- DEFINER: it runs as the writer, whose UPDATE right covers its FOR SHARE read.
SET LOCAL lock_timeout = '3s';

CREATE TABLE account_key_bindings (
    user_id                 UUID        PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    status                  TEXT        NOT NULL
                                CONSTRAINT account_key_bindings_status_check
                                CHECK (status IN ('unenrolled', 'pending', 'active', 'blocked',
                                                  'superseded', 'suspended')),
    -- The registration marker. NULL means none.
    registered_at           TIMESTAMPTZ,
    realm_id                UUID,
    request_id              UUID,
    intent_digest           BYTEA
                                CONSTRAINT account_key_bindings_intent_digest_check
                                CHECK (octet_length(intent_digest) = 48),
    root_digest             BYTEA
                                CONSTRAINT account_key_bindings_root_digest_check
                                CHECK (octet_length(root_digest) = 48),
    ek_binding_digest       BYTEA
                                CONSTRAINT account_key_bindings_ek_binding_digest_check
                                CHECK (octet_length(ek_binding_digest) = 48),
    -- public_keys.key_version at submit.
    key_version             INTEGER,
    -- The signed evidence's value: SHA-384 of users.credential_epoch, or the
    -- empty string for a NULL epoch.
    credential_epoch_digest BYTEA,
    receipt                 TEXT        NOT NULL DEFAULT 'none'
                                CONSTRAINT account_key_bindings_receipt_check
                                CHECK (receipt IN ('none', 'unverified', 'superseded', 'verified', 'refused')),
    blocked_reason          TEXT
                                CONSTRAINT account_key_bindings_blocked_reason_check
                                CHECK (blocked_reason IN ('credential_moved', 'key_moved',
                                                          'receipt_mismatch', 'request_conflict')),
    activated_at            TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- An unenrolled row carries no request and no receipt.
    CONSTRAINT account_key_bindings_unenrolled_shape CHECK (
        status <> 'unenrolled' OR (
            realm_id IS NULL AND request_id IS NULL AND intent_digest IS NULL
            AND root_digest IS NULL AND ek_binding_digest IS NULL AND key_version IS NULL
            AND credential_epoch_digest IS NULL AND receipt = 'none')),
    -- A bound row carries every request field.
    CONSTRAINT account_key_bindings_bound_shape CHECK (
        status NOT IN ('pending', 'active', 'blocked') OR (
            realm_id IS NOT NULL AND request_id IS NOT NULL AND intent_digest IS NOT NULL
            AND root_digest IS NOT NULL AND ek_binding_digest IS NOT NULL
            AND key_version IS NOT NULL AND credential_epoch_digest IS NOT NULL)),
    CONSTRAINT account_key_bindings_active_shape CHECK (
        status <> 'active' OR (activated_at IS NOT NULL AND receipt = 'verified')),
    -- Only a blocked row has a reason, and every blocked row has one.
    CONSTRAINT account_key_bindings_blocked_reason_shape CHECK (
        (status = 'blocked') = (blocked_reason IS NOT NULL)),
    CONSTRAINT account_key_bindings_epoch_digest_len CHECK (
        credential_epoch_digest IS NULL OR octet_length(credential_epoch_digest) IN (0, 48))
);

-- The re-verify sweep's queue. Plain CREATE INDEX: the table is new and empty.
CREATE INDEX idx_account_key_bindings_unverified
    ON account_key_bindings (updated_at)
    WHERE status = 'pending' AND receipt = 'unverified';

-- The fence. It reads the binding of NEW.user_id, and on UPDATE also of
-- OLD.user_id, FOR SHARE, so it waits out a transaction that is moving the
-- binding instead of reading the old status. The read does not filter on the
-- status: a filter would test the old row version and skip the lock.
--
-- The function's own lock_timeout bounds that wait to 3 s and is restored when
-- the call returns. The refusal's message is fixed and carries no key bytes.
CREATE FUNCTION account_key_binding_fence()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
SET lock_timeout = '3s'
AS $$
DECLARE
    old_user_id    UUID;
    binding_status TEXT;
    bound          BOOLEAN := FALSE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.public_key, NEW.key_version, NEW.user_id)
           IS NOT DISTINCT FROM (OLD.public_key, OLD.key_version, OLD.user_id) THEN
            RETURN NEW;
        END IF;
        old_user_id := OLD.user_id;
    END IF;

    FOR binding_status IN
        SELECT b.status
          FROM account_key_bindings b
         WHERE b.user_id IN (NEW.user_id, old_user_id)
         ORDER BY b.user_id
           FOR SHARE
    LOOP
        IF binding_status IN ('pending', 'active', 'blocked') THEN
            bound := TRUE;
        END IF;
    END LOOP;

    IF NOT bound THEN
        RETURN NEW;
    END IF;

    -- A bound account keeps exactly one key row.
    IF TG_OP = 'INSERT' AND NOT EXISTS (
        SELECT 1 FROM public_keys pk WHERE pk.user_id = NEW.user_id) THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'account_key_binding_fence' USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER account_key_binding_fence
    BEFORE INSERT OR UPDATE ON public_keys
    FOR EACH ROW EXECUTE FUNCTION account_key_binding_fence();

-- ALWAYS, so session_replication_role = replica cannot skip it (as in 000189).
-- A table owner can still DISABLE TRIGGER; that is the accepted boundary.
ALTER TABLE public_keys ENABLE ALWAYS TRIGGER account_key_binding_fence;
