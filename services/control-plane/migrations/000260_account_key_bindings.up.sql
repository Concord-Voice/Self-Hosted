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
-- key_version or user_id, any new key row and any key delete, except the
-- delete that cascades from erasing the users row. 'suspended' is reserved
-- and never written.
--
-- A second trigger, on account_key_bindings itself, admits only the status
-- transitions the application performs, so a writer that may UPDATE status
-- cannot walk a bound binding out of the bound set, change the key and walk
-- it back. A pending binding leaves the bound set for 'unenrolled' only once
-- its authority_outbox row records a final 'refused' or 'rejected' outcome.
--
-- An unenrolled row may also hold the EK challenge (decision 25): the digest
-- of a nonce encrypted to the account's key, which the submit must answer.
-- The same trigger keeps it on unenrolled rows only.
--
-- What the database guarantees: these triggers stop an application bug or a
-- single stray writer from changing a bound key. They do not stop a runtime
-- that forges an outbox outcome (the runtime may write the outbox state):
-- such a runtime also holds the CAK and can sign for the account, which is
-- out of scope here.
--
-- Apply before the binary: sign-up writes the marker. The inline foreign key
-- takes SHARE ROW EXCLUSIVE on users, then CREATE TRIGGER takes the same on
-- public_keys, so users is locked first, under the 3 s timeout below.
--
-- The runtime's rights on the new table are narrowed below, by role name, in
-- the 000258 shape. Nothing is granted to current_user. The trigger function
-- is not SECURITY DEFINER: it runs as the writer, whose column UPDATE right
-- covers its FOR SHARE read.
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
    -- The EK challenge (decision 25): SHA-384 of the nonce the challenge route
    -- encrypted to the account's key, and when it stops counting. The submit
    -- needs the decrypted nonce, and its move to pending clears both.
    challenge_digest        BYTEA
                                CONSTRAINT account_key_bindings_challenge_digest_check
                                CHECK (octet_length(challenge_digest) = 48),
    challenge_expires_at    TIMESTAMPTZ,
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
        credential_epoch_digest IS NULL OR octet_length(credential_epoch_digest) IN (0, 48)),
    -- A challenge has both its digest and its expiry, or neither.
    CONSTRAINT account_key_bindings_challenge_shape CHECK (
        (challenge_digest IS NULL) = (challenge_expires_at IS NULL))
);

-- The re-verify sweep's queue. Plain CREATE INDEX: the table is new and empty.
CREATE INDEX idx_account_key_bindings_unverified
    ON account_key_bindings (updated_at)
    WHERE status = 'pending' AND receipt = 'unverified';

-- Privileges. 000229's default privileges give the runtime group SELECT,
-- INSERT, UPDATE and DELETE on every new table. Remove all of it, then grant
-- back what the application paths use, column by column (a table-wide UPDATE
-- would override a column REVOKE):
--   * SELECT: the key reads, the status reads and the locking reads.
--   * INSERT of the marker columns only: sign-up writes an unenrolled row, so
--     the runtime cannot insert a row that is already bound.
--   * UPDATE of every column but user_id, registered_at and created_at: the
--     submit, the receipt, the sweep and the supersede move the status and
--     the request fields, and the challenge route writes the challenge. The
--     marker is never rewritten.
--   * No DELETE: a binding leaves only with its user, by the foreign key's
--     cascade, which runs as the table owner.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    REVOKE ALL ON TABLE account_key_bindings FROM PUBLIC;
    EXECUTE format('REVOKE ALL ON TABLE account_key_bindings FROM %I', rt);
    EXECUTE format('GRANT SELECT ON TABLE account_key_bindings TO %I', rt);
    EXECUTE format('GRANT INSERT (user_id, status, registered_at) ON TABLE account_key_bindings TO %I', rt);
    EXECUTE format('GRANT UPDATE (status, realm_id, request_id, intent_digest, root_digest, ek_binding_digest, '
                   'key_version, credential_epoch_digest, receipt, blocked_reason, activated_at, '
                   'challenge_digest, challenge_expires_at, updated_at) '
                   'ON TABLE account_key_bindings TO %I', rt);
END
$$;

-- Check by effective privilege, whatever its source, for the group, the login
-- role and the audit role the runtime may SET ROLE to (000229).
DO $$
DECLARE
    h text := left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    r text;
    c text;
BEGIN
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h, 'concord_admin_rt_' || h] LOOP
        IF has_table_privilege(r, 'account_key_bindings', 'DELETE')
           OR has_table_privilege(r, 'account_key_bindings', 'TRUNCATE')
           OR has_table_privilege(r, 'account_key_bindings', 'TRIGGER')
           OR has_table_privilege(r, 'account_key_bindings', 'REFERENCES')
           OR has_table_privilege(r, 'account_key_bindings', 'INSERT')
           OR has_table_privilege(r, 'account_key_bindings', 'UPDATE') THEN
            RAISE EXCEPTION 'runtime role set holds a table-wide or destructive privilege on account_key_bindings'
                USING ERRCODE = '55000';
        END IF;
        FOREACH c IN ARRAY ARRAY['user_id', 'registered_at', 'created_at'] LOOP
            IF has_column_privilege(r, 'account_key_bindings', c, 'UPDATE') THEN
                RAISE EXCEPTION 'runtime role set can update an immutable account_key_bindings column'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
        FOREACH c IN ARRAY ARRAY['realm_id', 'request_id', 'intent_digest', 'root_digest',
                                 'ek_binding_digest', 'key_version', 'credential_epoch_digest',
                                 'receipt', 'blocked_reason', 'activated_at', 'challenge_digest',
                                 'challenge_expires_at', 'created_at', 'updated_at'] LOOP
            IF has_column_privilege(r, 'account_key_bindings', c, 'INSERT') THEN
                RAISE EXCEPTION 'runtime role set can insert a request column of account_key_bindings'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
    END LOOP;
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h] LOOP
        IF NOT has_table_privilege(r, 'account_key_bindings', 'SELECT') THEN
            RAISE EXCEPTION 'runtime role set cannot read account_key_bindings'
                USING ERRCODE = '55000';
        END IF;
        FOREACH c IN ARRAY ARRAY['user_id', 'status', 'registered_at'] LOOP
            IF NOT has_column_privilege(r, 'account_key_bindings', c, 'INSERT') THEN
                RAISE EXCEPTION 'runtime role set cannot write the registration marker'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
        FOREACH c IN ARRAY ARRAY['status', 'realm_id', 'request_id', 'intent_digest', 'root_digest',
                                 'ek_binding_digest', 'key_version', 'credential_epoch_digest',
                                 'receipt', 'blocked_reason', 'activated_at', 'challenge_digest',
                                 'challenge_expires_at', 'updated_at'] LOOP
            IF NOT has_column_privilege(r, 'account_key_bindings', c, 'UPDATE') THEN
                RAISE EXCEPTION 'runtime role set cannot update a mutable account_key_bindings column'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
    END LOOP;
END
$$;

-- The transition guard. The runtime may UPDATE status (the submit, the
-- receipt, the sweep and the account reset move it), so the trigger admits
-- only the transitions of those flows (spec section 5):
--   INSERT                        'unenrolled' only: the registration marker
--   unenrolled -> pending         the submit
--   pending    -> active          the receipt or the sweep: verified
--   pending    -> blocked         a mismatch, a moved key or epoch, a conflict
--   pending    -> unenrolled      the authority refused or rejected the submit:
--                                 only when the outbox row for (user_id,
--                                 OLD.request_id, 'enroll_new') holds that
--                                 final state
--   pending, active, blocked
--              -> superseded      the account reset
-- An UPDATE that keeps the status passes (the receipt column, updated_at),
-- except that a pending row's receipt never returns from 'unverified' or
-- 'superseded' to 'none'. While a binding stays bound (a same-status UPDATE,
-- pending -> active, pending -> blocked) its request fields (realm_id,
-- request_id, the three digests, key_version, credential_epoch_digest) are
-- fixed: only unenrolled -> pending sets them, and only the move out of the
-- bound set may clear them. Otherwise a writer could repoint request_id at an
-- older refused request and then demote. Every other change raises, notably
-- active or blocked -> unenrolled and any move out of superseded. Nothing
-- reaches the reserved 'suspended'. The message is fixed and carries no row
-- values.
--
-- The EK challenge (decision 25) lives only on an unenrolled row: a row in
-- any other status must hold a NULL challenge_digest and challenge_expires_at,
-- so unenrolled -> pending must clear them and a challenge is used once. The
-- challenge columns change only on a row that was unenrolled; a demote to
-- unenrolled cannot set one.
--
-- The outbox read takes no lock. The receipt records the outcome
-- (RecordOutcomeTx) in the same transaction before it demotes the binding, so
-- it sees its own write, and it already holds the outbox row before the
-- binding, the order of spec section 6. A locking read here would take the
-- outbox row after the binding row, against that order, so the read is plain
-- instead: an outcome another transaction has not committed is not seen, and
-- the demote is refused, which fails closed.
CREATE FUNCTION account_key_binding_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
SET lock_timeout = '3s'
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status = 'unenrolled' THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'account_key_binding_transition' USING ERRCODE = 'restrict_violation';
    END IF;

    IF (NEW.status <> 'unenrolled'
        AND (NEW.challenge_digest IS NOT NULL OR NEW.challenge_expires_at IS NOT NULL))
       OR (OLD.status <> 'unenrolled'
           AND (NEW.challenge_digest, NEW.challenge_expires_at)
               IS DISTINCT FROM (OLD.challenge_digest, OLD.challenge_expires_at)) THEN
        RAISE EXCEPTION 'account_key_binding_transition' USING ERRCODE = 'restrict_violation';
    END IF;

    IF OLD.status IN ('pending', 'active', 'blocked')
       AND NEW.status IN ('pending', 'active', 'blocked')
       AND (NEW.realm_id, NEW.request_id, NEW.intent_digest, NEW.root_digest,
            NEW.ek_binding_digest, NEW.key_version, NEW.credential_epoch_digest)
           IS DISTINCT FROM
           (OLD.realm_id, OLD.request_id, OLD.intent_digest, OLD.root_digest,
            OLD.ek_binding_digest, OLD.key_version, OLD.credential_epoch_digest) THEN
        RAISE EXCEPTION 'account_key_binding_transition' USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.status = OLD.status THEN
        IF NOT (OLD.status = 'pending' AND OLD.receipt IN ('unverified', 'superseded')
                AND NEW.receipt = 'none') THEN
            RETURN NEW;
        END IF;
    ELSIF OLD.status = 'pending' AND NEW.status = 'unenrolled' THEN
        IF EXISTS (SELECT 1
                     FROM authority_outbox o
                    WHERE o.account_id = OLD.user_id
                      AND o.request_id = OLD.request_id
                      AND o.op = 'enroll_new'
                      AND o.state IN ('refused', 'rejected')) THEN
            RETURN NEW;
        END IF;
    ELSIF (OLD.status, NEW.status) IN (
              ('unenrolled', 'pending'),
              ('pending', 'active'),
              ('pending', 'blocked'),
              ('pending', 'superseded'),
              ('active', 'superseded'),
              ('blocked', 'superseded')) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'account_key_binding_transition' USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER account_key_binding_transition
    BEFORE INSERT OR UPDATE ON account_key_bindings
    FOR EACH ROW EXECUTE FUNCTION account_key_binding_transition();

-- ALWAYS, as for the fence below.
ALTER TABLE account_key_bindings ENABLE ALWAYS TRIGGER account_key_binding_transition;

-- The fence. It reads the binding of NEW.user_id, and on UPDATE or DELETE also
-- of OLD.user_id, FOR SHARE, so it waits out a transaction that is moving the
-- binding instead of reading the old status. The read does not filter on the
-- status: a filter would test the old row version and skip the lock. A binding
-- demoted earlier in the same transaction reads as its new status and passes.
--
-- While bound it refuses a key change, any INSERT and any DELETE: a DELETE
-- and a later INSERT would otherwise swap the bound key. The one DELETE it
-- lets through is the cascade from erasing the users row (decision 8): the
-- users row is already gone then, and the binding goes with it.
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
    new_user_id    UUID;
    binding_status TEXT;
BEGIN
    IF TG_OP = 'UPDATE'
       AND (NEW.public_key, NEW.key_version, NEW.user_id)
           IS NOT DISTINCT FROM (OLD.public_key, OLD.key_version, OLD.user_id) THEN
        RETURN NEW;
    END IF;
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        old_user_id := OLD.user_id;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        new_user_id := NEW.user_id;
    END IF;

    IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.user_id) THEN
        RETURN OLD;
    END IF;

    FOR binding_status IN
        SELECT b.status
          FROM account_key_bindings b
         WHERE b.user_id IN (new_user_id, old_user_id)
         ORDER BY b.user_id
           FOR SHARE
    LOOP
        IF binding_status IN ('pending', 'active', 'blocked') THEN
            RAISE EXCEPTION 'account_key_binding_fence' USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER account_key_binding_fence
    BEFORE INSERT OR UPDATE OR DELETE ON public_keys
    FOR EACH ROW EXECUTE FUNCTION account_key_binding_fence();

-- ALWAYS, so session_replication_role = replica cannot skip it (as in 000189).
-- A table owner can still DISABLE TRIGGER; that is the accepted boundary.
ALTER TABLE public_keys ENABLE ALWAYS TRIGGER account_key_binding_fence;
