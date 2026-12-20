-- 000258_authority_outbox.up.sql
-- Outbox of signed requests to the account authority. Each request is signed
-- once, stored here, and then sent from the stored bytes, so every retry is
-- byte-identical and the authority never receives bytes that are not already
-- stored (design: docs/superpowers/specs/2026-12-18-authority-client-outbox-design.md,
-- section 3 decision 5 and section 5).
--
-- No foreign key on account_id: a row must exist before the users row
-- (registration) and outlive it (erasure). (account_id, request_id) is the
-- authority's deduplication key.
--
-- Dormant: nothing in cmd/server or internal/api uses this table yet.
CREATE TABLE IF NOT EXISTS authority_outbox (
    account_id       UUID        NOT NULL,
    request_id       UUID        NOT NULL,
    endpoint         TEXT        NOT NULL
                         CONSTRAINT authority_outbox_endpoint_check
                         CHECK (endpoint IN ('transactions', 'device-transactions')),
    lane             TEXT        NOT NULL
                         CONSTRAINT authority_outbox_lane_check
                         CHECK (lane IN ('main', 'registration')),
    op               TEXT        NOT NULL
                         CONSTRAINT authority_outbox_op_check
                         CHECK (char_length(op) BETWEEN 1 AND 32 AND op ~ '^[a-z_]+$'),
    -- The exact submit bytes. 32768 is authoritycontract.CapSubmit; the
    -- authority's device endpoint takes at most 16384 (send.DeviceRequestCap).
    body             BYTEA       NOT NULL,
    intent_digest    BYTEA       NOT NULL
                         CONSTRAINT authority_outbox_intent_digest_check
                         CHECK (octet_length(intent_digest) = 48),
    state            TEXT        NOT NULL DEFAULT 'pending'
                         CONSTRAINT authority_outbox_state_check
                         CHECK (state IN ('pending', 'committed', 'refused', 'rejected', 'conflict')),
    -- The recorded response. 40960 is authoritycontract.CapBundle, the cap on
    -- an authority response. Present exactly when the row is resolved.
    outcome          BYTEA       NULL
                         CONSTRAINT authority_outbox_outcome_len_check
                         CHECK (outcome IS NULL OR octet_length(outcome) BETWEEN 1 AND 40960),
    attempts         INTEGER     NOT NULL DEFAULT 0
                         CONSTRAINT authority_outbox_attempts_check
                         CHECK (attempts >= 0),
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claimed_until    TIMESTAMPTZ NULL,
    -- A short fixed class name from the worker, never an error's text.
    last_error_class VARCHAR(32) NULL
                         CONSTRAINT authority_outbox_last_error_class_check
                         CHECK (last_error_class IS NULL OR last_error_class ~ '^[a-z_]{1,32}$'),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at      TIMESTAMPTZ NULL,
    CONSTRAINT authority_outbox_pkey PRIMARY KEY (account_id, request_id),
    CONSTRAINT authority_outbox_body_check
        CHECK (octet_length(body) BETWEEN 1 AND
               CASE endpoint WHEN 'transactions' THEN 32768 WHEN 'device-transactions' THEN 16384 ELSE 0 END),
    CONSTRAINT authority_outbox_outcome_state_check
        CHECK ((outcome IS NULL) = (state = 'pending')),
    CONSTRAINT authority_outbox_resolved_state_check
        CHECK ((resolved_at IS NULL) = (state = 'pending'))
);

-- Plain CREATE INDEX, not CONCURRENTLY: the table is created in this same
-- migration and is empty, so the index build takes no meaningful lock and the
-- file stays one transaction.
CREATE INDEX IF NOT EXISTS idx_authority_outbox_pending_next_attempt
    ON authority_outbox (next_attempt_at)
    WHERE state = 'pending';

-- A resolved row is final: once its state leaves 'pending', no UPDATE may
-- touch it again. The client's own updates already match only pending rows;
-- this holds the rule against any other UPDATE the runtime role's column
-- grants would allow, such as rewriting a recorded outcome or reopening a row.
-- The function and the trigger belong to the migration owner, and the runtime
-- role holds no TRIGGER privilege and does not own the table, so it can
-- neither drop nor disable them.
CREATE OR REPLACE FUNCTION authority_outbox_resolved_is_final()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'authority_outbox: a resolved row is final'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_authority_outbox_resolved_is_final
    BEFORE UPDATE ON authority_outbox
    FOR EACH ROW
    EXECUTE FUNCTION authority_outbox_resolved_is_final();

-- Privileges. 000229 set default privileges that give the runtime group
-- SELECT, INSERT, UPDATE and DELETE on every table the owner creates, so the
-- table starts with more than decision 5 allows. Remove all of it, then grant
-- back exactly what the design names. The grants are column-level: a
-- table-wide UPDATE grant would override a column REVOKE. Revoking at table
-- level also clears any column-level privileges for that role.
--
-- This guards only against a compromise of the runtime role's SQL access. A
-- writer with DDL (the owner, or anyone who can GRANT) is out of scope here;
-- against that writer the signature carried in the stored request bytes is
-- the control.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    REVOKE ALL ON TABLE authority_outbox FROM PUBLIC;
    EXECUTE format('REVOKE ALL ON TABLE authority_outbox FROM %I', rt);
    EXECUTE format('GRANT SELECT ON TABLE authority_outbox TO %I', rt);
    -- Column-level INSERT: a new row's state, outcome and timing columns take
    -- their defaults, so the runtime role cannot insert a row already resolved.
    EXECUTE format('GRANT INSERT (account_id, request_id, endpoint, lane, op, body, intent_digest) '
                   'ON TABLE authority_outbox TO %I', rt);
    EXECUTE format('GRANT UPDATE (state, outcome, attempts, next_attempt_at, claimed_until, last_error_class, resolved_at) '
                   'ON TABLE authority_outbox TO %I', rt);
END
$$;

-- Check by effective privilege, whatever its source (direct, PUBLIC, a role
-- membership or a default privilege), for the group and the login role.
DO $$
DECLARE
    h text := left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
    r text;
    c text;
BEGIN
    -- Every role the runtime can act as, including the audit role it may SET
    -- ROLE to (000229), must hold nothing table-wide or destructive, and must
    -- not be able to insert or update a column outside its column set.
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h, 'concord_admin_rt_' || h] LOOP
        IF has_table_privilege(r, 'public.authority_outbox', 'DELETE')
           OR has_table_privilege(r, 'public.authority_outbox', 'TRUNCATE')
           OR has_table_privilege(r, 'public.authority_outbox', 'TRIGGER')
           OR has_table_privilege(r, 'public.authority_outbox', 'REFERENCES')
           OR has_table_privilege(r, 'public.authority_outbox', 'INSERT')
           OR has_table_privilege(r, 'public.authority_outbox', 'UPDATE') THEN
            RAISE EXCEPTION 'runtime role set holds a table-wide or destructive privilege on authority_outbox'
                USING ERRCODE = '55000';
        END IF;
        FOREACH c IN ARRAY ARRAY['account_id', 'request_id', 'endpoint', 'lane', 'op',
                                 'body', 'intent_digest', 'created_at'] LOOP
            IF has_column_privilege(r, 'public.authority_outbox', c, 'UPDATE') THEN
                RAISE EXCEPTION 'runtime role set can update an immutable authority_outbox column'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
        FOREACH c IN ARRAY ARRAY['state', 'outcome', 'attempts', 'next_attempt_at',
                                 'claimed_until', 'last_error_class', 'created_at', 'resolved_at'] LOOP
            IF has_column_privilege(r, 'public.authority_outbox', c, 'INSERT') THEN
                RAISE EXCEPTION 'runtime role set can insert a defaulted authority_outbox column'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
    END LOOP;
    -- The group and the login role must hold exactly what the client needs.
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h] LOOP
        IF NOT has_table_privilege(r, 'public.authority_outbox', 'SELECT') THEN
            RAISE EXCEPTION 'runtime role set cannot read authority_outbox'
                USING ERRCODE = '55000';
        END IF;
        FOREACH c IN ARRAY ARRAY['account_id', 'request_id', 'endpoint', 'lane', 'op',
                                 'body', 'intent_digest'] LOOP
            IF NOT has_column_privilege(r, 'public.authority_outbox', c, 'INSERT') THEN
                RAISE EXCEPTION 'runtime role set cannot insert an authority_outbox request column'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
        FOREACH c IN ARRAY ARRAY['state', 'outcome', 'attempts', 'next_attempt_at',
                                 'claimed_until', 'last_error_class', 'resolved_at'] LOOP
            IF NOT has_column_privilege(r, 'public.authority_outbox', c, 'UPDATE') THEN
                RAISE EXCEPTION 'runtime role set cannot update a mutable authority_outbox column'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
    END LOOP;
END
$$;
