-- 000245_authority_outbox.up.sql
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
    -- The exact submit bytes. 32768 is authoritycontract.CapSubmit.
    body             BYTEA       NOT NULL
                         CONSTRAINT authority_outbox_body_check
                         CHECK (octet_length(body) BETWEEN 1 AND 32768),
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
                         CHECK (outcome IS NULL OR octet_length(outcome) <= 40960),
    attempts         INTEGER     NOT NULL DEFAULT 0
                         CONSTRAINT authority_outbox_attempts_check
                         CHECK (attempts >= 0),
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claimed_until    TIMESTAMPTZ NULL,
    last_error_class VARCHAR(32) NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at      TIMESTAMPTZ NULL,
    CONSTRAINT authority_outbox_pkey PRIMARY KEY (account_id, request_id),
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
    EXECUTE format('GRANT SELECT, INSERT ON TABLE authority_outbox TO %I', rt);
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
    FOREACH r IN ARRAY ARRAY['concord_rt_' || h, 'concord_app_' || h] LOOP
        IF NOT (has_table_privilege(r, 'public.authority_outbox', 'SELECT')
                AND has_table_privilege(r, 'public.authority_outbox', 'INSERT')) THEN
            RAISE EXCEPTION 'runtime role set cannot read and insert authority_outbox'
                USING ERRCODE = '55000';
        END IF;
        IF has_table_privilege(r, 'public.authority_outbox', 'DELETE')
           OR has_table_privilege(r, 'public.authority_outbox', 'TRUNCATE')
           OR has_table_privilege(r, 'public.authority_outbox', 'TRIGGER')
           OR has_table_privilege(r, 'public.authority_outbox', 'REFERENCES')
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
                                 'claimed_until', 'last_error_class', 'resolved_at'] LOOP
            IF NOT has_column_privilege(r, 'public.authority_outbox', c, 'UPDATE') THEN
                RAISE EXCEPTION 'runtime role set cannot update a mutable authority_outbox column'
                    USING ERRCODE = '55000';
            END IF;
        END LOOP;
    END LOOP;
END
$$;
