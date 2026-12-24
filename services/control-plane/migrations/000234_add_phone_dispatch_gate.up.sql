-- #658: durable, deployment-wide admission state for optional phone dispatch.
-- Keep this state independent from phone_mfa_operations. Operation rows may be
-- replaced on retry or removed with their account, while a stop must retain
-- its evidence until every permit is resolved.
CREATE TABLE phone_mfa_dispatch_gate (
    singleton       BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    revision        BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    admission_open  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE phone_mfa_dispatch_gate IS
    'Singleton durable admission state for optional phone dispatch.';
COMMENT ON COLUMN phone_mfa_dispatch_gate.revision IS
    'Monotonic closure/reopen revision used to bind dispatch permits.';
COMMENT ON COLUMN phone_mfa_dispatch_gate.admission_open IS
    'Whether new phone dispatch permits may be admitted.';

INSERT INTO phone_mfa_dispatch_gate (singleton, revision, admission_open)
VALUES (TRUE, 1, TRUE);

-- A permit authorizes one provider-start attempt. It deliberately has no
-- foreign key to the mutable phone operation or to an account.
CREATE TABLE phone_mfa_dispatch_permits (
    dispatch_id  UUID PRIMARY KEY,
    revision     BIGINT NOT NULL CHECK (revision > 0),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE phone_mfa_dispatch_permits IS
    'Unresolved phone dispatch permits retained until the provider-start authority is resolved.';
COMMENT ON COLUMN phone_mfa_dispatch_permits.dispatch_id IS
    'Opaque single-use permit identifier. It carries no account or destination data.';
