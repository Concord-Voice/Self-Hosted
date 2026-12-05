-- 000213_billing_grace_settlements.up.sql
-- One settlement per Stripe subscription that ended while an invoice was
-- unpaid (spec docs/superpowers/specs/2026-12-04-grace-invoices-design.md §5.6).
--
-- Reconcile inserts a row when a subscription is canceled, or past_due/unpaid
-- with a cancel requested. A repeat insert on an undecided row adds one to
-- enqueues, so the worker deletes an undecided row only when no reconcile
-- queued it again while the worker read Stripe. The settlement worker
-- records its decision before any Stripe write, then voids, cancels or
-- prorates with idempotency keys and stamps completed_at.
--
-- No user_id and no foreign key, like billing_erasure_outbox: Stripe ids only.
-- The exit-evidence CHECK refuses a 7-day exit the rule would not grant, and
-- refuses any exit on a backfill row.
--
-- The backfill queues every Stripe subscription already canceled before this
-- deploy; those rows can only void post-grace invoices, never exit.
CREATE TABLE billing_grace_settlements (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    stripe_subscription_id TEXT NOT NULL UNIQUE,
    stripe_customer_id     TEXT NOT NULL,
    origin                 VARCHAR(16) NOT NULL DEFAULT 'event'
                               CONSTRAINT billing_grace_settlements_origin_check
                               CHECK (origin IN ('event', 'backfill')),
    decision               VARCHAR(16) NULL
                               CONSTRAINT billing_grace_settlements_decision_check
                               CHECK (decision IN ('exit', 'void_post_grace', 'prorate_annual', 'none')),
    grace_invoice_id       TEXT NULL,
    first_failed_at        TIMESTAMPTZ NULL,
    cancel_requested_at    TIMESTAMPTZ NULL,
    decided_at             TIMESTAMPTZ NULL,
    completed_at           TIMESTAMPTZ NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts               INTEGER NOT NULL DEFAULT 0
                               CONSTRAINT billing_grace_settlements_attempts_check CHECK (attempts >= 0),
    next_attempt_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error_class       VARCHAR(32) NULL,
    enqueues               INTEGER NOT NULL DEFAULT 1
                               CONSTRAINT billing_grace_settlements_enqueues_check CHECK (enqueues >= 1),
    CONSTRAINT billing_grace_settlements_decided_check
        CHECK ((decision IS NULL) = (decided_at IS NULL)),
    CONSTRAINT billing_grace_settlements_completed_check
        CHECK (completed_at IS NULL OR decision IS NOT NULL),
    CONSTRAINT billing_grace_settlements_exit_evidence_check
        CHECK (decision IS DISTINCT FROM 'exit' OR (
            origin = 'event'
            AND grace_invoice_id IS NOT NULL
            AND first_failed_at IS NOT NULL
            AND cancel_requested_at IS NOT NULL
            AND cancel_requested_at >= first_failed_at
            AND cancel_requested_at - first_failed_at <= INTERVAL '7 days'))
);

-- Plain CREATE INDEX: the table is created in this same file and is empty
-- until the backfill below.
CREATE INDEX idx_billing_grace_settlements_due
    ON billing_grace_settlements (next_attempt_at) WHERE completed_at IS NULL;
CREATE INDEX idx_billing_grace_settlements_customer
    ON billing_grace_settlements (stripe_customer_id);

INSERT INTO billing_grace_settlements (stripe_subscription_id, stripe_customer_id, origin)
SELECT stripe_subscription_id, stripe_customer_id, 'backfill'
  FROM subscriptions
 WHERE source = 'stripe'
   AND status = 'canceled'
   AND stripe_subscription_id IS NOT NULL
ON CONFLICT (stripe_subscription_id) DO NOTHING;
