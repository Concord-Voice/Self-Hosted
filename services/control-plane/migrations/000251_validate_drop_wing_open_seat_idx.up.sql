SET LOCAL lock_timeout = '3s';

ALTER TABLE subscription_seats
    VALIDATE CONSTRAINT subscription_seats_state_check,
    VALIDATE CONSTRAINT subscription_seats_end_reason_check,
    VALIDATE CONSTRAINT subscription_seats_active_check,
    VALIDATE CONSTRAINT subscription_seats_leaving_check,
    VALIDATE CONSTRAINT subscription_seats_terminal_check;

-- Replaced by idx_subscription_seats_open_holder (000252) and idx_subscription_seats_active_leaving (000253).
-- squawk-ignore require-concurrent-index-deletion
DROP INDEX IF EXISTS idx_subscription_seats_open_per_subscription;
-- squawk-ignore require-concurrent-index-deletion
DROP INDEX IF EXISTS idx_subscription_seats_active_holder;
