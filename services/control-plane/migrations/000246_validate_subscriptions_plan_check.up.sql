SET LOCAL lock_timeout = '3s';

ALTER TABLE subscriptions VALIDATE CONSTRAINT subscriptions_plan_check;
ALTER TABLE subscriptions VALIDATE CONSTRAINT subscriptions_pending_plan_check;
