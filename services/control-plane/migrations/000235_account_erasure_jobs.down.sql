-- 000235_account_erasure_jobs.down.sql
-- Drops the account erasure job tables. Rollback refuses while any erasure is
-- pending: a job in flight holds a disabled account and the channels still to
-- fence, and dropping it would leave that account disabled and half erased.
-- Let the erasure worker finish every job, then run the down again.
SET LOCAL lock_timeout = '3s';

-- DROP TABLE takes ACCESS EXCLUSIVE on users and channels to remove the
-- foreign-key triggers, so take them first, in the canonical users ->
-- channels -> erasure job order. The job tables are locked before the
-- emptiness test, so no job can be enqueued between the test and the drop.
LOCK TABLE users, channels IN ACCESS EXCLUSIVE MODE;
LOCK TABLE account_erasure_jobs, account_erasure_fence_progress IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM account_erasure_jobs) THEN
        RAISE EXCEPTION
            'cannot roll back account_erasure_jobs: an account erasure is pending'
            USING ERRCODE = '55000',
                  HINT = 'Let the erasure worker finish every pending job, then run the down again.';
    END IF;
END
$$;

DROP TABLE account_erasure_fence_progress;
DROP TABLE account_erasure_jobs;
