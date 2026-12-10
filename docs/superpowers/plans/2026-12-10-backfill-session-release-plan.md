# Backfill session release

1. Extend the timeout regression in the command package. Hold the table lock through the failed cleanup, observe the original cleanup error and committed gate, and check the advisory lock from the independent blocker connection.
2. Release the table lock, retry with a deadline and verify both triggers are gone and the advisory lock is available. Check the original spurious teardown diagnostics before and after the repair.
3. Change session ownership in main.go so that exiting the command's run closes its PostgreSQL session. Keep connection settings private to the command and preserve the session lock across the baseline commit and cleanup.
4. Run the isolated PostgreSQL regression repeatedly with the race detector, then run all command tests. Review the source PR and verify the Hosted pinned import after the approved source merge.
