# Verify and ship the 236 rollback fix

1. Add a PostgreSQL test that drives the migration CLI across the 236 rollback boundary. Start from both 231 schemas, confirm the same constraint survives, and verify that the migration version reaches clean 235.
2. Preserve the constraint through the CLI's migration source. Document the supported rollback path and keep the numbered SQL files intact.
3. Run the regression before and after the fix in both editions, verify the diffs, and open paired PRs for review.
