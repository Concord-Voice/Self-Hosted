# End operations metrics on time

[Self-Hosted #888](https://github.com/Concord-Voice/Self-Hosted/issues/888) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Findings

- The collector pruned only after a successful rollup, so a rollup that kept failing also kept raw samples past 24 hours.
- With metrics turned off, no process pruned the rows that were left.
- Nothing reported an overdue row.
- The application has no read replica, materialized view or search index.

## Decision

1. The hourly retention pass rolls up, then deletes at 24 hours and eight days, whether the rollup worked or not. It reports the overdue count and the oldest age.
2. The series read ignores raw samples older than 24 hours.
3. The collector keeps its own rollup and pruning.

## Alternative

Keep raw samples until the rollup works. The trend would have no gap, but the 24-hour limit would then depend on a repair.

## Tests

`internal/opsmetrics/retention_test.go`.
