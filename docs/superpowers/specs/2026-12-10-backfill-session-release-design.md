# Release the reservation backfill lock on session termination

The command must serialize the scan, baseline commit and trigger cleanup on a single PostgreSQL session. On December 8, Self-Hosted CI panicked while running the deferred unlock query after the cleanup deadline. Both December 10 Nightlies logged a bad connection in the same defer.

Give each run exclusive ownership of the physical session. Close it on every exit, including failed or cancelled lock acquisition. A pooled Go connection can otherwise survive Close with its session lock held. Preserve the original operation error and the committed rollout flag. A retry must verify the completed baseline and remove the temporary triggers.

Verify lock availability from a different backend after a cleanup timeout and after successful retry. Both repositories consume the command. Deliver the Self-Hosted change first and verify the resulting Hosted mirror.
