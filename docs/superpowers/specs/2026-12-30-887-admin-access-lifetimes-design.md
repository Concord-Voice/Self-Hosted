# End administrator sessions and retire revoked keys

[Self-Hosted #887](https://github.com/Concord-Voice/Self-Hosted/issues/887) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Findings

- Sessions already end after 30 idle minutes and eight hours. Activity cannot move the eight hours. Existing tests cover this.
- Enrollment and step-up proofs end on use or at their own deadline.
- A revoked key kept the name that its administrator chose. Nothing used it.
- A revoked record could only leave by a manual edit of the trust file, and no document said when that is safe.

## Decision

1. Keep the session and proof limits.
2. Revoking removes the name. The administrator id, credential id, public key and counter stay. A reinstated key takes its name from the export.
3. The runbook has the test for when host root may remove a revoked record by hand. The server cannot check it, because backups and exports are outside it.
4. There is no command for it. A review showed that a key that is still in the database signs in again after its record is gone.

## Alternative

Remove revoked records on a timer. A restored database or an old export could then bring a key back with a lower counter.

## Tests

`internal/hostagent/authorizers_test.go`.
