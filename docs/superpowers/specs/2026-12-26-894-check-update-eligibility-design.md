# Check release update prerequisites before reserving a backup

[Issue #894](https://github.com/Concord-Voice/Self-Hosted/issues/894)

The Host Agent shares the hourly backup interval with tag updates. A packaged archive has no Git checkout. A checkout also needs trusted signer keys. The CLI can test these local prerequisites without fetching tags, taking a backup or changing files.

The agent checks before asking for authorization and rechecks at admission. A refusal returns a stable reason to the console. It creates no job and consumes no backup interval. Keep the existing signed tag verification, downgrade check, audit, command arguments and backup throttle for admitted work.

## Acceptance

- Test both refusal paths, a backup immediately after refusal, authorization and admission races, and signed and untrusted tags.
- Verify that existing control clients retain their response shape and the console displays the action the operator can take.
- Cover at least 80% of new code. Resolve any new blockers, critical defects or high-confidence security findings.
