# Start a restored Host Agent installation as its deployment user

[Issue #893](https://github.com/Concord-Voice/Self-Hosted/issues/893)

The Host Agent must keep its CLI and all executable paths under root control. A root-owned installation needs a separate, explicit deployment identity for normal startup and health checks. An operator-owned checkout keeps the existing owner lookup.

A local root provisioning step records the selected non-root account and prepares the existing host-wide deployment lock and mutable state. A restore checks the trusted paths, account, state and startup prerequisites before changing the running stack. It never takes an identity from the archive, API or calling environment. Preserve the existing database, JWT rotation, authorization cleanup and startup guards.

## Acceptance

- Test fresh setup, existing installations, ownership errors and the shared deploy lock with disposable fixtures.
- Verify Host Agent trust after startup and run the affected installer and service checks in isolation.
- Cover at least 80% of new code. Resolve any new blockers, critical defects or high-confidence security findings.
