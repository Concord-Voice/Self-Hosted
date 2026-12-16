# Optional phone MFA policy and dispatch control

[Issue #658](https://github.com/Concord-Voice/Self-Hosted/issues/658) · [Epic #615](https://github.com/Concord-Voice/Self-Hosted/issues/615) · [Plan](../plans/2026-12-15-658-phone-mfa-policy.md)

The installation advertises supported routes. An authenticated account needs a separate eligibility decision before first enrollment or replacement. Every new delivery must still pass server-side policy, including after retry or cancellation. A stop must survive a suspended worker, account deletion and restart.

## Contract

- Advertise `auth.phoneMfa.enrollmentPolicyVersion: 1` only when enabled. Return `enrollment_allowed` on authenticated phone status independently of enabled factors, enrolled routes and withdrawal. Keep the account decision private. Older clients still encounter enforcement at send time.
- Inject an optional policy into the control plane. Preserve defaults for installations without policy or credentials. Deny new offers and sends if a required policy is missing, fails to load, or declines the request. Derive identity from the original session or signed challenge. Consult policy on offer, reservation and final admission. Only deployment code handles membership and financial controls.
- Filter signed challenge offers through the intersection of deployment routes, consent, account policy and existing proof requirements. Preserve alternate eligible methods, including on policy failure. Never complete a phone-only sign-in without proof or relax mandatory recovery. Withdrawal remains independent of enrollment.
- Provide a local validation command that reads the supplied environment through the shared phone configuration and key checks. Require enablement only when explicitly requested. Avoid the general startup path, dotenv, service connections, migrations and changes to phone generation. A successful check establishes configuration validity only.

## Dispatch and closure

Keep the existing owner-first locking and verification generation checks in [dispatch](../../../services/control-plane/internal/mfa/phone_dispatch.go). Serialize final admission with a durable singleton gate. Bind a reservation to its gate revision. Repeat authorization after cancellation I/O. Before provider Start, check current operation ownership, consent, deadline, destination, route and policy, then commit an opaque permit for this invocation. Never hold a transaction over provider I/O or resume the request by replaying a permit.

Use an independent permit table. [Operation rows](../../../services/control-plane/migrations/000222_phone_mfa_schema.up.sql) can be rewritten, deleted with the account, or retired before a worker resumes. A session lock can vanish while a worker is paused. Neither mechanism is evidence that a worker can no longer send. An unresolved permit survives these events. Remove it only when the invocation can no longer start. Retain ambiguous delivery outcomes under existing operation rules.

Close admission durably before waiting. Confirm only a closed revision with zero outstanding permits. Timeout, uncertain database results and lost workers leave closure unconfirmed. No automatic expiry or reopening. Require the observed revision for explicit reopen. Previously accepted messages may arrive after confirmation. Admission controls new starts, independently of verification checks, account removal and deployment generation transitions.

## Deployment and acceptance

Apply the additive migration before running the new binary. Require compatible code on every sending replica before relying on the gate. Protect rollback against closed admission and unresolved sends. Rehearse changes on isolated services and keep provider credentials and contact data out of evidence.

Verify enabled and disabled behavior, policy denial, stale offers, failed dependencies, user and challenge binding, retries, withdrawal and recovery. Test simultaneous replicas, paused provider calls, close timeout, revision changes, restart and explicit reopen. Verify validation does no I/O beyond command output. Update API and operator guidance and run repository checks with migration, deployment, code, scope, documentation and security review.
