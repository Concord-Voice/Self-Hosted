# Phone MFA policy implementation plan

[Design](../specs/2026-12-15-658-phone-mfa-policy-design.md) · [#658](https://github.com/Concord-Voice/Self-Hosted/issues/658)

Target v1.0.0, due by v1.1.0. Build on #616 and #636. Desktop #416 consumes the contract separately.

1. **Database owner** — add the reversible dispatch gate and permit schema after migration 233. Check up, guarded down, up again and runtime permissions on disposable PostgreSQL. Preserve unresolved permits independently of operation cleanup.
2. **Backend owner** — add a local command for configuration-only validation, close, status and revision-bound reopen. Keep validation independent from full startup. Test invalid usage, sanitized output, key independence, disabled and required modes.
3. **Backend owner** — implement account eligibility, public version and authenticated status. Filter password, SSO, link and recovery offers while retaining existing proof and withdrawal requirements. Test policy absence, failure and revocation.
4. **Dispatch owner** — serialize admission with closure, check the final authority, commit a per-dispatch permit before provider I/O and resolve it when the call finishes. Test multiple replicas, canceled contexts, stale revisions, late workers, denial before dispatch and retry after cancellation.
5. **Test owner** — use provider stubs and isolated PostgreSQL and Redis. Assert observed starts and retained authorization separately from advertised capability. Run targeted race tests, migration tests, lint and repository gates. Keep test services independent of developer data.
6. **Documentation owner** — update the API reference and operator procedure with the supported contract, failure and restoration semantics, compatibility, migration and rollback requirements. Exclude identifiers and deployment-specific policy data.
7. **Review owners** — verify the final diff, migration safety, coverage, documentation and deployment behavior. Track exact commit checks and review feedback before the approval checkpoints. A release or operational activation requires a separate decision.
