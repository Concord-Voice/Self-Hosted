# Phone MFA proof policy implementation plan

[Issue #700](https://github.com/Concord-Voice/Self-Hosted/issues/700) · [Design](../specs/2026-12-17-700-phone-proof-policy-design.md) · [Epic #615](https://github.com/Concord-Voice/Self-Hosted/issues/615)

Start from `735f01b1d`, which includes #663 and #681. Target v1.0.0 with a v1.1.0 deadline. The implementation has no client, schema or provider-interface changes.

## 1. Prove the boundaries

- [ ] **Test owner** — use an isolated PostgreSQL database, isolated Redis and a stub provider. Add a test policy that binds a grant revision to an operation at its first committed dispatch. Control expiry and callback timing without sleeps. Demonstrate a positive check and a denied check through the real consumer for every new phase.
- [ ] Verify that resends retain the operation and change the attempt. Regrant the same account and destination and prove the old operation stays unusable. Cover a retry on another route sharing the same verification, including denial of just one route.
- [ ] Pause the provider response, revoke permission, resume and verify zero local approvals or protected effects. Check the destination fence. Race revocation with the final write and verify a serialized result. Prove no SQL transaction spans provider I/O.
- [ ] Cover missing required policy, callback errors, optional installations, expired grants, successful checks during a send stop and independent factor removal. Check redaction and preserve #681's error classifications.

## 2. Implement the shared contract

- [ ] **Backend owner** — extend [policy](../../../services/control-plane/internal/mfa/phone_policy.go) and [dispatch](../../../services/control-plane/internal/mfa/phone_dispatch.go) with operation identity. Preserve per-attempt accounting, stop behavior and commit ownership.
- [ ] Add the before and after decisions in [verification](../../../services/control-plane/internal/mfa/phone_check.go). Use the locked route set at each decision. Handle denial without attributing a terminal status to the provider.
- [ ] Require proof use in [enrollment](../../../services/control-plane/internal/mfa/phone_factors.go) and [login and linking](../../../services/control-plane/internal/mfa/phone_factor_reads.go). Keep activation checks on saved and fresh enrollment.
- [ ] Guard cached approval in `approvedRecoveryTx` and recovery validation in `validateRecoveryOperationTx` in [phone recovery](../../../services/control-plane/internal/mfa/phone_recovery.go). Test proof recording, issuance, and subsequent use through `ValidateConsumedRecoveryPhoneProofTx` and `ValidateRecoveryClaimsTx`. Confirm denied operations cannot change a password, account or recovery state.
- [ ] **Documentation owner** — update the [runbook](../../runbooks/phone-mfa.md) and changelog with phase semantics, rollout ordering and rollback limitations.

## 3. Validate and review

- [ ] **Test owner** — run the affected control-plane MFA, auth and API tests with the race detector using isolated services. Re-run the dispatch gate, policy, failure logging and recovery regressions. Record coverage and check the design acceptance criteria.
- [ ] **Lifecycle owner** — run repository lint, vet, hooks and required CI. Obtain independent defensive, code, documentation and scope reviews. Include permission review for changes to authorization paths. Recheck the exact PR head after changes. Retain separate review and merge approvals.
