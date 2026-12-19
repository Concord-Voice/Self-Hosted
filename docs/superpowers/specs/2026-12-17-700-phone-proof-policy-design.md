# Phone MFA authorization through proof use

[Issue #700](https://github.com/Concord-Voice/Self-Hosted/issues/700) · [Epic #615](https://github.com/Concord-Voice/Self-Hosted/issues/615) · [Implementation plan](../plans/2026-12-17-700-phone-proof-policy.md)

## Decision

A code can arrive after an operator pauses new sends. It can also arrive after the account loses permission to use that destination. A pause alone should leave an authorized verification usable. Losing the original permission must prevent the protected change, even if the account later receives a new grant for the same destination.

Extend the existing optional [policy](../../../services/control-plane/internal/mfa/phone_policy.go) with a server-resolved `OperationID`. A deployment that enforces grant lifetimes records the operation's original grant in the first successful dispatch transaction. Each resend has a new `DispatchID` for permits and accounting. Resends must match the original grant and cannot replace it. A reservation is provisional and may be rolled back. An offer has no operation yet.

A check for current eligibility alone cannot distinguish a replacement grant. The deployment owns the grant and its lifetime. The shared server owns the operation and the points at which policy must authorize it. The change needs no new table, public field, provider request, credential or roster.

## Decisions in transaction order

| Boundary | Required behavior |
| --- | --- |
| Reserve and dispatch | Supply the trusted operation, account, purpose, destination digest and route. Bind once on dispatch and lock the grant through commit. Preserve the existing permit and attempt accounting. |
| Before verification (`check`) | Resolve the original operation under the existing owner, generation and operation locks. Require the original grant before reserving a check. Denial makes zero provider calls. |
| After verification (`approve`) | Recheck in the transaction that can persist approval. A grant can expire or be revoked during provider I/O. Match the same operation and attempt, and refuse to store or return an approval on failure. |
| Proof use (`use`) | Require the original grant again under the transaction that changes the account, establishes a session or accepts recovery authority. Include cached approvals and later uses of an issued recovery token. |
| Enrollment or replacement (`activate`) | Keep the existing activation decision in addition to proof use. Run both for fresh and saved approvals before changing factors. |

Read the complete set of routes that can satisfy the verification from locked server state. A provider approval can cover multiple sends with the same verification identifier. Validate all applicable routes in deterministic order. Never infer the observed channel from one challenge row. Authorization uses the operation and original grant. Never charge a check, approval or proof use as a send.

Keep the caller's existing transaction ownership and lock order. Policy checks use that transaction and hold mutable grant rows through the protected commit. Provider I/O runs outside SQL transactions, bounded by the existing operation deadline. Recheck expiry using current time at each decision. A late response grants no authority. Preserve session, credential epoch, consent, generation, factor revision, one-use and composite recovery requirements.

## Failure and compatibility

Keep [new-send closure](../../../services/control-plane/internal/phonedispatch/gate.go) independent of permission to finish a pending verification. A refused or unavailable check has no protected effect. Roll back a caller-owned transaction on denial. After provider I/O, preserve the existing conservative fence if the response cannot be committed. Only a genuine provider terminal result can justify terminal cleanup. Never release a destination claim based on a policy refusal.

A missing required adapter, an adapter failure or missing original binding denies access. Keep ordinary denials quiet and preserve the diagnostic classes from #681. Do not record raw identifiers, codes, destinations or arbitrary adapter errors. Preserve independent login and factor removal. Do not weaken hardened recovery.

With no configured policy and `Required=false`, behavior stays unchanged. Configured adapters must handle the new phases and reject unknown phases. Upgrade adapters and every verifier before relying on the new guarantee. Resolve or expire older unbound operations before enforcement. On rollback keep the policy enforced or take affected verification paths out of service until compatible code is restored. A send pause alone cannot protect proof use.

## Acceptance

Exercise all rows in the [plan](../plans/2026-12-17-700-phone-proof-policy.md) with isolated state. Require at least 80% new-code coverage, no new blocker or critical findings and no new high-confidence security hotspots. Verify existing client contracts and no-policy behavior. Keep delivery and operational evidence separate from synthetic tests.
