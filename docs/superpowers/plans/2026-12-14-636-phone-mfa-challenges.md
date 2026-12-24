# Implement phone delivery choices on MFA challenges

[Design](../specs/2026-12-14-636-phone-mfa-challenges-design.md) · [Self-Hosted #636](https://github.com/Concord-Voice/Self-Hosted/issues/636) · [Desktop #390](https://github.com/Concord-Voice/Desktop/issues/390)

December 14, 2026 · Base `874dc19f` · Dynamic on-the-loop · Design approved on December 14, 2026.

## Work sequence

The architect and system engineer agreed on a control-plane change using the existing proof records and operation counters. Preserve the two-field offer, the four-field send receipt and the opt-in recovery extension. The [current API](../../api/openapi.yaml) closes the legacy partial response to extra fields. The new shape must have its own schema. No external provider contract changes are required.

| Order | Owner and dependency | Task | Evidence |
| --- | --- | --- | --- |
| 1 | Test writer, after approval | Establish failing HTTP contract tests and inert JSON examples for password, SSO session, SSO link, both recovery email paths, accepted send and partial proof. Capture legacy shapes first. | Demonstrate the missing fields and independent passing legacy assertions. Use synthetic identities, deterministic time and a fake delivery adapter. |
| 2 | Backend developer, after 1 | Add the typed challenge offer to the existing auth and MFA boundary. Use one current factor snapshot, active consent grants, configured routes, purpose and final methods. Reuse the existing server mask. Update relevant interfaces and test doubles. | Compare text-only, WhatsApp-only, both, disabled, missing, recovery-only, stale and changed-factor results. A non-phone request performs no contact projection. |
| 3 | Backend developer, after 2 | Carry the offer through password and verified-email challenge issuance in `auth/handlers.go`, SSO session in `auth/oauth_adapter.go`, SSO link in `auth/sso_link.go`, and both response writers in `oauth/handler.go`. | Assert the response for each actual handler including mixed methods, WebAuthn options and defaults. Keep refresh, upgrade, inline step-up and ordinary email flows unchanged. |
| 4 | Backend developer, after 1 | In `mfa/phone_dispatch.go`, return the send count alongside the database retry deadline from the successful update. Carry the result via `PhoneOperation` in `mfa/phone_operations.go`. In `mfa/phone_login.go`, map it to the dedicated receipt bounded by challenge expiry. | Compare the accepted response with committed state. Exercise the last send, a deadline past expiry, a route change, a later 429 and an uncertain send. Verify the delivered code still works during resend cooldown. |
| 5 | Backend developer, after 2 and 3 | Extend `verifyRequest` and the two partial response paths in `mfa/handlers.go` and `mfa/phone_login.go`. Read outstanding groups with the staged state in `mfa/phone_recovery.go` and use `mfa/recovery.go` for current policy. Resolve remaining WebAuthn choices against the original options. | Exercise email then phone then inline, and email then inline then phone. Confirm both TOTP and WebAuthn satisfy the inline group independently. Confirm exact legacy results without opt-in. |
| 6 | Docs writer and test writer, after 3–5 | Update `docs/api/openapi.yaml`, `docs/runbooks/phone-mfa.md` and the changelog. Publish versioned inert JSON examples under `docs/api/examples/phone-mfa/`. Compare them with actual handlers and schema variants. | Show valid, omitted, exhausted, partial and legacy examples. Supply malformed and missing-field cases as test inputs. Demonstrate that successful login, final recovery and partial recovery remain distinguishable. |
| 7 | Lifecycle owner and independent reviewers, after 6 | Run the validation matrix, record individual outcomes and apply the configured review gates. | Attach exact revisions and results. Keep implementation, source merge, downstream import and pilot evidence distinct. |

Tasks 3–5 share files or types. Coordinate ownership before parallel edits and serialize shared-file changes. The control-plane paths above are relative to `services/control-plane/internal`.

## Validation matrix

- **Offer and privacy.** Exercise real response serialization for every eligible issuer with inert data. Assert that the mask matches the eligible revision. Check route withdrawal, disclosure changes, provider disablement and replacement between issuance and send. Preserve the mandatory-factor unavailable result. Verify no new identifiers, raw destinations or proof material in payloads, diagnostics or public capabilities.
- **Timing.** Use the repository clock controls and isolated data stores. Exercise first and subsequent sends, cooldown boundaries, final allowed send, a shorter challenge lifetime, verification while exhausted, shared budgets across route changes, and operation replacement. Check that 429 never shortens the previous deadline. No live delivery.
- **Recovery.** Cover both email entry paths, phone alone after email, inline alternatives, both proof orders, expired or superseded state and retry after interrupted completion. Check the original challenge, proof persistence, usable choices, unchanged final authority and exact closed legacy response. A partial result grants no credentials.
- **Compatibility.** Validate existing clients with the old shapes, updated clients with the new shapes and absent extension handling against an older server. Keep public configuration account-independent. Verify the documented conditional response fields in addition to route coverage.

Run Go checks from `services/control-plane` using shared default caches. Provision dedicated isolated PostgreSQL and Redis before integration tests. Follow the [test rules](../../../.claude/rules/domains/tests.md). Never use a shared application database.

```sh
go test -race ./internal/auth ./internal/oauth ./internal/mfa ./internal/phoneverify
go vet ./internal/auth ./internal/oauth ./internal/mfa ./internal/phoneverify
```

Run formatting, normal repository lint, build, integration and coverage checks, OpenAPI validation, `scripts/api/check-openapi-coverage.sh` from the repository root, changelog checks and normal Git hooks. Report unavailable checks separately. Follow the [quality gates](../../../.github/CONTRIBUTING.md#quality-gates) for protected CI and Sonar. The new-code limits are at least 80% coverage, at most 3% duplication, bug and vulnerability scores at most 9 each and code-smell score at most 14. The dependency score limit of 9 applies to main analysis.

## Review and delivery

- [x] Approve the field names, exhaustion semantics and opt-in partial response before implementation.
- [ ] Verify each design criterion on the tested revision. Obtain independent security review locally and on the PR head. Include code, scope, documentation and applicable specialist review. Hold any unmet review requirement.
- [ ] Check CI and bot reviews. Present the review outcome and obtain a separate merge decision.
- [ ] Record the merged server revision and fixtures on the Desktop handoff. Exercise the paired client and server in isolation before accepting Desktop #390. Record the Hosted import and pilot independently. No deployment is part of this branch.
