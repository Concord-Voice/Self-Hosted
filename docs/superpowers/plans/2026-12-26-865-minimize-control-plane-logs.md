# Implement minimal control-plane logging for #865

[Issue](https://github.com/Concord-Voice/Self-Hosted/issues/865) · [Design and output contract](../specs/2026-12-26-865-minimize-control-plane-logs-design.md) · [Retention policy](../../policies/data-retention.md#audit-and-logs)

Deliver one control-plane change. Paths below start in [`services/control-plane`](../../../services/control-plane/) unless specified. These are planned checks. Record results against the actual candidate revision. Do not mark a skipped suite, a local simulation or a source review as live enforcement.

## 1. Establish the baseline and prove the controls

**Owner** — backend developer with test author. **Requires** — approved design, including email delivery and method availability. **Output** — a before/after table with test names, outcome counts and evidence gaps.

- [ ] Recheck the registered routes in `internal/api/router.go` and the server in `cmd/server/main.go` against [266475e31](https://github.com/Concord-Voice/Self-Hosted/tree/266475e3196d59e73f2a97813811b9705eeb1e8a). Trace each branch through helpers and callbacks to the last writer. Include project loggers, default `slog`, standard logging, Gin, the server error logger, and the separate security writer.
- [ ] Provision disposable PostgreSQL and Redis dedicated to this worktree. Set and verify isolated `DATABASE_URL` and `REDIS_URL` before any integration test. Use the repository’s Redis test helpers, isolated NATS when required, a local SMTP fixture and stub providers. Never use shared application databases, external recipients or production input. Follow [test isolation](../../../.claude/rules/domains/tests.md#test-isolation--redis-and-postgresql).
- [ ] Run the behavior checks below before editing the corresponding producers. Capture synthetic output in memory. Record the emitting function, key names, count and purpose without payloads. Add a failing assertion for each unwanted emission. Assert the fixture actually reached its branch.
- [ ] Identify any consumer of a field being removed. Record each required decision, its independent restricted source, window and test. Demonstrate parity before removing its only signal. Hold unresolved dependencies for review.

| Control | Compare on baseline and candidate |
| --- | --- |
| Address and SSO budgets | `TestIPBucket`, `TestClientIPBucketUsesGinClientIP` and `TestInitiatePerCallerLimitAggregatesIPv6Prefix`. Check trusted proxy selection, IPv4 separation, IPv6 /64 grouping, other prefixes, limit, expiry and backend failure. Preserve [#846](https://github.com/Concord-Voice/Self-Hosted/pull/846). |
| Auth and sessions | `TestLoginLockoutAfterFailedAttempts`, password-disabled SSO, refresh rotation, grace, replay, mismatch, pending theft and revocation fixtures. Compare response, challenge, allowed work, stored state and expiry. |
| Perimeter and warnings | Preserve the existing admin access decisions referenced by [#65](https://github.com/Concord-Voice/Self-Hosted/issues/65). Exercise current SSO proxy and redirect behavior related to [#794](https://github.com/Concord-Voice/Self-Hosted/issues/794). Check WebAuthn login and inline clone denial, counter and event semantics from [#849](https://github.com/Concord-Voice/Self-Hosted/pull/849). |

## 2. Build and test the single request record

**Owner** — backend developer. **Requires** — task 1. **Files** — `internal/middleware/logger.go`, `pkg/logger/logger.go` and matching tests.

- [ ] Keep `TestLoggerLogsRoutePatternNotBearerCode` and `TestLoggerNeverLogsAnUnmatchedPath`. Replace their old field expectations with exact shape assertions for each record. Keep the independent `request_id_test.go` wire and context assertions.
- [ ] Implement the design's field table. Capture the pattern before `c.Next()` and classify the final status and elapsed time afterwards. Keep the base output handler free of added request context or logger fields. Do not change timestamp precision or settings for unrelated messages.
- [ ] Add table tests for every class endpoint, invalid status, zero duration, just below and at 100 ms, 1 s and 5 s, and just across a UTC minute. Inject times into pure helpers. Exercise disabled and failing writers, a logger carrying extra attributes and an unsupported output path. Require no raw fallback or second response.
- [ ] Parse both `NewJSON` and `NewWithWriter` output. Require the exact constant message, severity, minute, approved keys, enum membership and expected pattern. Reject unexpected fields, duplicate keys and extra lines. Run the same case with different identities with timing held constant and compare the resulting records.

## 3. Close framework and ingress output paths

**Owner** — backend developer. **Requires** — task 2. **Files** — `internal/api/router.go`, `cmd/server/main.go`, `internal/api/web_origin_scope.go`, `internal/middleware/admin_same_origin.go` and `internal/admin/middleware.go`.

- [ ] Move the existing logger mount ahead of `configureOpsMetricsAndRecovery`. Use silent Gin recovery and retain the optional metrics middleware. Exercise the production registration order with metrics enabled and disabled. Preserve streaming, upgrades, cache headers, CORS and security observation.
- [ ] Extend `TestConfigureOpsMetricsAndRecoveryCountsRecoveredPanics` to require one 500, one request, one server error, one route count and one sanitized line. Exercise a partial response and connection abort. Preserve committed responses. Capture and check Gin error output independently.
- [ ] Test startup in production and development. Suppress Gin debug prints and use the server-specific fixed warning in the design. Assert no input bytes escape and concurrent failures produce at most one warning per minute. Test a redirect before middleware, preserving its actual status and Location.
- [ ] Consolidate duplicate origin warnings into the completion record and existing restricted verdict. Use `TestWebOriginScope` and `TestAdminSameOrigin_RefusalKeepsOnlyRestrictedVerdict` to assert the new outcome, headers and absence of duplicate lines. Keep `ALLOWED_ORIGINS` as the CORS allowlist and test the separate `WebClientOrigins` route-subset policy gate. Preserve both configuration hints in the operator docs.
- [ ] Replace the direct admin authority error log with a closed dependency observation via `MarkNightwatchObservation`. Distinguish missing or revoked authority from backend failure. Preserve the refusal, identity isolation and any independent verdict. Verify the actual restricted writer accepts the event. Ensure the observation does not overwrite another required decision.

## 4. Remove identifying sign-in emissions

**Owner** — backend developer. **Requires** — task 1. Can proceed alongside tasks 2–3 with isolated services and separate files. **Output** — a tested disposition for each reachable emission.

- [ ] In `internal/auth/handlers.go` and reachable login, SSO adapter and session helpers, remove routine attempts, challenge selection, mint, rotation and success chatter. Follow lockout, login-family, dependency, transaction, replay, mismatch, revocation and retry branches. Keep the existing authentication, challenge, replay and theft events and all response and storage behavior. Correct the outdated request-ID advice in `internal/auth/log_emissions_test.go` and retain its fingerprint guard.
- [ ] In `internal/mfa/handlers.go`, `passkeys.go` and `email_phone_login.go`, cover delivery, verification, refusal, counters and cleanup. Check `internal/oauth/handler.go` including initiation cleanup and provider completion. Check administrator sign-in handlers. Remove raw errors and identifiers at the call sites. Verify each required warning using the restricted event recorder and serialized output. Resolve missing evidence before retiring the old signal.
- [ ] Exercise Self-Hosted Apple SSO refusal before broker invocation. For shared source in Hosted with Apple SSO enabled, preserve the #972 once-per-success `sso audit` event `apple_client_secret_minted`, fixed rollback warning and coarse UTC minute. Remove state and IP digests and raw errors. Do not require a dedicated writer. Inventory audit consumers and prove pre-rollout consumer parity.
- [ ] Apply the [approved phone evidence amendment](../specs/2026-12-26-865-minimize-control-plane-logs-design.md#stuck-phone-dispatch) in `internal/mfa/phone_dispatch.go`, `phone_operations.go`, `phone_evidence.go` and `phone_evidence_file.go`. Validate refusal pairs against `internal/phoneverify`'s existing map. Preserve the original time and separate both closed schemas. Keep only fixed classes on ordinary output. Test synthetic values, mismatched pairs, unsafe or unavailable files and interrupted writes. Preserve admission, cleanup, refusal and uncertainty outcomes.
- [ ] Provision the two pre-created files and independent idle rotation in the [installer](../../../infrastructure/deploy/selfhost-security-event-logging.sh). Test public controls independently of the managed provisioner. Verify owner, group, mode, single link, no creation by the service, rollover, the size cap and a fresh open on restart. Check that no normalizer receives a new input. Inspect the seven-day or earlier original-event limit on each copy, including after missed timers, before approving rollout.
- [ ] Use one sign-in availability check in `loginMethods`, `deliveryLoginMethod`, `emailPhonePairReadyTx` and sign-in target resolution. Keep unrelated mail, recovery and enrollment behavior intact. Never offer a known unavailable email method or silently drop a required factor. Keep eligible independent factors and the existing unavailable-proof response. Leave provider migration and switches to [#617](https://github.com/Concord-Voice/Self-Hosted/issues/617).
- [ ] Exercise standalone and paired availability, password and SSO selection, backup targets, paired email before phone, no early completion, proof expiry, unchanged budgets, concurrency and stale rollback. Extend `email_phone_login_test.go`, `email_phone_policy_test.go` and the target fixtures as needed. Confirm that phone disabled still permits configured SMTP.
- [ ] Guard login email delivery before send-slot acquisition. Keep the no-delivery fixture exclusive to `test`, bypass both development log paths and leave the shared registration sender intact. Test nil and unconfigured services for development, test, staging, production and unknown environments. Refusal must leave no claim or code. Check a configured local SMTP success, failure, retry and concurrent claim.
- [ ] Preserve `TestFinishPermitLogsWhatResolveNeeds` and update the [operator recovery procedure](../../runbooks/phone-mfa.md). Assert that terminal failure preserves the permit, dispatch ID and revision without the raw error. Verify that gate and cancellation errors omit both the raw error and any unnecessary reference.
- [ ] Use `TestReleaseEmailSendRollbackFailureHasNoRoutineLog` to confirm that rollback errors never expose user IDs. Retain the fault counter and rollback assertions in `email_send_claim_test.go`. Update `login_fail_closed_test.go` and any other log assertions without weakening response or state checks. Run the repository's [registration helper regression](../../../scripts/tests/test-concord-dev-dev-code.sh).

## 5. Verify the last writer and original deadline

**Owner** — test author with backend developer. **Requires** — tasks 2–4. **Files** — `internal/api/router_test.go`, `internal/api/security_event_test.go` and focused handler, logger and server tests.

- [ ] Drive the real middleware and representative sign-ins. Include parameterized success, HEAD and GET misses, no template, CORS 204, origin denial, login success, MFA challenge, rejected proof, passkey, SSO, refresh, server failure with a synthetic URL, panic and retry. Include both supplied and generated request IDs. Verify responses independently of output.
- [ ] Use distinct synthetic markers for IPv4/IPv6, location, name, email, postal address, payment data, device, account, session, token, MFA code, content, method, URL, header and request ID. Inspect raw and decoded bytes, including escaped forms. Detect persistent substitutes through exact field validation and controlled comparisons. Report case names and counts only, even on failure.
- [ ] Capture app stdout, stderr, Gin writers, default logging and an in-memory forwarding receiver. In tests touching process globals, restore them with cleanup and run serially or in a child process. Scope assertions to the request interval. Never discard unrecognized lines to make tests pass.
- [ ] Extend `TestNightwatchObserverUsesFullPathAndServerCorrelation`. Assert the restricted schema and decisions separately. No client marker may reach either stream, and no restricted correlation may appear in general output. Prove restricted-writer failure cannot spill the original event into a fallback log.
- [ ] Reopen a test forwarder with a serialized record and a later fake clock. Compare exact bytes, source minute and cutoff before and after retry. Use an earlier local limit and the 45-day maximum. Check just before and at expiry and a missing origin. Reject expired or undatable samples in the fixture. Report this as a forwarding contract test. Installed collector behavior and deletion require separate proof under [#869](https://github.com/Concord-Voice/Self-Hosted/issues/869).

## 6. Ship documentation and verify the candidate

**Owners** — documentation author, backend developer and independent reviewers. **Requires** — task 5 and its results.

- [ ] Update [the policy](../../policies/data-retention.md#audit-and-logs) with revision-specific evidence and remaining operator checks. Update [architecture](../../architecture.md) with the field contract, middleware order, restricted boundary, consumer migration and origin troubleshooting. Update [the threat model](../../threat-model.md) with residual timing and copy risks. Document approved local email MFA setup in [development](../../development.md). Record the Apple SSO and phone-provider operational signals as separate from request completion. Keep historical, proxy, session and account-erasure work separate.
- [ ] Follow the [backend rules](../../../.claude/rules/domains/backend.md). Run the following from `services/control-plane` only after confirming service isolation. Supply an agent-owned coverage output path in `COVERAGE_FILE`. Use the shared Go caches. Verify that the intended tests actually ran. Record failures, skips and unavailable dependencies separately.

```sh
go test -race -p 1 -count=1 ./pkg/logger ./internal/middleware ./internal/api ./cmd/server
go test -race -p 1 -count=1 ./internal/auth ./internal/mfa ./internal/oauth ./internal/admin ./internal/email ./internal/securityevent
go test -race -p 1 -count=1 -coverprofile="${COVERAGE_FILE:?set an isolated output file}" ./...
go tool cover -func="$COVERAGE_FILE"
go vet ./...
golangci-lint run --timeout=15m ./...
bash ../../scripts/tests/test-concord-dev-dev-code.sh
bash ../../infrastructure/deploy/tests/test-phone-evidence.sh
git diff --check
```

- [ ] Pair each new source file with tests and cover success and failure. Verify at least 80% **new-code** coverage where applicable using changed-line evidence and repository checks. A module-wide percentage alone cannot establish this. Record static analysis, repository security checks and independent defensive review against [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) and [A03 and A09](https://owasp.org/Top10/2021/).
- [ ] In the change report, separate measured schema, control parity and simulated forwarding from unverified operator consumers, enrichment, stored copies and actual expiry. Require an operator to check every installed destination and dependence on the removed fields before rollout. Keep [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) open.
