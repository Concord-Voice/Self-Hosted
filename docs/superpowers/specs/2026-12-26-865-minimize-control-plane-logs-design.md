# Minimize routine control-plane request and sign-in logs

[Self-Hosted #865](https://github.com/Concord-Voice/Self-Hosted/issues/865) · Child 01 of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · [Implementation plan](../plans/2026-12-26-865-minimize-control-plane-logs.md)

## Approved design

Operators need to see which routes fail and which ones are slow. Produce one small completion record for each request that reaches the Gin middleware. Group failures by route, status class and minute. Keep individual security decisions in their existing restricted channel. The proposed change removes the ability to search these records by address, person or request ID, including for failed sign-ins.

This is a source change proposed against [266475e31](https://github.com/Concord-Voice/Self-Hosted/tree/266475e3196d59e73f2a97813811b9705eeb1e8a). The [retention policy](../../policies/data-retention.md#audit-and-logs) sets the target. This design supplies no evidence of deployment, historical cleanup or installed forwarding rules.

## What the source establishes

| Current behavior | Decision |
| --- | --- |
| [Request middleware](../../../services/control-plane/internal/middleware/logger.go) already selects a registered pattern or `<unmatched>`. Its remaining fields include IP, method, exact status, duration and request ID. | Keep the route source and fallback. Replace the rest of the payload with a fixed set of values. |
| [RequestID](../../../services/control-plane/internal/middleware/request_id.go) accepts a client value or generates one. [Tests](../../../services/control-plane/internal/middleware/request_id_test.go) cover context and response behavior. | Keep validation, generation, context and response header behavior. Both forms of ID stay out of routine output. |
| [Router](../../../services/control-plane/internal/api/router.go) installs metrics and Gin recovery outside the logger. A panic can skip the normal completion path. [Server startup](../../../services/control-plane/cmd/server/main.go) sets release mode only in production. | Cover recovery, debug redirects and the server error writer separately. Preserve response and metrics semantics. |
| [Password and refresh](../../../services/control-plane/internal/auth/handlers.go), [MFA](../../../services/control-plane/internal/mfa/handlers.go), [passkeys](../../../services/control-plane/internal/mfa/passkeys.go) and [SSO](../../../services/control-plane/internal/oauth/handler.go) can log independently of the request middleware. The [existing auth guard](../../../services/control-plane/internal/auth/log_emissions_test.go) checks token fingerprints. | Follow each sign-in path through helpers and failures. Test the bytes each writer receives. A change to the access record alone cannot cover these emissions. |
| [Security events](../../../services/control-plane/internal/securityevent/securityevent.go) already have a controlled vocabulary and a separate server-generated correlation reference. | Keep the existing restricted writer, event meanings, reader boundary and correlation. Never copy the reference into routine records. |

## Output contract

The [production JSON and development text writers](../../../services/control-plane/pkg/logger/logger.go) must encode the same logical record. Keys are exhaustive. A successful request might produce the following JSON.

```json
{"time":"2026-12-26T15:42:00Z","level":"INFO","msg":"HTTP Request","path":"/api/v1/invites/:code/preview","status_class":"2xx","latency_bucket":"lt_100ms"}
```

| Key | Source and permitted values |
| --- | --- |
| `time` | Completion time, truncated **down** to a UTC minute. Keep the source minute on every copy. |
| `level` and `msg` | Always `INFO` and `HTTP Request`. No dynamic message, source location, group or ambient attributes. |
| `path` | Capture `c.FullPath()` at entry. Use `<unmatched>` for an empty template, including a preflight or miss. Never derive a pattern from a URL. |
| `status_class` | Map 100–599 to `1xx` through `5xx`. Use `unknown` outside that range or when a disconnected request has no credible response status. |
| `latency_bucket` | From monotonic elapsed time. Below 100 ms → `lt_100ms`, 100 ms to below 1 s → `100ms_to_1s`, 1 s to below 5 s → `1s_to_5s`, otherwise `ge_5s`. |

Use a small typed record builder with literal keys. Keep the clean base handler from the logger constructor, check its level, and send a [`slog.Record`](https://pkg.go.dev/log/slog#NewRecord) with the truncated time, zero program counter and no request context values. Use the same base handler for each format so writes stay synchronized. Accept no variadic fields, inherited attributes, serialized errors or request objects at the writer. If output is disabled, unsupported or fails, skip that output without recursively logging the error, retrying the request or changing its response.

Group failures using only these dimensions. No separate failure ID, reason field, method, exact duration, exact status, header, parameter, network address, account reference, fingerprint or hash is justified for this stream. A rare route, sparse traffic or a collector's receipt time can still identify an event in combination with other data. Limit access and check enrichment at every destination. Do not promise anonymity.

## Request lifecycle

1. Mount the request logger before [metrics](../../../services/control-plane/internal/opsmetrics/middleware.go), then `gin.RecoveryWithWriter(nil)`. Keep the relative order of cache handling, request ID, security observation, headers, origin checks and CORS. On return, metrics observe the recovered status before logging. Do not wrap or replace Gin’s response writer.
2. Keep [Gin v1.12.0 recovery](https://github.com/gin-gonic/gin/blob/v1.12.0/recovery.go) and its broken-connection behavior. A panic before commitment yields a single `5xx` record and the existing 500 response. Preserve the committed status after a partial write. Never manufacture a successful completion from the default 200 on a broken connection. Inspect only the typed abort condition when needed. Never format panic values, errors, headers or stacks.
3. Select Gin release mode once at server startup in all environments, preserving application text logging in development. [Automatic redirects](https://github.com/gin-gonic/gin/blob/v1.12.0/gin.go) can bypass the chain. Preserve status and location with no debug or synthetic access line. Keep 404, configured 405 and early denials inside the ordinary contract whenever Gin dispatches them.
4. Configure only this [HTTP server's error logger](https://pkg.go.dev/net/http#Server). Discard the input bytes. Emit only `time` at UTC minute precision, `level=WARN` and `msg=HTTP server diagnostic`, at most once per minute per process. This signals a server error even when no handler ran. Never forward the original text to the standard logger. Keep unrelated process diagnostics available.

## Sign-in and protection boundaries

Cover password login, challenge selection, email and phone challenges, verification, passkey begin/finish, enabled SSO entry and completion paths, token minting and refresh. Include early refusals, retries, rollback, failure cleanup and work these paths schedule. Scope refresh to its output, including replay and theft handling. Do not change its stored evidence, time windows or decisions. Cover administrator sign-in and [session authority checks](../../../services/control-plane/internal/admin/middleware.go), including direct package-level `slog` calls.

Remove duplicate login success, challenge, token storage and rotation messages. Keep factor details, preferences, user IDs, client IDs, raw errors and provider data out of routine logs on **every** outcome. The request record supplies the ordinary outcome. Self-Hosted refuses Apple SSO before it invokes the broker. Shared source in a Hosted deployment with Apple SSO enabled preserves the #972 once-per-success `sso audit` record with fixed `event=apple_client_secret_minted`, fixed rollback warning and a coarse UTC minute. Remove state and IP digests and raw errors from that record. It is a separate operational signal and does not expand the request record. This design makes no dedicated-writer claim. Require pre-rollout consumer parity for the audit signal. Preserve [origin refusals](../../../services/control-plane/internal/api/web_origin_scope.go) and [admin restrictions](../../../services/control-plane/internal/middleware/admin_same_origin.go) through the existing status, fixed route and restricted verdict. `ALLOWED_ORIGINS` remains the CORS allowlist. `WebClientOrigins` drives the separate web-client route-subset policy gate before CORS. Move configuration troubleshooting hints into documentation.

Keep identifier-free dependency warnings separate from request completion. A refresh inside the 30-second grace window without a recorded comparison signal keeps the fixed ordinary diagnostic `failure_class=no_known_signal` and returns 401. It emits no replay alert in this case. Preserve the restricted replay event for an actual mismatch or a replay outside the window.

Before removing a warning, match its decision to an asserted result. Verify authentication, challenge, replay, suspected theft, lockout, origin rejection and WebAuthn warnings in the restricted stream where applicable. Keep a dependency fault distinguishable from an ordinary refusal. In particular, use the existing closed dependency-unavailable observation for an admin authority read failure, preserving the 401. Do not emit a second copy of an existing verdict. If an essential distinction has no safe equivalent, hold that change for review. Never fall back to general output when the restricted writer is unavailable.

### Stuck phone dispatch

The [recovery procedure](../../runbooks/phone-mfa.md) requires evidence that each affected local sender stopped. A pending permit identifies outstanding work. A provider refusal describes delivery. Neither proves that a local sender stopped. Never record routine send attempts. Do not send the local dispatch ID to a provider.

The approved amendment separates two operator records in the existing control-plane security mount. Each has a closed schema, a separate size budget and the original UTC event time. Neither goes through the sampled security-event channel.

| File | Trigger | Exact fields |
| --- | --- | --- |
| `phone-dispatch.jsonl` | The sender can no longer invoke the provider and final permit cleanup failed after bounded retries. | `time`, fixed `failure_class=phone_dispatch_permit_finish`, one-use random `dispatch_id` and original permit `revision`. |
| `phone-refusal.jsonl` | A documented refusal of a send. Capture the refusal time before reconciliation, write after cleanup. | `time`, fixed `failure_class=phone_provider_rejected`, closed `route`, `reason` and matching numeric `provider_code`. |

Ordinary output keeps only the fixed failure class and logger envelope. On validation, open, append, sync or close failure, report `phone_dispatch_evidence_unavailable` without the error or record. Never fall back to stdout, retry the send, assume completion or reopen automatically. Require a match for **every** permit eligible for resolution while closed, using the attempt ID and original revision. Use the separate current closed revision to run the existing resolver. Missing, expired or ambiguous proof blocks recovery unless independent evidence establishes termination for that specific sender.

Provision before enabling phone traffic. The [installer](../../../infrastructure/deploy/selfhost-security-event-logging.sh) prepares both files under `/var/log/concord-security/control-plane` with parent mode `2710` and single-link regular files `0620` owned by root and group 10001. The writer only appends, reopens per event and refuses writes exceeding 20 MiB. No phone-disabled startup dependency, configuration switch or change to admission. Root operators control reading. The minute timer checks daily rotation even while idle, maximum size 19 MiB, five archives, maximum age six days, rotated mode `0600` under root. Verify the effective boundary including ACLs and forwarding before rollout.

Use at most seven days from each original event or a shorter applicable limit. This gives operators time to investigate a stuck gate across shifts while limiting linkability. The original-event limit is an operator requirement. Normal daily rotation removes data sooner but cannot enforce individual deadlines in mixed files or after missed runs. Check and remove overdue records before reuse or restore and include all copies in [#869](https://github.com/Concord-Voice/Self-Hosted/issues/869). Reopening files, rotation, retries and restart cannot renew this window.

### Email delivery and method availability

When SMTP is missing, the [sign-in handler](../../../services/control-plane/internal/mfa/handlers.go) and the [shared mail service](../../../services/control-plane/internal/email/service.go) each have a path that logs the code. Suppressing one path would leave the other active. Suppressing delivery silently would tell developers to look for a message that never arrived.

Require configured SMTP for development email sign-in, including a local test mailbox. Without it, use the existing delivery-unavailable response before claiming or storing a code. In the explicit `test` environment only, allow the existing isolated challenge fixture to store the code for verification with the same expiry and no log or external send. For configured SMTP preserve normal delivery, one-send ownership and rollback. Apply the same availability rule to the standalone email choice, paired `email_phone` choice, pairing eligibility and actual sign-in send. Recheck before sending if configuration changes. Preserve other eligible methods, including authenticator apps and security keys. If a required factor cannot be offered, fail closed. Never turn an empty method list into password-only access.

Keep [paired sign-in](https://github.com/Concord-Voice/Self-Hosted/pull/763) on one challenge with email first, no session after the email step, unchanged expiry and attempt budgets, and a final policy check. Preserve [independent alternatives](https://github.com/Concord-Voice/Self-Hosted/pull/783), [verified backup targets](https://github.com/Concord-Voice/Self-Hosted/pull/839) and [send ownership and rollback](https://github.com/Concord-Voice/Self-Hosted/pull/843). Keep SMTP independent of the optional phone provider under [#615](https://github.com/Concord-Voice/Self-Hosted/issues/615). Provider migration, activation, configuration switches and issuer changes belong to [#617](https://github.com/Concord-Voice/Self-Hosted/issues/617).

Registration's [development verification helper](../../../scripts/concord-dev.sh), setup and account recovery remain separate.

## Abuse controls, lifetime and rollout

The old IP field was retained for ban correlation. The [IP limiter](../../../services/control-plane/internal/middleware/ratelimit.go), [address buckets](../../../services/control-plane/internal/middleware/ip_bucket.go), SSO budgets, login lockout and session checks already act on their own inputs. Prove identical decisions and expiry with isolated baseline and candidate runs. Keep exact inputs inside the controls for their current purpose and lifetime. These controls gain no new store, longer window, cross-request pseudonym or lookup service.

The repository review found no shipped ban reader that requires the general HTTP line. The development script filters verification messages. Installed alert rules and operator ban tooling are unverified. Before rollout, inventory each consumer and demonstrate any necessary replacement with restricted, purpose-specific, expiring state and the same allow, deny and expiry decisions. A required consumer without parity blocks rollout. Do not dual-write personal fields for migration.

Routine copies expire at the earliest applicable limit, no later than 45 days from the original event. Using the truncated source minute as the origin can shorten that limit by less than a minute. Forwarding, retries and restarts never move it later. An unknown origin cannot establish a fresh window. This change adds no expiry worker. Verify actual enforcement separately under [#869](https://github.com/Concord-Voice/Self-Hosted/issues/869).

No exception is requested. No legal or regulatory requirement for identifiable routine records has been established here. Operational best practice favors a tested field list. Security needs decision parity and restricted evidence. User experience needs compatible responses and usable sign-in. Any new purpose, longer or open-ended retention, or later start requires the policy's [private review](../../policies/data-retention.md#review-longer-retention), including owner, readers, minimum fields, alternatives, all five grounds, trigger, end condition and review date.

Ship one control-plane change. During mixed versions, treat older instances and copies as potentially identifying. Check each output with synthetic traffic before claiming coverage. If delivery fails, repair or isolate the affected sink. A binary rollback can reintroduce old fields. Contain forwarding and access first, document the exposure window and verify again after remediation. There is no raw-logging switch.

## Alternatives and limits

- Filtering formatted lines misses other writers and new formats. Construct allowed output at the source.
- A per-failure token or stable digest would allow extra joins without an established operational need. The restricted stream already supports incident correlation.
- An outer HTTP recorder would add risk for streaming and upgraded connections merely to count pre-routing redirects. Silence their diagnostics and preserve their wire behavior.
- Leave database schemas and retention, clients, account deletion, proxies, unrelated application logs and deployment settings outside the two phone files unchanged. [#866](https://github.com/Concord-Voice/Self-Hosted/issues/866) owns proxy output. [#870](https://github.com/Concord-Voice/Self-Hosted/issues/870) owns session lifetimes. Preserve [ADR 0046](../../adr/0046-account-authentication-and-recovery.md), authentication authority, recovery and audit semantics.

## Acceptance criteria

| Evidence required in the implementing change | Passing result |
| --- | --- |
| Parsed records and raw captures from both formats, framework errors and a simulated forwarder | Exactly the defined shape and counts. No personal, credential, content or stable substitute values on success, denial, error or retry. Check the restricted writer separately. |
| Route, redirect, panic, response and abuse-control comparisons | Original routing, IDs on the wire, access decisions, expiry, warning evidence and metrics are preserved. Exercise the approved no-SMTP case explicitly. |
| Terminal failure, refusal and unavailable evidence | Capture both destinations. Verify private fields stay in their own records, errors stay out, failed cleanup holds the gate and successful retries produce no terminal proof. Verify file identity, safe rotation, original timestamps and operator rollout checks. |
| Replay of a captured record after a simulated restart | The original minute and earlier deadline survive. Expired records stay expired in the fixture. Real destination deletion remains operator-verified. |
| [Policy](../../policies/data-retention.md), [architecture](../../architecture.md), [threat model](../../threat-model.md) and [development instructions](../../development.md) | Ship the contract, tradeoffs, limitations and evidence with the code. Separate measured results from pending deployment checks. |
| Repository checks and independent review | Pass isolated race tests, static analysis and security checks. At least 80% new-code coverage where applicable. Resolve blocking findings before publication. |
