# Phone MFA: provider rejections and consent records (#615)

**Status:** built. PR A (rejections), then PR B (consent record, migration 000262).
Section 1 and the code references in section 5 describe the code before #832.
Paths are relative to `services/control-plane/` unless they start with `docs/`.

## 1. Problem

**A.** When Twilio Verify refuses to send a code, `phoneverify` keeps only the HTTP status
(`internal/phoneverify/phoneverify.go:304-306`). `recordSend` then assumes a code may exist and fences the number for
24h5m (`internal/mfa/phone_dispatch.go:438-454`). The user gets a 503, or a 429 with a `Retry-After` of about 24 hours.

**B.** A consent receipt holds a keyed digest, the route, the notice version, the URLs and the time
(`migrations/000222_phone_mfa_schema.up.sql:47-65`). The published Privacy Policy also promises the application and
version, the IP address and the phone number, plus opt-out records, kept for four years after opt-out.

Out of scope: a country check of our own, a new admin view, and any change to code checking.

## 2. Impact map

| Item | PR A | PR B |
|---|---|---|
| Code | `internal/phoneverify`, `internal/mfa/phone_{dispatch,settings,login}.go` | `internal/mfa/phone_{dispatch,factors,crypto,rekey,budget,cleanup}.go`, `internal/middleware/client_version.go`, `internal/api/{router,web_origin_scope}.go`, `cmd/mfa-rekey`, one migration |
| Rules | `domains/backend.md` (client compatibility, checked errors, equal-work refusals), `domains/tests.md`, `internal-placeholders.md` | the same, plus `migrations.md` and `domains/migrations.md` |
| Reviewers | security, silent-failure (`**/*.go`), test, docs (`.md`), code (unless Codex covered the head), red-team (`risk: security`) | the same with `risk: privacy`, plus migration (`migrations/*.sql`) |
| Counts | none: `.claude/repo-config.json` sets no `docs.counts_script` | none |

`.claude/repo-config.json` has no `review_agents.patterns`, so nothing names the MFA keyring. Ask for a
crypto-focused review of PR B by hand.

## 3. Constraints

- Never release the fence unless the provider's answer proves that this request created nothing.
- The Redis send budget is charged before the call and is never refunded (`phone_policy.go:168-187`).
- READ COMMITTED transactions, parameterized SQL and checked errors, as the package does today.
- No number, user id or provider message in a log line.
- Current Desktop reads only the status and `Retry-After`. It takes a 503 **with** a receipt as a partial success and
  shows its own text otherwise, so a new status or field is safe if it avoids 401, 403 and 503.
- `migrations.md` prefers schemas that cannot hold a sensitive value, and no payload in receipts. PR B is an
  owner-approved exception: it stores the number sealed and says so in the migration comments.

## 4. Options

| | Option | Verdict |
|---|---|---|
| A1 | Release on any 4xx | Rejected: a 4xx can follow an earlier accepted send |
| A2 | Typed rejection from a fixed code allowlist, Start only | **Chosen** |
| A3 | Ask Twilio for the verification's state after a failure | Rejected: another call and another uncertain result |
| B1 | Keep the digest only | Rejected: does not match the published policy |
| B2 | Sealed number on the grant, linked from the withdrawal | **Chosen** |
| B3 | Sealed number on every row | Rejected: withdrawal would depend on decryption, and there would be two copies to rewrap |

## 5. PR A: provider rejections

### 5.1 Parsing

On Start only, a 4xx becomes `*phoneverify.Rejection{Reason, Code}` when all of these hold: exactly one `Content-Type`,
and it is `application/json`; a body within `verifyResponseMaxBytes`; one JSON value with no duplicate names; `status`
equal to the HTTP status; and `code` in the table below. `Rejection` unwraps to `ErrRejected`. Everything else returns
what it returns today and stays uncertain. `Check` and `Cancel` never return a `Rejection`.

Share the content-type, size and status check with `cancellationNotFound` (`phoneverify.go:327-361`), but **tolerate
unknown members** on Start: a field Twilio adds later must not bring back the 24-hour fence.

| Reason, named by what the user can do | Wire `code` | Status | Provider codes |
|---|---|---|---|
| Use another number | `phone_number_unsupported` | 422 | 60200, 60205, 60605, 21211, 21408, 21614 |
| Use another route | `phone_route_unavailable` | 422 | 60223, 60242, 60428, 68008 |
| Try later or use another method | `phone_temporarily_blocked` | 422 | 60238, 60410, 60412, 60413 |
| Number has opted out | `phone_opted_out` | 422 | 21610, 30630 |
| Wait | `phone_rate_limited` | 429, `Retry-After: 30` | 20429 |
| None: operator fault, logged | none | 503 | 20003 |

The provider's documentation decided three codes. 60428 (unsupported channel) is what a missing sender returns. 20003
(bad credentials) proves nothing was sent, so the number is released. 60207 is a limit on configuration, not a refused
send, so it is not listed. The codes outside the 60xxx range are Messaging codes. In a 4xx reply to the send request
itself they mean that no verification was created, so no managed fallback can follow. The live test must confirm them.

**60203 and 60212 stay uncertain.** 60203 (max send attempts reached) and 60212 (too many concurrent requests for the
number) both report other activity on this number. We allow three sends per 15 minutes and one in flight per number, so
on a dedicated Verify Service neither should occur. If one does, a verification our fence does not know about may be
live, and releasing a first send would be unsafe. The runbook says these codes suggest the Verify Service is shared.

### 5.2 Releasing the reservation

Generalize `cancelUnstartedSend` (`phone_dispatch.go:490-530`) into one release function with a `rejected`
flag. `dispatchReserved` (`:107-133`) calls it for an unstarted send or a `Rejection`, and `recordSend`
keeps every other outcome. The permit still ends through `finishPermit`.

| | First send | Retry |
|---|---|---|
| Operation | `canceled`; challenge id and candidate number cleared | back to `pending`; the earlier verification and code still work |
| Number's fence | released now | restored to its exact earlier deadline (`d.priorReuse`) |
| `send_attempts` | not relevant, operation ended | **stays counted** (an unstarted send still refunds it) |
| `next_send_at` | not relevant | now + 30 s |
| Redis budget | stays charged | stays charged |

If the release cannot be stored, or the operation was revoked during the send, return `ErrPhoneMFAUncertain` and leave
the fence in place.

Two accepted effects: a route that was consented to and then refused can still be enrolled when the number is proved by
the other route, and `Retry-After: 30` is a minimum, because the send budgets can require a longer wait.

### 5.3 Responses

- `/mfa/phone/setup`, `/mfa/phone/retry` and `/auth/mfa/phone/send` add `code` beside the existing `error`.
  Both writers (`phone_settings.go:591-610`, `phone_login.go:101-113`) test for a `Rejection` first.
- An unclassified 429 keeps today's long `Retry-After`, because that number really is fenced.
- **Sign-in and recovery challenges return the reason too.** The caller already passed the first proof, the server picks
  the number, and the challenge already shows its mask. Without the reason a user cannot know to switch route.
- Older Desktop builds show their generic text for 422. Showing the reason needs a Desktop change.
- Log one WARN: fixed `failure_class` (`phone_provider_rejected`), reason, route and integer provider code. Operators
  need the code to tell a disabled region from a landline.

### 5.4 Probing

Enrollment accepts any number, so a reason reveals something about it, such as "landline". The old fence was per
number and never limited trying many. The real limits stay: password and MFA step-up, 3 requests per 15 minutes per
user, and 3 sends per 15 minutes per account, number and source. `phone_opted_out` can hint at earlier use of a number;
that is accepted, because its owner needs the message. A number that is verified on another account still answers 409
instead of the refusal. A refused number is no longer fenced, so that check can be repeated within the same limits; this
is accepted too. A refused attempt also stops locking someone else's number.

## 6. PR B: consent record

### 6.1 Migration `000262_phone_consent_evidence`

Take the next free number at build time (000262 at the last update). All columns are nullable, on
`phone_mfa_consent_events`:

| Column | Type | Rule |
|---|---|---|
| `phone_ciphertext`, `phone_nonce`, `encryption_key_version` | `BYTEA`, `BYTEA`, `INTEGER` | all set or all NULL; version > 0; only on a `grant` |
| `ip_address` | `INET` | as `refresh_tokens.ip_address` |
| `client_application` | `TEXT` | `desktop`, `ios`, `android` or `web` |
| `client_version` | `TEXT` | at most 32 bytes, the `clientversion` limit |
| `grant_consent_id` | `UUID` | only on a `withdraw`; no foreign key |

- The other promised fields exist already: `route`, `captured_at` and `consent_version`.
- `SET LOCAL lock_timeout = '3s'`; CHECKs added `NOT VALID` and never validated (the 000168 reasoning).
- `COMMENT` statements replace the 000222 comments that say the number is absent and receipts are
  pseudonymous. 000222 itself is not edited.
- Grants need no change: 000229 grants at table level.
- **Down:** guarded in the 000178 shape. It takes `ACCESS EXCLUSIVE`, then refuses with `restrict_violation`
  while any row holds a new column. After a refusal, force this migration's own number, never the one below.
  Once a consent is recorded, recovery is roll-forward only.
- **Downstream numbering:** the Hosted mirror already uses numbers up to 000262, so this file gets a later number there and its
  import opens as a draft. Keep the version number out of the SQL, and renumber the test file with it.

### 6.2 The number

- Seal it once, on the grant, with the existing phone keyring. New AAD: use byte `2`, a zero owner, and
  `consent_id` (today's bytes are 0 and 1, `phone_crypto.go:48-65`). It holds no `user_id`, so it still
  opens after the account is gone, and it cannot be opened as a factor or a candidate.
- `openRetryPhoneTx` (`phone_dispatch.go:401-427`) records consent before it opens the number. Swap the
  two, so a route added on retry also stores the number.
- The factor's own copy is still deleted on removal. The receipt's copy stays until the deadline.
- **Rekey:** `mfa-rekey` rewraps every sealed receipt, linked or not, with the same compare-and-set as factors. Receipts
  join the pending count, and their table is locked `SHARE` in a separate transaction, after the operations and factors check commits,
  because a retry writes a consent record and then updates its operation. The command must not exit 0
  while a receipt needs an old key. A column check keeps it working on an older schema.

### 6.3 IP address, application and version

`PhoneRequestSource` (`phone_budget.go:20-24`) puts one small struct in the request context. Add it to the
two routes that withdraw without it: `/mfa/phone/disable` (`router.go:2301`) and the combined
`/mfa/email-sms/disable` (through `removeDeliveryPolicyTx`, `handlers.go:4290`).

- **IP:** `c.ClientIP()`, which follows the trusted-proxy setting. Unparseable becomes NULL. Never a header
  read directly.
- **Application:** `ios` or `android` from `X-Concord-Client-Platform`; `web` when `webOriginScope` matched a configured
  web origin (it sets one context flag); `desktop` when a valid version arrives with no platform; otherwise NULL.
- **Version:** `X-Concord-Client-Version`, only if `clientversion.ParseClient` accepts it; otherwise NULL.
- Both headers are claims by the client. They are evidence, never authority, and a bad one never blocks
  consent or withdrawal.
- **Gap:** the web client sends no version, so its rows have `web` and NULL until it does.

### 6.4 Lifecycle

| Event | Result |
|---|---|
| Grant | Full record, written before the send, in the reservation transaction |
| Removal, replacement | One `withdraw` row per granted route with that request's own IP, application and version, linked by `grant_consent_id`. The grant's deadline is set after the withdrawal's, so the number outlives the link |
| Account deletion | The existing foreign keys and trigger (000222:261-287) unlink the grant and start its clock. No `withdraw` row |
| Abandoned enrollment | A code was sent, so the grant stays until its deadline |
| First send released (5.2) | **Delete its grant.** Nothing was sent, and the number may be a typo that belongs to someone else |
| Rows from before this change | New columns stay NULL; no backfill. A new `PHONE_MFA_CONSENT_VERSION` makes those users consent again |

**Cleanup:** consent records are purged first and in repeated batches, and every stage runs even if another fails.

Retention stays `PHONE_MFA_CONSENT_RETENTION_DAYS` (1461 on Hosted, 30 by default). **Self-hosters get the same
record**, with that shorter default, so there is one behavior to test. The runbook tells them to disclose the new fields.

**No hash of the consent text.** The server does not hold the text, so a hash could only come from the client.
`consent_version` already identifies it, and the runbook requires a new version when its meaning changes.

### 6.5 STOP

The least that handles an opt-out: a send refused with an opt-out code returns `phone_opted_out`, and the docs say to
reply START, use another method, or remove the phone in Settings to withdraw consent. Do not remove the factor
automatically: the refusal is not an authenticated request, and removal could lock the user out.

**What we cannot detect:** the STOP reply itself, and a message dropped after Twilio accepted the request. A STOP
therefore creates no opt-out record here. Only removal, replacement or account deletion ends consent. Closing this
needs an inbound webhook, which is separate work.

## 7. Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| An allowlisted code is returned although a code was sent | Low | Fixed list, Start only, 60203 and 60212 excluded; confirm each code in Twilio's docs before merge |
| A shared Verify Service breaks the reasoning in 5.1 | Low | Runbook requires a dedicated service |
| An old key is retired while receipts need it | Medium over four years | `mfa-rekey` counts receipts and exits non-zero |
| Wrong IP because the proxy is not trusted | Medium for self-hosters | Runbook check of `TRUSTED_PROXY_CIDRS` |
| A stored receipt now identifies a person | Certain | Sealed number, no API returns it, purge at the deadline |

## 8. Tests

**PR A**
- Every allowlisted code maps to its reason. These stay uncertain: 60203, 60212, an unlisted code, a status mismatch, a
  wrong or repeated content type, an oversized body, duplicate names, trailing data, 5xx. Unknown members are accepted.
  `Check` and `Cancel` never return a `Rejection`.
- First send: the number is free at once, including for another account, and the budget stays charged.
- Retry: verification id and exact fence restored, attempt counted, cooldown set, and the earlier code still approves.
- An uncertain send is still fenced for 24h5m. A failed release stays uncertain and fenced.
- Sign-in and recovery can switch route on the same challenge. Status, `code` and `Retry-After` on all three endpoints.
  No number in the log.

**PR B**
- Migration up, down and up; the down refuses for each new column and runs its check under the lock.
- A receipt's number cannot be opened as a factor or candidate, or under another `consent_id`.
- Full record on setup and on a route added by retry. Withdrawal through both disable routes and by replacement carries
  its own metadata and link. A released first send leaves no grant.
- The number still opens after withdrawal, account deletion, expiry cleanup and disabling phone MFA. It is purged at the
  deadline with 1461 days, never before its withdrawal row.
- Rekey rewraps unlinked receipts, exits non-zero while one is pending, and runs on the older schema.
- A bad version becomes NULL, a forged forwarding header is ignored, each application value is recorded, and no number
  appears in logs or responses.

## 9. Tasks

- **PR A:** A1 `Rejection` type and parser. Then in parallel: A2 release and dispatch wiring; A3 responses and docs.
- **PR B, after A merges:** B1 migration. Then in parallel: B2 sealing and rekey; B3 request metadata. Then B4 grant,
  withdrawal and release wiring, then B5 docs. Each task carries its own tests.

## 10. Acceptance criteria

| Criterion | Target |
|---|---|
| New blocker or critical issues | 0 |
| New high-confidence security hotspots | 0 |
| Coverage on new code | at least 80% |
| Tests in section 8 | all present and passing |
| **Docs to update, PR A** | `docs/api/openapi.yaml` (three endpoints), `docs/runbooks/phone-mfa.md` (delivery, shared service, opt-out), `CHANGELOG.md` |
| **Docs to update, PR B** | `docs/runbooks/phone-mfa.md` (storage, key rotation, rollback, disclosure), `docs/api/openapi.yaml` (the "pseudonymous" text on disable), `migrations/README.md`, `.claude/rules/domains/migrations.md`, `CHANGELOG.md` |

Leave every line that contains `[internal]` unchanged. In the changelog write "phone routes" instead of a
messaging product's name, or the downstream import stops for a person.

## 11. Open questions

1. The provider documents 21610 and 30630 for Messaging. Whether Verify returns them from the send request needs a live
   test. If it does not, `phone_opted_out` never appears and nothing else changes.
2. Should the web client send its version? Until it does, web records lack one of the promised fields.
3. Is deleting the grant of a released first send acceptable (6.4)? Otherwise the number stays until the deadline.
4. There is no operator command to read a consent record. One is needed before anyone must produce one.
