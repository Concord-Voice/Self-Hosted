# Optional phone MFA with Twilio Verify

Phone MFA is off until you configure and enable it. When it is off, Concord Voice
does not construct a Twilio client or send a phone-verification request. SMTP
email keeps its existing behavior.

Phone MFA uses one Twilio Verify Service for this deployment. Configure a
separate Service for each deployment environment. Do not reuse the Service or
lookup secret across unrelated installations.

## Before enabling

Prepare these values through the same secret-management path that supplies the
control-plane configuration.

| Setting | Purpose |
|---|---|
| PHONE_MFA_ENABLED=true | Enables phone MFA after the remaining settings validate. |
| TWILIO_VERIFY_API_KEY_SID | Restricted Twilio Verify API key identity. |
| TWILIO_VERIFY_API_KEY_SECRET | Restricted Twilio Verify API key secret. |
| TWILIO_VERIFY_SERVICE_SID | The dedicated Verify Service SID. |
| PHONE_MFA_DESTINATION_HMAC_KEY | Independently generated secret of at least 32 bytes for destination lookup. Keep it distinct from every active and retired MFA encryption key. |
| PHONE_MFA_ROUTES | Comma-separated text, whatsapp, or both. |
| PHONE_MFA_US_NUMBERS_ONLY | Set to true to accept only United States numbers, territories included, at enrollment on every route. Defaults to false. A +1 area code this release does not know counts as a United States number, and so do toll-free codes. Twilio Verify Geo Permissions cover SMS and voice, not WhatsApp. Phones enrolled before you set it keep working until you change PHONE_MFA_CONSENT_VERSION; then a phone from another country cannot opt in again. To change it while phone MFA is on, first start the control plane with PHONE_MFA_ENABLED=false (see Disable and rollback); otherwise it does not start. |
| PHONE_MFA_CONSENT_VERSION | Your published consent-disclosure revision. |
| PHONE_MFA_TERMS_URL | Absolute public HTTPS Terms URL. |
| PHONE_MFA_PRIVACY_URL | Absolute public HTTPS Privacy URL. |
| PHONE_MFA_MOBILE_POLICY_URL | Absolute public HTTPS Mobile Verification Policy URL (defaults to `https://concordvoice.com/mobile-terms`). |
| PHONE_MFA_CONSENT_RETENTION_DAYS | How long a consent record, including its phone number, is kept after the consent ends. Defaults to 30 and accepts 1 through 3650. Above 30, record why. Above 45, first complete the [longer-retention review](../policies/data-retention.md#review-longer-retention). |

Text asks Twilio Verify for SMS. Twilio can upgrade delivery to RCS or fall back
to SMS, so describe it as Text message and disclose that SMS can arrive.
WhatsApp is offered only when it appears in PHONE_MFA_ROUTES. Provision its
sender and templates before advertising it. Leave the SMS-to-WhatsApp channel
override disabled on the dedicated Verify Service. Disclose that a WhatsApp
request may fall back to SMS. [Twilio Verify channel selection](https://www.twilio.com/docs/verify/fallback-scenarios)

Before anyone requests a code, the client must show the phone-number use,
message-and-data-rates disclosure, Terms, Privacy, and Mobile Verification Policy links, and a way to
withdraw consent. The operator owns the legal text and the current
PHONE_MFA_CONSENT_VERSION. Record a new version before changing its meaning.
Your privacy notice must say that each consent record keeps the phone number,
IP address, client application and client version, and for how long.

## Enable

1. Apply the phone schema (222) and lookup indexes (223–226) in version order.
   Deploy the version containing the phone-MFA schema and readers with
   PHONE_MFA_ENABLED=false. Let every older control-plane replica drain before
   enabling phone enrollment.
2. Confirm normal SMTP registration and email MFA still work.
3. Add the complete configuration above to every control-plane replica through
   the deployment's secret-management path.
4. Restart or roll out the compatible control plane through your normal
   deployment procedure.
5. Request GET /api/v1/server/capabilities. A supported deployment advertises
   the phone-MFA capability and its allowed routes. A missing capability means
   clients must not offer phone enrollment.
6. Use a non-production or dedicated test account to enroll a number, complete
   a login challenge, and exercise recovery. Do not use an API credential or
   phone number in logs, issue comments, or repository files.

## Route gates and wire checks

Clients offer enrollment and phone delivery only when `GET
/api/v1/server/capabilities` includes `auth.phoneMfa`. The server also checks
that delivery is enabled before starting, retrying or verifying enrollment
and before sending a challenge. Authenticated owners can still check their
status and withdraw consent while delivery is disabled. Withdrawal requires
the usual factor-removal step-up. SMTP email remains independent.

| Route | Gate | Verified wire contract |
|---|---|---|
| `GET /api/v1/mfa/phone` | Bearer authentication; this owner-status route remains available when dispatch is operator-disabled | `200` returns `enabled`, `masked_destination`, `routes`, `consent_version`, and `withdrawal_available`. |
| `POST /api/v1/mfa/phone/setup` | Bearer authentication, enabled configuration, and enrollment step-up | The client supplies `phone`, `route`, `consent_version`, `consented: true`, and the route's password/MFA credentials. The server compares the echoed version with its current configured version before delivery. |
| `POST /api/v1/mfa/phone/retry` and `/verify` | Same authenticated account and original enrollment session | Retry accepts `enrollment_id` and `route`; a route switch additionally requires `consented: true` and exact `consent_version`, while an already-consented route omits both. Verify accepts `enrollment_id` and `code`, plus `email_code` when the current hardened policy requires the SMTP proof. Neither accepts a provider identifier. |
| `POST /api/v1/mfa/phone/disable` | Bearer authentication and factor-removal step-up | Withdrawal stays available to the authenticated owner even when delivery is disabled or the provider is unavailable. |
| `POST /api/v1/mfa/totp/rotate/send-code` with `method: "phone"` | Bearer authentication, enabled configuration, an active phone factor, and an authenticator app as the only inline factor | The body is `method`, the account `password` and an optional consented `route`; the server checks the password before it sends anything, and derives the number. The response has `challenge_id`, which `POST /api/v1/mfa/totp/rotate/begin` takes with the password and `code`. A repeat while the verification is live resends on the same `challenge_id`. Refused with `409` when sign-in requires the email and phone codes together. |
| `POST /api/v1/auth/mfa/phone/send` | A signed, unspent login, SSO-link, or recovery challenge and a configured route | The body is `mfa_challenge_token` and `route`; no caller-controlled number, account, purpose, enrollment ID, or provider ID is accepted. Refresh and upgrade challenges are refused. |
| `POST /api/v1/auth/mfa/verify` | Existing signed challenge plus an offered `sms` method | The phone check body is `mfa_challenge_token`, `method: "sms"`, and `code`; the server derives the delivery operation from the signed challenge. |

These are representative redacted payloads for a compatible deployment. Do not
copy a real access token, password, telephone number, code, enrollment ID, or
challenge into a shell history or a ticket.

When the public `auth.phoneMfa` capability has `enrollmentPolicyVersion: 1`,
the authenticated status response also has `enrollment_allowed`. A client must
read that field before offering setup or replacement. It is independent of
`enabled`, `routes`, and `withdrawal_available`: a first-time owner can be
allowed with no enrolled routes, while an owner with an existing factor can be
denied new enrollment and still remove that factor through the normal step-up.
Treat a missing, malformed, or unavailable policy-aware status response as no
permission to start a new enrollment. The server remains authoritative for all
offers and sends.

```json
POST /api/v1/mfa/phone/setup
{
  "phone": "+15555550100",
  "route": "text",
  "consent_version": "2026-12-12",
  "consented": true,
  "password": "<password>",
  "mfa_code": "<current-standard-factor>"
}

201 Created
{
  "enrollment_id": "<opaque-uuid>",
  "masked_destination": "+*******0100",
  "route": "text",
  "expires_at": "2026-12-12T17:05:00Z",
  "retry_after": "2026-12-12T17:00:30Z",
  "requires_email_code": true
}
```

When `requires_email_code` is true, finish the enrollment with the code from
the existing, working SMTP delivery path as well as the phone code. The email
code is bound to that enrollment, account, session, credential epoch, and
current primary email. If phone delivery succeeds and email delivery fails,
the server returns 503 with the pending `enrollment_id`, `retry_after`, and
`expires_at`. Use that ID from the same account and session to retry after
the cooldown and before expiry. Activation still requires both codes.

```json
POST /api/v1/mfa/phone/verify
{"enrollment_id":"<opaque-uuid>","code":"<phone-code>","email_code":"<email-code>"}

200 OK
{"enabled":true}
```

If the provider approved the phone code but local activation failed, repeat
the same `POST /api/v1/mfa/phone/verify` request from the original account
and session before `expires_at`. Include the email code when required.
The server rechecks the current policy and consumes the saved approval
once. It does not send another code, check the provider again or extend
the deadline. Use `POST /api/v1/mfa/phone/retry` only to retry delivery
for a pending enrollment after the cooldown.

```json
POST /api/v1/auth/mfa/phone/send
{"mfa_challenge_token":"<signed-challenge>","route":"text"}

202 Accepted
{"sent":true,"retry_after":"2026-12-14T12:00:30Z","expires_at":"2026-12-14T12:05:00Z","resend_exhausted":false}

POST /api/v1/auth/mfa/verify
{"mfa_challenge_token":"<signed-challenge>","method":"sms","code":"<code>"}
```

For password login, SSO sign-in, SSO linking and recovery after email verification,
look for `sms` in `methods` and a valid `phone_mfa` object. Show its masked destination
and only the routes it lists. The server rechecks consent before sending. Older servers
may omit the offer. Keep other available methods usable and never infer consent from
public server capabilities.

The send response omits the destination, internal IDs and proof data.
`retry_after` and `expires_at` are UTC deadlines. On HTTP 429, wait until the later of
the last accepted retry deadline and the `Retry-After` delay in seconds from receipt.
Changing routes does not reset the budget. When `resend_exhausted` is true,
`retry_after` equals `expires_at`. A delivered code remains eligible for verification
until expiry, subject to the normal check limits.

A successful `sms` verification follows the original login or SSO continuation.
During recovery, email comes first. If policy requires both phone and one of the
reserved inline methods, either remaining proof may come next. The default partial
response is HTTP 200 with exactly these fields.

```json
{"verified":true,"purpose":"recovery_challenge","mfa_required":true}
```

With `include_remaining_methods: true` in the verification body, a partial response
also lists the remaining `methods`. It includes `phone_mfa` only while phone proof
is outstanding. Keep the original challenge token and its WebAuthn options.
`mfa_required: true` means another proof is required even if `verified` is true.
See the [version 1 response examples](../api/examples/phone-mfa/v1/).

If a local error
interrupts recovery after phone approval, repeat the original `sms` verification
request, with the same code, on that same unexpired challenge. A missing recovery handler returns
HTTP 503 without a recovery token. Restore it before retrying. The server
rechecks the saved approval, the current account and factor, and all required
proofs without contacting Twilio again. A retry cannot extend the deadline
or issue a second token. A spent or expired challenge requires a new recovery
request. An existing destination quarantine can still delay a new send.

An enabled configuration with a missing, malformed, or unsafe value stops
startup with the setting name. When phone MFA is disabled, startup ignores
Twilio settings and requires no provider credentials.

## Deployment fingerprints

Before enabling and after every change, record a deployment fingerprint in the
private operator change record for every serving replica. Record the control
plane image digest or build revision, applied migration level, the durable
phone-MFA configuration generation, and a redacted `auth.phoneMfa` capability
response. Record secret-manager reference/version IDs for the API key secret,
MFA encryption key, and destination HMAC key; never record their values or a
derived digest in tickets, logs, or the repository. The replicas must agree on
the Verify Service SID, routes, consent revision, disclosure URLs, key
references, and configuration generation before traffic is enabled.

On a disable, re-enable, service change, or incompatible key/configuration
change, drain old workers and outstanding provider dispatch first. The durable
generation fences old operations; compare the new capability response and
direct route behavior on every replica before admitting phone traffic. Do not
rotate the destination lookup HMAC key while enabled factors or live fences
exist.

## What the service stores

Concord Voice encrypts the enrolled E.164 number and uses a separate keyed
digest to serialize live delivery work. Verification codes, full numbers, API
secrets and raw provider responses are excluded from normal application logs and
public responses.

Each consent writes one record per route before the first message:

| Field | Source |
|---|---|
| Phone number | Encrypted with the phone key and bound to this record. It is not on a withdrawal |
| Route, consent version, Terms and Privacy URLs, time | The server |
| IP address | The connection, by `TRUSTED_PROXY_CIDRS`. With a wrong value every record holds the proxy's address, so first sign in from a known external address and check that the newest `refresh_tokens.ip_address` row for that account holds it. No server log holds client addresses |
| Client application (`desktop`, `ios`, `android`, `web`) and version | The client's own claim. Empty when it is missing or malformed. The web client sends no version |

Removing or replacing a number stops future sends and deletes the number from
the sign-in factor. It also writes a withdrawal record for each route, with that
request's own address, application and version, and the ID of the consent it
ends. The consent record then has no account link, but it keeps the encrypted
number for PHONE_MFA_CONSENT_RETENTION_DAYS as evidence. Then the server purges
both. Account deletion has the same effect without a withdrawal record. An
enrollment that is abandoned after a code was sent keeps its record for the same
time. When the server confirms that the first message was not sent, it deletes
the record, because the number can be a typing error. If the server stops or
cannot confirm this, the record stays for the retention period. Each record
keeps the retention period it was written with, so a new value applies to new
records only.

A consent recorded before migration 287 has none of the new fields, and they are
not filled in later. A withdrawal of it still records its own request.

There is no command that reads a consent record. Reading one needs database
access and the MFA encryption key.

A STOP reply does not create a withdrawal record. The provider handles it, and
the server learns of it only if a later send is refused with `phone_opted_out`.
The factor stays on, so an opt-out cannot lock the owner out. To withdraw
consent, the owner removes the phone in Settings.

A hash-only destination fence can remain until the provider-safety window
expires, so a late provider response cannot authorize a new account. It contains
no routable number, account ID, consent record, or provider verification ID.

An hourly pass deletes every record at its own deadline, also while phone MFA is
turned off. If one is still stored a minute or more after its deadline, the
control-plane log has a `data is past its limit or unchecked` line for
`ended phone records`, with a count and an age only.

An enabled verified number takes priority over another account's enrollment.
If a sign-in or recovery challenge expires while the verification is still
pending, the same verified owner can start a new challenge. The server first
asks Verify to cancel the previous verification using its saved ID. A
confirmed cancellation or other confirmed terminal result releases the
reservation. The old code cannot complete the new challenge.

If Verify approved a sign-in code but the server could not finish signing
you in, wait for the old phone operation to expire and start a fresh sign-in.
Every delivery recorded for the expired sign-in must refer to one approved
verification. The account, credential epoch, factor revision and provider
generation must still match. The server then sends a new code for the fresh
sign-in without canceling the old verification. Current consent, sign-in
policy and send limits still apply. The old approval cannot create a session
or complete recovery.
Cleanup keeps the evidence needed for either restart only until the
reservation expires.

When canceling the saved verification, the server treats a Twilio HTTP 404
as confirmation only for [60431](https://www.twilio.com/docs/api/errors/60431)
or for [20404](https://www.twilio.com/docs/api/errors/20404) with a message
naming the exact saved service and verification. The server checks the
current factor and policy again before sending a new code. A generic 404,
a timeout or any ambiguous response keeps the reservation for the rest of
the safety window (24 hours and five minutes from the last send). Do not
clear it manually.

Rotate the destination lookup secret only in a maintenance procedure: disable
phone MFA, drain every replica, confirm there are no enabled factors or live
destination fences, then wait at least 15 minutes after the last Redis window
before changing the key.

To rotate the MFA encryption key, roll the new active key and the old
decrypt-only key to every serving replica and drain writers that still use the
old active version. Then wait 10 minutes, because an authenticator replacement
started before the change can still be finished with the old key version until it
expires. Run `mfa-rekey` from the same release as the server or
later, because an older one does not know about consent records or retained `in_recovery` snapshots and can report
success too early. It re-encrypts authenticator app secrets, verified phone
factors and the numbers in consent records, including records whose account is gone. A pending phone
enrollment or replacement can still need the old key until it finishes or
expires. Keep the decrypt-only key available and rerun `mfa-rekey` until it
exits successfully with no factors, consent records or live enrollments
requiring that key. If you retire a key too early, the numbers it sealed cannot
be read. `mfa-rekey` names each record it cannot decrypt and fails on every run
until that record is purged. Restore the missing key instead of removing the
record.

`mfa-rekey` also counts the copies of an authenticator secret and phone number
that the server keeps after an email or password change while
`ACCOUNT_RECOVERY_WINDOW` is on. It cannot re-encrypt
them. They expire after 24 hours, or after up to 7 days when the account changes
again, unless the account is in `in_recovery`, in which case unconsumed retained
snapshots stay live until recovery completes. Keep the old key until that count is zero too.

## Delivery, retries, and provider uncertainty

Each phone request is bound to one account, purpose, signed challenge and
enrolled-factor revision. Concord Voice keeps one live delivery operation for a
destination across replicas. A retry reuses the same ceremony and rate budget.
The normal manual cooldown is 30 seconds, and a ceremony permits at most three
application sends. A refused first send ends its operation, so a fresh request
in the same ceremony counts again; the account, number and IP budgets still limit
it. An IPv6 /64 is one IP. Account, route, IP, and operation budgets can also refuse a
send or retry with 429 and `Retry-After`; wait for that value rather than
starting a parallel ceremony. Twilio-managed fallback does not create a second
application send.

The service accepts only a definitive approval for its pinned Verify Service and
verification ID. A timeout, a malformed reply, or a provider 404 can describe
more than one provider state. It never grants a session or recovery authority.
The active operation becomes unavailable until its safety window ends, then the
user starts a fresh ceremony or uses another eligible factor.

A documented refusal is different: Twilio rejects the request and sends nothing.
A refused first send frees the number at once. A refused retry keeps the earlier
code and its reservation. The service counts the attempt and returns a `code`
that the app can explain. The ordinary warning carries only the fixed
`phone_provider_rejected` failure class. Authorized operators can check
the [restricted refusal record](#restricted-dispatch-evidence) for the
reason, route and provider code. A refusal cannot prove the sender stopped.

| Response `code` | Meaning | Provider codes | What to check |
|---|---|---|---|
| `phone_number_unsupported` | This number cannot receive codes | 60200, 60205, 60605, 21211, 21408, 21614 | 60605 and 21408 mean that the country is off in Geo Permissions. With no refusal record, check `PHONE_MFA_US_NUMBERS_ONLY`: the server refused the number itself, before it contacted Twilio |
| `phone_route_unavailable` | This route cannot deliver codes | 60223, 60242, 60428, 68008 | The channel is on in the Verify Service, and WhatsApp has a sender |
| `phone_temporarily_blocked` | A fraud control blocked the send | 60238, 60410, 60412, 60413 | Fraud Guard and the Verify logs. A 60410 block lasts 12 hours |
| `phone_opted_out` | The owner replied STOP | 21610, 30630 | Nothing. The owner replies START to the same sender |
| `phone_rate_limited` (429) | Twilio did not process the request | 20429 | The account's API concurrency |
| none (503) | Twilio refused the API key | 20003 | The restricted key and its Verify permission |

Every other failure keeps the number reserved for about 24 hours, because a code
may still be live. That includes 60203 (too many sends) and 60212 (too many
concurrent requests). The app's own limits are lower than Twilio's, so these two
codes suggest that another application uses the same Verify Service. Give this
deployment a Verify Service of its own.

## Recovery and factor removal

An email-only account keeps its existing recovery behavior. A verified phone on
an account with hardened recovery requires both the existing email proof and a
phone proof from the same recovery ceremony. Any required reserved TOTP or
WebAuthn proof still applies. A partial proof cannot issue a recovery token,
reset a password, or approve device or social recovery.

Disabling the provider suspends phone sends and checks. It does not remove the
enrolled factor, relax hardened recovery, or turn a partial proof into account
recovery. Keep an independently usable non-phone sign-in factor for every
phone-enrolled account. An authenticated account owner can remove the phone
factor through the ordinary MFA step-up route when the provider is disabled.
After an operator disable, use the last status response's
`withdrawal_available` value as the owner-facing availability signal; do not
advertise a new phone enrollment or delivery route.

## Restricted dispatch evidence

Before enabling phone traffic, run the existing
[security-event provisioning step](../../infrastructure/deploy/selfhost-security-event-logging.sh)
on each sending host. Verify both files in
`/var/log/concord-security/control-plane/` on every replica with synthetic
fixtures. Never send to a real recipient for these checks.

| File | Exact fields | Use |
| --- | --- | --- |
| `phone-dispatch.jsonl` | UTC `time`, `failure_class=phone_dispatch_permit_finish`, one-use `dispatch_id`, original permit `revision` | Confirm a specific local invocation ended and permit cleanup failed after retries. Delivery can still be unknown. |
| `phone-refusal.jsonl` | UTC `time`, `failure_class=phone_provider_rejected`, closed `route` and `reason`, matching numeric `provider_code` | Diagnose a documented rejection. This invocation sent nothing. |

The directory must be `2710 root:10001`. Check that each active file is a
single-link regular file at `0620 root:10001` and archives are `0600 root:root`.
Limit read access to authorized root operators. Verify group membership,
ACLs, bind mounts and collector exclusions. Keep these files out of ordinary
logs, forwarding, support exports and general backups. Check that existing
alerts still receive the fixed failure classes.

Each JSON line occupies 512 bytes, including spaces before the final newline.
The writer checks the file size under an exclusive lock before each append.
A short write fails even when the writer can remove its partial record.
If the file ends between record boundaries, every writer refuses further
appends, including after a restart. Keep dispatch closed and rotate the
damaged file under the same access and expiry rules. Verify the replacement
before resuming. Never pad a fragment or count it as terminal evidence.
A size check alone cannot prove that a record is valid.

The minute timer checks for daily rotation even when idle or at a 19 MiB
size threshold. Check for five archives at most and `maxage 6`. The writer
reopens on each event and refuses an append above 20 MiB. If validation,
locking or persistence fails, `phone_dispatch_evidence_unavailable` is the
only additional warning. No fallback record is written. Keep dispatch closed
during recovery, repair the destination and verify it before resuming.

**Operators enforce expiry.** Logrotate works on files. It cannot enforce a
deadline for individual records or catch up all missed rotations automatically.
Before rollout, assign an operator and verify a cleanup schedule for each
host and copy. Apply this procedure at least daily, before the earliest
deadline, and before using evidence after downtime, restart or restore.

1. Inspect each record's original UTC `time` in the active files, archives
   and any retained copies. Reject missing, malformed or future times.
   File modification time, restore time and retry time cannot establish age.
2. Use the earlier of seven days from that event and any stricter limit.
   Schedule disposal before the oldest record reaches its deadline.
   For mixed ages, retire the whole affected file early if individual
   records cannot be removed safely. Never re-date surviving records.
3. If cleanup failed, keep dispatch closed, isolate the affected files
   and reconcile outstanding permits independently. Remove invalid and
   overdue records from every copy before returning the files to use.
   Recheck writer permissions, rotation and the oldest remaining event.
   Record only the verification time, result and aggregate counts.

Keep the gate closed and isolate older replicas and their logs before any
rollback that could restore identifying stdout. A disabled phone feature
requires no new application startup setting.

## Disable and rollback

Use the local operator commands with an explicit `DATABASE_URL` for the
intended deployment. The gate starts open after migration 234 for compatibility.
Close it before activating a restricted policy. Only rely on a confirmed stop
once every sending replica enforces the gate.

```text
control-plane phone-mfa close
control-plane phone-mfa status
```

On a compose deployment, run each command inside the running control-plane
container, which already has `DATABASE_URL` and the database network:

```text
docker compose … exec control-plane ./main phone-mfa status
```

Use `exec`, not `run`. `run` starts a new container, and where egress
filtering applies that container may not reach the database or may carry a
different environment.

The verbs:

| Command | Does | Exit |
|---|---|---|
| `validate [--require-enabled]` | Checks the phone-MFA settings offline. A failure names the setting, never its value. | 0 valid or disabled, 1 invalid |
| `status` | Prints `revision`, `admission_open` and `pending`. | 0, or 1 while closed with permits |
| `close` | Commits the closure, then waits up to 10 seconds for `pending=0`. | 0 confirmed, 1 otherwise |
| `reopen --revision N` | Opens admission at the exact closed revision when no permit remains. | 0, or 1 refused |
| `resolve --revision N` | While closed at revision N, removes every permit older than one minute and prints each one. | 0 when none remain, 1 otherwise |

Read `close` failures by their first line:

- `closure not committed error_class=…`: nothing changed and admission may
  still be open. Fix the cause and run `close` again.
- `closure unconfirmed: committed, waiting on N unresolved permit(s)`: the
  closure is durable; N earlier senders have not finished. Check `status`
  again.
- `closure unconfirmed: committed, permit count unknown`: the closure is
  durable but the count could not be read. Check `status` again.

`error_class` is one of `timeout`, `canceled`, `gate_changed` or `database`.
The commands never print database errors, which can carry connection details.

Closure commits before waiting for previously admitted senders. Require a
successful command with `admission_open=false` and `pending=0` at the closed
revision. A timeout leaves confirmation pending. Check status again.

A sender's permit is normally removed within ten seconds of admission.
After the final failed cleanup attempt the server reports
`phone_dispatch_permit_finish` without identifiers on ordinary output.
Treat the permit as outstanding until the database confirms removal.
To recover safely, follow these steps.

1. Keep dispatch closed. Check the current closed revision and pending
   count. With authorized read-only database access, inspect only
   `SELECT dispatch_id, revision FROM phone_mfa_dispatch_permits` in the
   deployment's schema. Keep the result in the restricted operator session.
2. Account for **every** outstanding sender across all replicas. Match each
   UUID and **original permit revision** to a complete, unexpired terminal
   record. The local UUID never reaches the provider and cannot be looked up
   as a Verify SID. If proof is missing, expired, incomplete or ambiguous,
   require independent evidence that the specific sender has stopped, such
   as verified termination of all replicas that could own it. Provider
   delivery status alone is insufficient. If uncertain, stop here. Never
   replay a send.
3. Recheck closure and pending permits. Run
   `control-plane phone-mfa resolve --revision <closed-revision>` only
   after the preceding checks. Supply the current **closed gate revision**.
   The resolver checks closure and age and removes all permits older than
   one minute. It does not check the evidence. Protect its per-permit output
   under the same access and original-event deadline. If permits remain,
   repeat the checks before resolving again.
4. Require `pending=0` from `status` before reopening.

Never resolve a permit on age alone while its replica may still be running.
A provider timeout may leave delivery unknown after the sender has finished.
If the sender confirms it never called the provider, it releases a first
reservation or restores the previous verification and its original destination
deadline on retry. Rate limits still apply.

Reopen only after approval and reconciliation. Supply the observed closed
revision. Stale revisions and outstanding permits prevent reopening.

```text
control-plane phone-mfa reopen --revision <closed-revision>
```

Migration 234 operates on the connection's current schema. Its rollback uses
a three-second local lock timeout before taking exclusive table locks. A lock
timeout leaves the gate tables in place. Let active work complete, confirm the
gate is open with no permits, then retry the rollback with the same schema.
The rollback also refuses, with SQLSTATE `23001` (`restrict_violation`), while
the gate is closed or any permit remains. A refused or timed-out rollback leaves
version 233 recorded dirty with the schema still at 234: force **234**, never
233, then reopen the gate or drain the permits and retry.

Use `control-plane phone-mfa validate --require-enabled` before enabling a
candidate. It checks the supplied phone-MFA configuration without starting the
server, opening the database, constructing a provider client, or modifying
phone generation state. It cannot prove provider availability or deployment
policy readiness.

To disable the feature itself, close dispatch, drain every compatible replica,
and then set `PHONE_MFA_ENABLED=false` on every compatible replica through the
normal rollout path. Confirm new phone routes no longer send and SMTP email
continues to work. Messages accepted before closure can still arrive. A
disabled candidate can fence pending phone operations before it receives
traffic, so validate configuration before starting either rollout slot.

Do not treat a feature disable as a binary downgrade. Older binaries can only
read the legacy Redis SMS state and can conflict with durable phone-factor state.
Before booting an older binary against this database, remove phone factors
through authenticated step-up, allow phone and recovery operations to expire,
verify a compatible sign-in and recovery path for every affected account, and
follow the release-specific database rollback procedure. Roll back the lookup
indexes in reverse order (226 through 223) before the schema. Run each concurrent
index migration separately outside a transaction block. Migration 222 refuses
to discard live factors, pending phone or recovery-proof authority, retained
consent receipts, or an unexpired destination-fence quarantine; drain those
states before retrying it. Keep the additive schema while compatible readers
are still serving.

Apply migration 287 before the binary that writes consent evidence.

The steps below need `cmd/migrate` from a source checkout and a `DATABASE_URL`
that reaches the database (`./migrate -command=down -steps=1`,
`./migrate -command=force -force-version=N`). A standard self-host install has
neither. There, recover the previous release from its pre-update captures, as in
[Backup and restore](selfhost-backup-restore.md).

- **To roll back before the first consent:** stop the control plane, run the 287
  down from this release's source, then start the older image. An older image
  cannot start while 287 is recorded.
- **After the first consent:** recover by rolling forward. The down refuses while
  any record holds a number, address, application, version or grant link.
- **A failed up** (usually the 3-second lock timeout, `55P03`) rolls back whole and
  leaves 287 dirty. If `phone_mfa_consent_events.phone_ciphertext` does not exist,
  fix the cause, force **286**, and migrate again.
- **A refused or timed-out down** leaves 286 dirty with the schema still at 287. If
  the column exists, force **287**.

## Policy-aware rollout

Deploy the additive dispatch-gate schema before the release that uses it. Run
the policy-aware binary on every sending replica while admission remains
closed. While closed, every authenticated account reports
`enrollment_allowed=false`, including accounts otherwise allowed by policy.
This verifies the closed state only. Keep rollout replicas closed while
testing policy decisions separately in an isolated environment with stubbed
delivery. Open the gate only in that test environment. Read authenticated
status for two test accounts and confirm `enrollment_allowed=true` for the
allowed account and `false` for the excluded account. No delivery request is
needed. Close the test gate again and confirm zero pending permits.

Verify the public capability and local validation command on every replica. A
mixed fleet cannot provide a confirmed closure because an older replica does
not enforce permits.

Integrators may supply `api.RouterDependencies.PhonePolicy`. The default
leaves account eligibility unrestricted. Set `Required` independently of adapter
initialization so an unavailable adapter cannot disable enforcement. The
adapter uses the caller's transaction and holds mutable grant rows through
commit. Keep provider calls outside the transaction. The public capability
does not expose account eligibility or policy revisions.

Bind the original grant to the server-generated `OperationID` on the first
committed dispatch. Offers have no operation yet. A reservation can roll
back. Charge usage only at dispatch, keyed by the per-attempt `DispatchID`.
Retries must match the original grant. An authorized attempt can consume a
rate-limit slot if a concurrent stop prevents the send.

Recheck the grant before contacting the provider (`PhonePolicyCheck`),
before committing an approval (`PhonePolicyApprove`) and when using a fresh
or saved proof (`PhonePolicyUse`). Enrollment and replacement also require
`PhonePolicyActivate`. Check every recorded route that can satisfy that
verification. A provider response can cover more than one route. Keep these
decisions free of charges and never renew a grant during proof use.

Closing new sends leaves an authorized pending verification usable. A revoked
or expired grant must stay invalid even if the same account receives a new
grant for the same destination. Recheck the original expiry on every use,
including recovery token use. A policy refusal after provider verification
does not release the destination fence. Withdrawal stays available.

Before enforcing this contract, update every adapter to handle these phases
and deny unknown phases. Upgrade all verifying replicas and let unbound
operations expire or reject them. A missing required policy or an adapter
error blocks verification. Keep grants, budgets and operator permissions in
the deployment's policy implementation. During rollback, keep verification
on compatible replicas or suspend it until enforcement is restored. A pause
on new sends alone cannot protect proof use.

## Operator checks

- Confirm the public capability is absent or disabled before exposing a
  deployment with no complete phone configuration.
- Confirm every replica has the same service, route, consent and key settings
  before enabling enrollment.
- After an enable, verify the authenticated status endpoint returns only a
  masked destination.
- During an incident, use the compatible-build disable procedure first. Preserve
  the database and rate-limit state for later investigation.
- Keep the consent disclosure, Terms and Privacy pages available for the version
  recorded by each active enrollment.
