# Phone delivery choices on MFA challenges

[Self-Hosted #636](https://github.com/Concord-Voice/Self-Hosted/issues/636) · [Epic #615](https://github.com/Concord-Voice/Self-Hosted/issues/615) · [Desktop #390](https://github.com/Concord-Voice/Desktop/issues/390) · [Implementation plan](../plans/2026-12-14-636-phone-mfa-challenges.md)

Proposed on December 14, 2026 against Self-Hosted `874dc19f`. Target v1.0, milestone v1.1.0.

## User outcome

An operator offers both text and WhatsApp. A person has consented to text alone. Before the first send, Desktop should show only text and a masked destination. After a send, Desktop should know when a person may request another code and when the current code expires. If recovery still requires another proof, Desktop should know which verification choices remain.

The [original phone design](2026-12-12-616-twilio-phone-mfa-design.md) and [operator guide](../../runbooks/phone-mfa.md) establish the existing proof and delivery rules. Preserve those rules. This change covers the shared Go control plane, OpenAPI, examples, tests and operator guidance. It adds no endpoint, migration, provider API, configuration switch, client UI or deployment. Desktop implementation and the Hosted import and pilot remain separate work.

## Challenge offer

Add an optional `phone_mfa` object to the existing response, alongside `methods`. This is an illustrative fragment for an account with text consent.

```json
{
  "methods": ["totp", "sms"],
  "phone_mfa": {
    "masked_destination": "+*******0123",
    "routes": ["text"]
  }
}
```

Keep `sms` as the wire method for either route. Only emit this object for an offered phone method, with a valid server mask and a nonempty, deduplicated subset of `whatsapp` and `text`. Use the configured route order. Keep the consent revision internal. Desktop can apply its display order. Omit the entire object when ineligible. Existing clients retain their normal challenge fields, defaults and WebAuthn options.

| Flow | Server response site relative to services/control-plane/internal | Rule |
| --- | --- | --- |
| Password | `auth/handlers.go` · `handleMFAChallenge` | Use the final primary sign-in methods. |
| SSO sign-in | `auth/oauth_adapter.go` · `IssueMFAChallenge` and `oauth/handler.go` · session response | Preserve the existing session envelope, including the absence of a required `mfa_required` field. |
| SSO link | `auth/sso_link.go` · `PrepareSSOLink` and `oauth/handler.go` · complete-link response | Preserve the pending link and completion kind. |
| Recovery | `auth/handlers.go` · `issueRecoveryChallenge` after either supported email proof | Require a live recovery transaction with a phone requirement. Include the offer while that proof remains outstanding. |
| Refresh, upgrade and inline step-up | Existing non-primary paths | Never offer phone here. Keep recovery-only phones out of all sign-in and linking offers. |

### Where the data comes from

Use one typed projection owned by the MFA service. The auth package can own the small response type and checker interface, following the existing dependency direction. Carry the projection with the issued challenge to each response writer. Do not teach OAuth to query the database. Avoid changing public capabilities, placing contact data in tokens, or adding a pre-login account lookup.

Check the final offered methods before reading any contact. Derive active grants and the mask from the same enabled factor and revision, using the existing masked projection and provider availability policy in `mfa/phone_factor_reads.go`. Intersect current disclosure grants with deployment routes and the specific challenge purpose. Apply the same account, recipient and proof rules as `challengeContactTx` in `mfa/phone_dispatch.go`. Validate the recovery transaction against its original factor when appropriate. Recheck eligibility at send and verification under the existing transaction boundaries. An offer never authorizes delivery by itself.

Preserve existing decisions for deployments without phone, optional unavailability with other usable factors, and mandatory proof unavailable. If eligibility cannot be established because of a read or decryption error, return the existing generic dependency failure. Never turn a required challenge into successful authentication or an empty offer. Keep raw numbers, internal identifiers, consent records, provider data and all proof material out of new response fields, logs and public capabilities.

## Accepted send

Keep the existing `POST /api/v1/auth/mfa/phone/send` body with `mfa_challenge_token` and `route`. Preserve HTTP 202 and `sent`. Return absolute RFC 3339 UTC times using the existing enrollment field names.

```json
{
  "sent": true,
  "retry_after": "2026-12-14T12:00:30Z",
  "expires_at": "2026-12-14T12:05:00Z",
  "resend_exhausted": false
}
```

Return the committed operation's `next_send_at` and `send_attempts` from the existing successful dispatch update. Use the earlier of operation and signed challenge expiry, bounded by the recovery ceremony where applicable. Expose only these four fields through a dedicated response. Keep enrollment responses unchanged.

- Set `resend_exhausted` when the operation's send limit is reached or the next permitted send would occur at or after expiry. Set `retry_after` equal to `expires_at` in that case. The boolean takes precedence. An already delivered code remains verifiable subject to the existing expiry and check limits.
- Keep the current 429 error and `Retry-After` delay in seconds. Clients use the later of the last accepted deadline and the delay measured from receipt. A delay past expiry ends resend for that attempt. Missing or invalid timing never licenses an immediate retry. Do not invent operation timing on an uncertain provider result.
- Preserve all existing error status mappings. Changing routes on a live challenge consumes the same budget. A replacement challenge must be evaluated afresh under existing operation ownership and cancellation rules. Keep prior state scoped to its original challenge.

## Recovery continuation

Email verification opens recovery. The account may require phone **and** one of the reserved inline factors. TOTP and WebAuthn are alternatives within that group. Keep the original unexpired challenge token, proof record, credential epoch, deadlines and budgets throughout. Do not reissue or echo a token on partial success.

The [OpenAPI partial response](../../api/openapi.yaml) currently forbids extra properties. Preserve its exact three fields by default. Add an optional `include_remaining_methods` boolean to `POST /api/v1/auth/mfa/verify`. Only a recovery verification with the flag true can receive the extended partial result. The flag controls presentation only. It has no effect on authorization, login or final completion.

After an inline proof with phone still required, return HTTP 200 with this shape.

```json
{
  "verified": true,
  "purpose": "recovery_challenge",
  "mfa_required": true,
  "methods": ["sms"],
  "phone_mfa": {"masked_destination": "+*******0123", "routes": ["text"]}
}
```

After phone proof with an inline group outstanding, return the same three legacy fields plus `methods` containing the remaining usable inline alternatives, with no phone object. Keep only WebAuthn choices with usable options on the same challenge. Reuse the issuer's options where valid. The client retains its original challenge context. Completing one inline alternative satisfies that group.

Share the continuation logic between `finishRecoveryInlineProof` and `completeVerifiedRecoveryPhone`. Derive remaining groups from staged proof state in `mfa/phone_recovery.go` and current policy. Respond only after successful persistence. If the required choices cannot be supplied, preserve the existing recovery failure semantics. Neither partial path grants a session or a recovery credential. Only the existing completion path can finish recovery.

## Mandatory acceptance criteria

1. Fixtures and HTTP tests prove correct field presence, absence, masks and routes across all four issuers, including replacement, disabled deployments and changed consent. No extra provider calls on issuance.
2. Accepted receipts expose only the four specified keys. The clock, route-switch, final-send, verification and 429 cases agree with stored state and the challenge deadline.
3. Both allowed proof orders, either inline alternative, recovery with just one additional group, strict legacy responses, and interrupted recovery behave as specified. A partial success cannot be mistaken for completion.
4. OpenAPI, inert Desktop fixtures and the operator runbook ship together. Validate the existing closed partial schema and the opt-in alternative separately. Keep sensitive material out of examples and captured output.
5. Honor the [repository quality gates](../../../.github/CONTRIBUTING.md#quality-gates), including at least 80% new-code coverage, at most 3% new duplication and the documented severity limits. Require independent security review before publication and again on the PR head. Record unresolved findings and the human review decision before merge.
