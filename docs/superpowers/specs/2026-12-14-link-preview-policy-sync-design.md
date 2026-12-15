# Store link-preview policy as an independent encrypted record

Proposed on 2026-12-14 against Self-Hosted `65aec7e5`. See the [implementation plan](../plans/2026-12-14-link-preview-policy-sync-control-plane.md).

## Invariant

A general preferences write must never modify the user's link-preview policy or its version. Older clients replace the complete ciphertext in `user_preferences`. The server cannot extract or merge an encrypted field. A separate row gives policy writes, version checks and notifications their own lifecycle while preserving the existing general API.

## Shared protocol

The server advertises `features.linkPreviewPolicySync: true` on `GET /api/v1/server/capabilities` only when it supports the complete contract, including password rotation. The authenticated endpoint is `/api/v1/users/me/link-preview-policy`. Identity comes from the session. No request or event carries plaintext policy fields.

| Operation | Contract |
| --- | --- |
| GET | 200 with `{"link_preview_policy":null}` for confirmed absence, or an object under that key containing `encrypted_data`, positive integer `version` and RFC 3339 `updated_at` |
| PUT | Require base64 `encrypted_data` and integer `expected_version`. Zero creates only if absent. A positive value updates only the matching row. First version is 1. Success returns 200 with `{"version":n}`. |
| Import from general preferences | Also supply positive integer `expected_preferences_version` with `expected_version:0`. Check both versions in the same transaction. |
| Conflict | 409 with `code: "version_conflict"` and `current_version` for the policy (0 if absent). Re-read both sources after an import conflict. No unconditional retry. |
| Notification | After an ordinary write commits, send `link_preview_policy_updated` to the owner with only `{"version":n}`. Clients fetch the record. |
| Password change | Add `sync_domains.link_preview_policy` and return `sync_domain_versions.link_preview_policy` for clients sending it. If omitted while a policy row exists, return 409 with `code: "client_update_required"` and a readable update message. |

The new domain alone allows **196,608 base64 characters** (192 KiB), including during rotation. The existing 65,536-character ceiling cannot fit two 200-entry lists of 253-character ASCII names. Compact JSON for the proposed longest mode and both full lists takes 102,534 bytes. The existing 12-byte IV, 16-byte tag and base64 encoding bring that example to 136,752 characters. Pin the bound with actual encrypted fixtures. Leave other domain limits unchanged.

## Storage and writes

Add `link_preview_policies` in the next available paired migration (currently 000233). Follow `friend_organization` with a UUID user primary key referencing `users(id) ON DELETE CASCADE`, non-null ciphertext text, a positive integer version starting at one and `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`. No default rows, data backfill or second index. The owner runs the migration. Verify the runtime group introduced in 000229 and narrowed in 000230 can read and write through existing default grants. Never grant a broad role to make a test pass.

Place both handlers in the authenticated user group. Apply the existing per-user limits for encrypted collections (30 reads and 10 writes per minute). Validate the body before starting a transaction. Require an explicit integer version, reject null, negative or out-of-range values, reject malformed or empty ciphertext and extra policy fields. Permit a source version only on create. Use 400 for invalid requests, 401 for missing or stale authentication, 429 for rate limiting and a generic 5xx for storage failures. Never log bodies. Respect existing transport body limits and test the largest legitimate request through the router.

1. Begin a transaction, acquire the user's `FOR NO KEY UPDATE` lock and check the credential epoch, matching the existing encrypted writer.
2. For migration, check the source preferences version under that lock before locking the policy row. Normal general writers use the same user lock. A missing or changed source conflicts even if the policy is still absent.
3. Require an exact target version. Insert only for an absent row and version zero. Otherwise update with the matching version predicate and advance the version and timestamp. No upsert that can replace a competing creation. Roll back on conflict or error.
4. Return the committed version and issue the version-only notification after commit. GET returns the authenticated owner's record or explicit null. The authenticated user is the sole selector. No general update event is necessary.

## Compatibility with password changes

Password rotation changes the encryption key. An old client knows nothing about the separate ciphertext. Allowing it to complete a password change while a policy exists could make the policy unreadable on every device.

- Retain the three required existing members when `sync_domains` is present. A legacy request can omit the entire object or send the valid original three. Under the user lock, after normal authentication and before committing changes, reject omission of the new member when the policy exists. The transaction must leave credentials, sessions and all domain versions unchanged. A valid legacy request with no policy continues to work. Distinguish that omission from an explicitly malformed new member.
- A supporting client sends the fourth domain with a required `expected_version`. Zero verifies absence without creating a row. A positive version and ciphertext rotate the row. A matching positive version alone preserves a previously unreadable row. It cannot restore already lost keys. Reject mismatches with the existing sync-domain conflict response and roll back the entire change.
- Preserve lock order by migration age. Lock users, general preferences, saved GIFs, friend organization, presence overrides, then link policy. Preserve the existing credential fence, step-up and commit handling. Include the fourth version when supplied. Do not broadcast during password rotation. Confirm intentional key-loss cleanup follows the existing encrypted domains wherever they are cleared.

## Rollout and rollback

Deploy the migration and full API to all serving nodes before enabling clients. Mixed server versions must not advertise support through a node that can still route password changes to an older writer. Verify capability and write/read behavior on each service separately. An unsupported service leaves updated clients in local-only mode. There is no server backfill. Clients migrate only complete, validated restrictions after a confirmed null read. They must never infer unrestricted permission from the old privacy boolean.

Once records exist, retain the password guard and policy data through a rollback. Reverting to a binary that silently skips the fourth domain risks data loss. Stop new policy writes and preserve reads and the guard while fixing forward. Exercise the down migration only on empty or disposable databases. Require a separate data-preservation decision for any populated rollback.

## Acceptance criteria

1. General legacy writes leave the separate ciphertext, version and timestamp unchanged. Other users cannot affect the owner's record.
2. Concurrent creators, stale source versions and stale target versions cannot overwrite a winner. Only a successful ordinary write emits an owner-only event.
3. Both password request generations, all rotation states, lock ordering and conflict rollback pass in an isolated database. No permission or body limit regresses for existing routes.
4. Update the API and migration references, verify the new runtime role and pass the repository checks and independent reviews before publication.
