# Split login credential: server design

**Status:** reviewed by the architect (one pass) and the encryption reviewer (two cycles). **Protocol of record:** [ADR-0051](../../adr/0051-nonmedia-e2ee-context-and-credential-domains.md), "Credential proof separation". This file fixes only what the ADR leaves to the server: storage, routes, writers and slices.

## 1. Principles

1. The server is additive until the apps ship. A legacy account keeps its raw-password sign-in for apps that predate this protocol. A split account has no such path.
2. For a split account the 43-character `auth` text takes the place of the password in every existing request field, and `users.password_hash` is the ordinary Argon2id hash of that text. Routes that only verify a password need no new code, only a test. A raw password fails in all of them.
3. No protocol flag comes from a client. The stored `users.credential_protocol` selects the verifier.
4. The database refuses the writes that would break an account silently (section 2).

## 2. Storage (migration 000261)

**`users`**

| Column | Type | Meaning |
|---|---|---|
| `credential_protocol` | `TEXT NOT NULL DEFAULT 'legacy'`, `'legacy'` or `'split-auth-wrap-v1'` | selects the verifier |
| `credential_descriptor` | `TEXT`, at most 256 bytes, set exactly when the protocol is split | the canonical descriptor |
| `credential_generation` | `BIGINT NOT NULL DEFAULT 0`, `0..9007199254740991` | 0 exactly when legacy |

The generation sits beside the hash and the descriptor, so one `CHECK` holds all three together and every writer already locks that row. An upgrade is therefore always to generation 1.

The account-key generation is the existing `public_keys.key_version`. It moves exactly when the RSA key changes. `user_keys.key_version` also moves on a recovery that keeps the key, so it is not that value. The credential epoch covers those writers. `public_keys` has no unique `user_id`, so a reader refuses unless there is exactly one row.

**Trigger `account_credential_guard`** (sorts before `accountguard_material`): `BEFORE UPDATE OF` the three columns and `password_hash`, `ENABLE ALWAYS`, `search_path = pg_catalog, public, pg_temp`. One rule: if any of the four columns changes and the old or the new row is split, then the new row is split, its generation is the old one plus 1, and both the hash and the descriptor differ from the old ones.

**Trigger `account_credential_insert_guard`**: `BEFORE INSERT`, `ENABLE ALWAYS`. It refuses a legacy account whose email and hash are those of a pending sign-up with a descriptor.

**`pending_registrations`** gets a nullable `credential_descriptor` with the same limit. Promotion copies it.

**`server_identity`**

| Column | Meaning |
|---|---|
| `singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton)` | one row |
| `credential_realm UUID NOT NULL` | the server id of the descriptor |
| `synthetic_key BYTEA NOT NULL`, 32 bytes | makes the synthetic settings |

`REVOKE ALL`, then `SELECT` and `INSERT` for the runtime, with the three-role assertion of 000260. It never changes after the first insert.

- The first startup inserts the row with `ON CONFLICT DO NOTHING` and reads it back. The realm is the configured authority's realm, or a random UUID on a server that has no authority.
- With no authority configured, startup looks for an account key binding that is `pending`, `active` or `blocked`. If there is one and there is no identity row, startup refuses and names its realm and the missing setting. An authority configuration error never falls back to a random realm.
- The first authority setup uses `credential_realm` as its realm. A later setup makes a new one, and the credential realm stays. An insert-only table `authority_realms` (migration 000288) tells them apart: its migration inserts the server id if there is one already (such a server takes a random realm even at its first setup), `authority init` inserts its realm before it starts the authority, and startup with a configured authority inserts that realm if it is missing. Setup uses `credential_realm` only while the table does not hold it, and stops if it cannot read the table. A setup that fails after the insert therefore takes a new realm; that is safe, but clients then ask their users about the move.
- The synthetic key is random and lives in the database on purpose. It hides nothing from a database reader, who sees the accounts anyway, and it stays with the accounts through a restore. A key from `JWT_SECRET` would change when that secret changes, and the change itself would tell real settings from made-up ones.

**`credential_upgrade_tickets`**

| Column | Meaning |
|---|---|
| `ticket_digest BYTEA PRIMARY KEY`, 32 bytes | SHA-256 of the ticket |
| `user_id`, cascade | the account |
| `credential_epoch`, `account_key_generation`, `mfa_enabled_at` | what must still match at the commit, compared with `IS NOT DISTINCT FROM` |
| `expires_at` | five minutes after issue |
| `replay_marker`, 32 bytes, nullable | set by the commit; a ticket with a marker is consumed |

A new ticket deletes the account's unconsumed tickets. The existing cleanup loop deletes a ticket 24 hours after it expires, so a client that lost the answer can repeat.

The two ticket keys stay outside the database. They come from `JWT_SECRET` through HKDF under their own labels, as five other keys do. A new `JWT_SECRET` ends open tickets and turns a repeat into an invalid proof, and the client signs in normally in both cases.

**Migration rules.** `SET LOCAL lock_timeout = '3s'`; `pending_registrations` first, then `users`, the order of a sign-up; constant defaults; the `CHECK`s on `users` are `NOT VALID`; the new columns are classified in `migration_000189_inventory_test.go`. The down migration locks before it checks, and refuses while an account or a pending registration has a descriptor.

## 3. Routes

| Route | Auth | Purpose |
|---|---|---|
| `POST /auth/credential-settings` | none, login rate limit | `{email}` or `{identifier}` to descriptor, legacy salt and values, nonce |
| `POST /auth/login` | none | also accepts `{email or identifier, auth, legacy_proof, nonce}` in place of `password` |
| `POST /auth/credential-upgrade` | ticket | the submission and its proof |
| `POST /users/me/credential-upgrade/ticket` | session, legacy proof, MFA | a ticket for a signed-in legacy account |

The upgrade handler lives in `internal/users`, beside the password change whose functions it uses.

**Settings.** The name is an email address or a username, under the same rules as the sign-in (`resolveLoginIdentifier`), which trims and lowercases it. The synthetic values use that form. The lookup compares with it too, in any case, and among accounts whose addresses differ only by case it takes the spelling that was typed, then the lower-case one. If the synthetic values came from the raw text, `foo@x` and `FOO@x` would get two answers only when no account has the address.

| Name belongs to | Descriptor | Legacy salt |
|---|---|---|
| a split account | stored | synthetic |
| a legacy account with a hash | synthetic | real |
| a pending registration with a descriptor | that descriptor | synthetic |
| anything else, also an empty or unreadable hash and a salt that is not 16 bytes | synthetic | synthetic |

Every request computes both synthetic values, and always returns the fixed Argon2id values. A pending sign-up is found by its email address only. The nonce goes to Redis for five minutes: the key is SHA-256 of the nonce, the value SHA-256 of the normalized name. A Redis failure refuses the request.

**Sign-in with the new fields.**

1. The request carries exactly one of `password` or the three new fields.
2. `GETDEL` consumes the nonce before the lockout and account checks. Another name in the value is an invalid proof.
3. The attempt is counted in the account's own bucket, whichever name was used, or in that of the name when no account has it.
4. The server spends one Argon2id computation at the default setting: `VerifyPassword(auth, hash)` for a split account, a fixed dummy hash for everything else. The legacy proof is one HMAC on top.
5. A wrong value, a malformed value, an unknown account, an unreadable hash and a bad nonce take this same path and get the same answer.
6. A legacy hash at another Argon2id setting gets that answer too, and the server logs it. The owner can sign in with an older app, or use recovery. Hosted has none.
7. An account whose password sign-in is disabled gets its 403 only after a valid proof.

The `password` form already does the dummy computation for an unknown name. That form does not change.

**From a legacy proof to a ticket.** The sign-in method becomes `legacy_proof`, a new `AuthMethod`, and travels through the MFA challenge as every other method does. Every session mint refuses an unknown method today; two functions must now admit this one. So:

- `completeLogin` branches to the ticket after the locked checks (disabled, epoch, MFA) and the key read, and before `displaceLoginRefreshRowsTx`. It compares `mfa_enabled_at` there, sets no cookie, and emits no sign-in event, because no session starts. It logs the account id.
- Directly before `CreateFamilyTx`, an allowlist of the existing methods refuses everything else.
- `legacy_proof` joins the event enum in `internal/securityevent` and its copy in the media plane.

**The signed-in route.** It uses the stored email address of the session's account, or the stored username when the account has no address or the server takes none, and checks, in this order: nonce, `reserveLoginAttempt`, legacy proof (`recordCheckedFailure` after a wrong one, `clearLoginAttempts` after a right one), then under the `users` lock the session's family and epoch, and MFA with its own step-up purpose. It returns no key material before all of them pass. A split account gets `not-legacy`.

**Upgrade.** Parse, look up the ticket by digest, verify the proof in constant time, answer a consumed ticket, `credepoch.Begin`, then one transaction that checks everything again:

1. Locks: writer barrier, `users`, ticket, key binding.
2. Checks, in this order: consumed (the same marker answers "completed", another one is a conflict); split account (`not-legacy`); expired; submitted account UUID equals the ticket's; disabled; epoch; `mfa_enabled_at`; account-key generation; descriptor realm, and generation 1; no key binding with status `pending`.
3. Families and the epoch together, as in the password change.
4. The five blobs by migration age. `rotatePasswordPresenceOverride` first gains the keep branch that `rotatePasswordSyncDomain` has; without it, a version with an empty ciphertext erases the row.
5. The credential (`WriteTx`), `user_keys`, `refresh_tokens`, and the marker on the ticket.
6. A new `internal/accountguard` function writes back `password_matures_at`, `password_enrolled_at` and the class as they were under the lock. The trigger of 000189 stamps them again on every new hash, and an upgrade is not a new password.

Then it settles the fence and closes the families as the password change does.

## 4. Writers

```go
// WriteTx sets the hash, protocol, descriptor and generation on a locked users
// row. It refuses unless the stored credential and account-key generations are
// the ones the caller read.
func WriteTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, c Change) error
```

| Operation | Generation | Where the client gets it |
|---|---|---|
| Registration, SSO registration | 1 | fixed; the INSERT sets all four columns |
| Password change, key replacement | stored + 1 | `writeMyKeys` also returns the descriptor and the next generation |
| Recovery reset with and without the key | stored + 1 | the recovery verification answer |
| Upgrade | 1 | fixed |

- The recovery verification answer also carries the account's `public_key`. The client checks that the recovered private key matches it before it wraps that key again.
- Only the upgrade and the two recovery resets move an account from legacy to split. A password change or key replacement with a descriptor refuses a legacy account with `credential_upgrade_required`, under the `users` lock: such a request would need the raw password and would skip the private-key proof.
- A request with a descriptor carries `auth`, not a password. The server checks the exact form, and skips the strength and "must differ" rules, which move to the apps.
- A request without a descriptor is a legacy request. Only a legacy account may send it.
- `key_derivation_alg` must be `argon2id` for a legacy request and `split-auth-wrap-v1` for a split one. In the second case the stored salt equals the descriptor's salt. Today the server stores any text.
- **Repeated sign-up.** The takeover of a pending row that has a descriptor checks `pending_auth`: the client's `auth` for that descriptor, from the settings answer, or from its own memory when the first attempt used another email address. A mismatch keeps today's answer. A new app that meets a pending row without a descriptor waits until the row expires.
- **SSO linking.** A legacy account that fails the password check there gets `credential_upgrade_required` beside today's error. A new app then signs in, upgrades, and repeats the link. The raw-password link keeps working for older apps.
- **Account-key rotation** (C3) refuses a legacy account. Key replacement (`PUT /users/me/keys`) is a password-carrying reset and is not a rotation.
- The account UUID is still made at promotion. The ADR reserves it earlier for the context-bound formats, and that change moves it.

## 5. Slices

| PR | Contents | Safe to merge alone because |
|---|---|---|
| A | `internal/splitcredential`, migration 000261, server identity | nothing reads the new columns |
| A2 | `authority_realms`, first authority setup uses the server id | it changes only new authority setups |
| B | the writers for an account that is already split, `key_derivation_alg` check, the keep branch, `WriteTx`, and one test for each of the 36 operations with a split account | no account is split |
| C | settings, sign-in, ticket, upgrade, new registrations and recoveries with a descriptor, race tests, OpenAPI | it comes last, after every test of B |

An upgrade is one-way, so nothing before C can make an account split.

A and A2 ship in the same release. With only A, a first authority setup would take another realm than the credential realm. That is safe, but the two ids then never match, so startup logs a warning about it.

C carries its own migration, even if it changes little. An older server then refuses to start on that schema and cannot serve split accounts.

## 6. Tests that must exist

- Trigger: each refused write, by raw SQL.
- Settings: same shape, status and headers for split, legacy, unknown, pending, password-disabled and disabled accounts, and for case variants of one address.
- Sign-in: a nonce works once under concurrency; a proof for one email fails for another and uses up the nonce; a split account never accepts `legacy_proof`; Argon2id runs once in every failure case of both forms.
- MFA: `legacy_proof` through each completion path (TOTP, security key, backup code, email, phone, email plus phone) makes a ticket, no family and no refresh row; no key material before MFA succeeds; MFA turned on in between refuses.
- Upgrade: two concurrent submissions, a lost answer, a password reset in between, a version conflict that leaves the ticket usable, a refresh in flight, an unreadable blob that stays unchanged, an unchanged password age.
- The 36 operations: the right `auth` passes, the raw password fails.
