# ADR-0051: Non-media E2EE context and credential domains

**Status:** Proposed. Wire vectors and specialist review are required before this becomes Accepted. One exception: the server's credential writers (sign-up, recovery and upgrade) are active from migration 000289, under the approved [server design](../superpowers/specs/2026-12-24-split-credential-server-design.md). No other writer activation is authorized by this ADR.
**Scope:** Account-key wrapping, non-media ciphertext, and channel-key distribution across the TypeScript, Desktop, Swift, and Kotlin clients. Media frames use their own versioned protocol.

## Context and trust boundary

The server currently receives the same password from which the client derives the RSA private-key wrapping key. Several non-media AES-GCM writers omit the object context from additional authenticated data (AAD). A channel-key recipient and distributor also need authenticated bindings. These are separate protocol problems and must share a migration plan so a new reader never falls back to an old format after a new-format verification failure.

The control plane remains authoritative for membership and roles. An operator who grants a real attacker account membership can still authorize that account to receive future group keys. A captured authentication output permits offline password guesses; a successful guess also derives the wrapping output. Those are accepted limits of this incremental design. The account signing root stays in its protected authority boundary and is never password-wrapped, recovery-wrapped, or sent to the renderer or control plane.

## Decision

### Credential domain separation

The protocol discriminator is `split-auth-wrap-v1`. The password input is its exact UTF-8 encoding; clients do not normalize it. Every client rejects an unpaired UTF-16 surrogate or other invalid Unicode scalar sequence before derivation, rather than silently replacing it. The client generates the random 32-byte `credential_subject` and the salt when it creates or upgrades a credential, and the server stores them in the descriptor. The server reserves the final account UUID before the client wraps the account key. Pending-registration promotion uses that same UUID. A repeated sign-up for a pending registration receives that registration's descriptor back, so the same password produces the same proof; the new registration then uses a fresh subject and salt.

The client derives:

```text
root_salt = salt[16] || ASCII("concord-credential-root-v1\0")
root = Argon2id_v19(UTF8(password), root_salt, m=65536 KiB, t=3, p=4, out=32)
bind = ASCII("concord-credential-bind-v1\0")
    || ASCII(lowercase-canonical-credential-realm-UUID)
    || credential_subject[32]
    || credential_generation_u64be
prk = HKDF-Extract-SHA256(salt=bind, IKM=root)
auth = HKDF-Expand-SHA256(prk, ASCII("concord-auth-secret-v1\0"), 32)
wrap = HKDF-Expand-SHA256(prk, ASCII("concord-wrap-key-v1\0"), 32)
prefs = HKDF-Expand-SHA256(prk, ASCII("concord-prefs-key-v1\0"), 32)
```

The fixed text after the 16-byte salt keeps `root` apart from every legacy Argon2id output. A legacy password hash and a legacy wrapping key use the same Argon2id settings with a salt of exactly 16 bytes. Without the text, a server that holds a legacy hash could present its salt in a descriptor, and `root` would equal the hash it already has.

`credential_generation_u64be` is the eight-byte, big-endian, zero-extended encoding of the descriptor's exact integer in `1..9007199254740991`. The server advances the generation monotonically, refuses rollover at that bound, and never reuses a generation for a different credential. The shared corpus includes the maximum generation and its eight encoded bytes.

`auth` is sent as unpadded base64url (43 ASCII characters) in a versioned proof field. The server stores its ordinary password verifier over that ASCII value. `wrap` and `prefs` are client-only key inputs. The **credential realm** is a random UUID that identifies the server in this protocol; an API hostname is transport configuration and cannot substitute for it. Every server has exactly one, and it never changes. A server that already has an account authority takes the authority's realm UUID. A server without one stores a random UUID, and its first authority setup takes that UUID as the authority realm. A later authority setup makes a new authority realm and leaves the credential realm unchanged. `realm` means the credential realm everywhere in this document, and the authority realm only where the text says so.

The client remembers the credential realm of each server at first contact. It asks the user before it goes on, and **before any secret is derived**, when:

- a server presents a realm other than the remembered one;
- a server presents a realm that the client remembers for another address; or
- the client holds an authenticated authority trust chain for the server, does not remember a credential realm for it, and the chain names another realm. After a second authority setup, every new client gets this question.

The question shows both addresses or realms, refuses by default, and continues only after the user confirms a move. This is trust on first use. A hostile server can still claim the realm of another server that this client has never seen. A user who has the same password on both servers then gives it a proof that works on the other one.

The credential descriptor is one canonical UTF-8 JSON array, with no whitespace, escapes, objects, or trailing bytes:

```text
["split-auth-wrap-v1","<realm-uuid>","<subject-b64>",<generation>,"<salt-b64>",65536,3,4]
```

`realm-uuid` is the credential realm in lowercase canonical 36-byte form. `subject-b64` is standard padded base64 of exactly 32 bytes (44 ASCII characters); `salt-b64` is standard padded base64 of exactly 16 bytes (24 ASCII characters). Decoding followed by re-encoding must reproduce each field byte for byte. `generation` is an unsigned decimal integer in `1..9007199254740991`, without leading zeroes. The complete descriptor is at most 256 bytes. A known split account receives its stored descriptor. Legacy and unknown identifiers receive deterministic synthetic descriptors from a dedicated, domain-separated server secret, with the same field shapes, allowed values, status, and rate-limit class. No pre-auth field contains the public account UUID. The answer always has the same shape, and unknown identifiers get stable synthetic values. A caller who polls one identifier can still see its values change at an upgrade or a password change, and an unusual legacy hash setting marks an old account. Registration and SSO sign-in already disclose account state in other ways, so this decision claims a uniform shape and cost, not that account state is hidden.

#### Legacy login proof

**The client never sends the raw password, and no server answer can ask for it.** There is no raw-password continuation. This replaces the earlier proposal, in which a legacy client sent its raw password after it verified an independent, authority-signed statement that the account was still legacy. That statement needed a public directory, independent observers and an audited import, and none of them is planned.

The server already stores `H`, the 32-byte Argon2id output of a legacy account's password. The client computes the same `H` and proves that it knows it:

```text
H = Argon2id_v19(UTF8(password), legacy_salt[16], m=65536 KiB, t=3, p=4, out=32)
legacy_proof = HMAC-SHA256(H, ASCII("concord-legacy-login-v1\0")
    || ASCII(lowercase-canonical-credential-realm-UUID)
    || credential_subject[32]
    || SHA-256(name)[32]
    || nonce[32])
```

- `credential_subject` is the subject of the descriptor in the same answer. `name` is the sign-in name, an email address or, on a server that accepts it, a username. It is the exact UTF-8 text that the client sends in both the settings request and the sign-in request; the server hashes the received bytes and does not normalize them for this digest.
- The settings answer for every identifier holds the descriptor, the legacy salt, the legacy Argon2id values and a random 32-byte nonce. For a split or unknown identifier, the legacy salt is stable and synthetic, from the same server secret under its own label. The made-up values come from the name trimmed and lowercased, and the account lookup compares with that form, so that two spellings of one name get one answer whether or not an account exists. The server binds the nonce to the name, trimmed and lowercased with Go's `strings.ToLower`, and consumes it atomically with the first attempt that presents it, valid or not. A nonce expires five minutes after it is issued. An expired, unknown or already used nonce is an invalid proof.
- The nonce and the proof travel as standard padded base64. So do the ticket, the challenge and the upgrade proof below.
- The client accepts only the legacy values above and a salt of exactly 16 bytes, and refuses anything else before KDF work. Another setting needs a new entry in this list and in the corpus.
- The client sends `auth` and `legacy_proof` together, for every account. The server checks the one that the account's stored protocol selects. It never accepts `legacy_proof` for a split account.
- A client that has opened the account key under a `split-auth-wrap-v1` descriptor remembers, for that realm and sign-in name, that the account is split. From then on it sends 32 fresh random bytes in place of `legacy_proof`. An honest server never checks the proof of a split account, so the sign-in does not change, and the request has the same shape. Removing the server from the app clears this memory; that is the way back after an operator restores a server from a backup that is older than the upgrade.

Before the client remembers that an account is split, each sign-in gives the server an HMAC under `H`, made with a 16-byte salt that the server chose, even when the account is split and the sign-in succeeds. A hostile server can use it to guess the password offline. This is worse than a captured `auth`: the server can give every account the same salt, so one Argon2id evaluation per guess tests every proof it holds. The client chose the salt behind a stored `auth`, but a hostile server can present another descriptor at any sign-in, so the same holds there. A client that remembers the descriptor of an account can refuse another one with the same generation, but a higher generation can be an honest change. The server does not receive the password, `wrap` or `prefs`. Someone who holds a stolen `H` can produce a valid `legacy_proof`, so a legacy proof alone never gives a session: it leads only to the credential upgrade below, which also requires the account's private key.

Clients reject any descriptor whose Argon2id values differ from exactly `(65536 KiB, 3, 4)`; changing these values requires a new protocol discriminator. These values match the current client derivation constants and have documented security-owner design signoff; the proof, migration, and writer activation retain their separate gates. The vector corpus includes a lower-parameter descriptor that every client rejects before KDF work.

Every invalid proof before MFA, including an unknown account, a wrong split proof and a wrong legacy proof, has the same status, response shape, error class, and attempt-budget charge, and costs the same Argon2id work. A valid legacy proof does not release legacy key material or an upgrade ticket until MFA succeeds. The implementation must test response and bounded timing equivalence across these cases; correct credentials necessarily proceed to the normal MFA state.

`credential_protocol` selects verifier semantics; `user_keys.key_derivation_alg` describes the private-key wrap format. The following inventory is the S0 classification gate. It identifies the password-bearing routes that must be audited before activation; it does not activate the split protocol on any route.

| Surface family | Classification | S0 requirement |
|---|---|---|
| Pending registration, registration, login, password recovery, sessions, ownership confirmation, user password change, and account-authenticated OAuth or SSO linking | Account credential | Must use the versioned account-credential contract before activation. |
| E2EE key reveal (`RevealMyKeys`, `current_password`) and account-security posture changes (`PatchSecurity`, `current_passphrase`) | Account credential | These direct password-verifier rails must use the versioned contract and each needs a migrated-account test before activation. |
| MFA, generic step-up, and the DM-purge step-up path | Factor verification | Must consume the account-credential verifier through the versioned contract; their second factors remain their own protocols. |
| Admin and bootstrap credentials | Separate administrator credential | Must remain separately classified and must not silently inherit `split-auth-wrap-v1` or the account private-key-wrap semantics. |

The implementation review must enumerate direct and adapted verifier callers within each family, including authority-mediated flows, and add a migrated-account test for every family before activation.

#### Credential upgrade

A valid legacy proof, followed by MFA, gives no session. It gives a random 32-byte upgrade ticket that lasts five minutes and commits at most once. The server stores only `ticket_digest = SHA-256(ticket)`. The ticket is bound to the account, credential epoch, credential and account-key generations and MFA state. The account-key generation is the server's `public_keys.key_version`.

The ticket answer holds exactly what the client needs without a session: ticket, challenge, account UUID, account public key, wrapped private key with its `key_derivation_salt` and `key_derivation_alg`, credential realm, next credential generation, and a version with its ciphertext for each preference blob.

The client then:

1. checks that the credential realm is the one it used for this sign-in;
2. opens the old key locally and checks that it matches the account's public key;
3. makes a fresh random subject and salt, and builds the new descriptor from them, the realm and the next generation. The server never proposes the subject or the salt;
4. derives `auth`, `wrap` and `prefs`, and encrypts the private key and the preference blobs again;
5. opens the challenge and sends the submission with its proof.

The server refuses a descriptor that is not canonical, or whose realm or generation is not the one in the ticket answer. It stores the submitted descriptor. The proof binds that descriptor to the holder of the private key.

```text
challenge = RSA-OAEP(account public key, hash=SHA-256, MGF1=SHA-256, empty label,
    ASCII("concord-upgrade-challenge-v1\0") || ticket_digest[32] || secret[32])
submission_digest = SHA-256(ASCII("concord-upgrade-submission-v1\0")
    || for each field: length_u32be || field)
upgrade_proof = HMAC-SHA256(secret,
    ASCII("concord-upgrade-proof-v1\0") || ticket_digest[32] || submission_digest[32])
```

- The client checks the tag, the exact length and the ticket digest inside the challenge before it uses the secret. Every failure is the same error to the server.
- The server derives `secret = HMAC-SHA256(k, ASCII("concord-upgrade-secret-v1\0") || ticket_digest)`. `k` is a 32-byte key for this use only, kept outside the database. The server never stores `secret`.
- The submission has exactly 14 fields, each the exact UTF-8 text of the submitted value: account UUID, new descriptor, `auth`, wrapped private key, and then an expected version and a ciphertext for each of `preferences`, `saved_gifs`, `friend_organization`, `link_preview_policy` and `presence_overrides`. A version is canonical decimal in `0..9007199254740991`, without leading zeroes.
- Each blob has one of three forms, the same three that a password change uses for its four `sync_domains`. A password change accepts these forms for the presence overrides too, with one difference: current apps send an empty document at version `0`, so there it is accepted and not stored. Version `0` with an empty ciphertext asserts that no row exists. Version N > 0 with a ciphertext replaces the row at version N. Version N > 0 with an empty ciphertext checks the version and **keeps the row unchanged**, for a blob that the client could not decrypt. Version `0` with a ciphertext is refused.
- This change keeps the ciphertext formats. The wrapped private key is standard padded base64 of `nonce[12] || ciphertext || tag[16]` from AES-256-GCM under `wrap`, over the same private-key bytes as today and without additional data. The four preference domains and the presence overrides keep their current envelopes, with `prefs` in place of the password-derived preferences key. The context-bound formats below replace them later, as a separate change. The server stores `key_derivation_alg = 'split-auth-wrap-v1'` and the descriptor salt as `key_derivation_salt`.
- `submission_digest` covers `auth`, so the server neither stores nor logs it. The committed transaction stores `HMAC-SHA256(k2, ASCII("concord-upgrade-replay-v1\0") || submission_digest)` with the consumed ticket, where `k2` is a second 32-byte key for this use only, also kept outside the database.

One transaction locks the account, checks again that it is enabled and that its MFA state, epoch and generations still match the ticket, replaces the verifier protocol, descriptor, private-key wrap and preference ciphertexts, advances the credential generation and epoch, revokes every earlier session family, and consumes the ticket. It preserves the RSA public key, account-key generation, and decryptable history. The server verifies `upgrade_proof` in constant time before the transaction; a wrong proof is refused and consumes nothing. An account that is already split refuses an unused ticket as `not-legacy`, before any other comparison. A submission whose generation or versions do not match the ticket or the stored rows is a conflict and consumes nothing. A descriptor with another server's realm is refused as malformed and also consumes nothing. After a commit, a repeat with the same stored value returns only that the upgrade completed, and any other submission with that ticket is a conflict. In both cases the client signs in normally, with MFA. A client that retries after a lost answer sends the same bytes again. A timeout or ambiguous commit is reconciled from durable status before any retry. An upgrade waits while a key rotation is unresolved or a key enrollment is pending.

A legacy account that already has a session upgrades through an authenticated route with the same proof for that session's own account, MFA and ticket. No other operation accepts `legacy_proof`. A bearer token alone cannot authorize the change. In-flight login, refresh, and upgrade races must be tested.

**Rules for every writer.** Registration, SSO registration, password change, key replacement, both recovery resets and the upgrade are the only operations that set the account credential. Each one submits a descriptor: a registration uses generation 1, and every other writer uses the stored generation plus 1, which the server returns in that flow's authenticated answer. The server refuses any other value. Each writer compares the credential and account-key generations before it writes. A new app upgrades a legacy account before it links SSO; the raw-password link stays for older apps until a release ends it. An account-key rotation refuses a legacy account. An upgrade does not count as a new password for the password-age rule.

#### Limits that stay

- Two accounts can have addresses that differ only by case, because sign-up through a provider stores the address as given. Each spelling then gets the settings of its own account, which shows that both exist.
- A made-up descriptor always has generation 1. A descriptor with a higher generation therefore shows that the sign-in name has an account whose split credential was changed at least once.
- On a server that accepts usernames, the email address and the username of one account get the same descriptor, or the same legacy salt. Someone who already has both can see that they belong together. An app needs those values before it can prove anything, so the server cannot hide this.
- The key for made-up settings is in the database. Someone with an old backup can use it to tell made-up settings from real ones, also for accounts that are newer than the backup.
- A client that loads its interface from the server is only as trustworthy as that server, because the interface sees the password.
- A server that recorded a password before the upgrade can derive `auth`, `wrap` and `prefs` of the upgraded credential from it and the stored descriptor, and can still open the old copy of the private key. A new password ends the first. Only a new password together with a new account key ends both.
- On a device's first sign-in to an account, a hostile server can collect a legacy proof under a salt of its choice and test it against one table that all accounts share.
- During an upgrade, a hostile server that holds `H` can name the salt of `H` as the salt of the old private-key wrap. It then knows the wrapping key and can offer a private key of its own with the matching public key. A client refuses a wrap salt that equals the legacy salt of the same settings answer, which stops only a careless server: it can send another legacy salt there. The client therefore also compares the public key with the one it remembers for the account. A device that never opened the account's key cannot notice the exchange.
- A client from before this protocol still sends the raw password.
- A captured `auth` can be used again until the password changes. MFA still applies, and `auth` does not open the key.
- A user whose old private key does not open cannot upgrade, and must reset the account through recovery.
- A dishonest server can still hand out false public keys for other accounts. The account-key authority work closes that, not this change.
- A preferences key that was saved for recovery before an upgrade does not open the preferences written after it. The same is true of every password change.

### Canonical non-authority context

New non-authority contexts use ASCII bytes of one positional JSON array:

```text
["concord-e2ee-context",1,"<registered-tag>",<registered-fields...>]
```

There is no whitespace, escape, object, optional field, or trailing byte. UUIDs are lowercase canonical 36-character strings; binary values use standard padded base64 with exact re-encoding; integers are `0` or unpadded decimal in `0..9007199254740991`. Each tag fixes field count, order, type, enum values, and per-field caps. The whole context is at most 4096 bytes. A reader parses and validates, re-encodes, and requires byte-for-byte equality. Authority-signed objects continue to use the existing, separately frozen authority protocol-v1 codec; this registry does not extend it.

The following field lists are positional. `realm`, `scope_id`, and account/object identifiers are canonical UUIDs; `scope` is `channel` or `dm`. `key_epoch`, `account_key_generation`, `recipient_key_generation`, `credential_generation`, and `recovery_key_generation` are integers in `1..9007199254740991`. The v1 enum registry is closed: a reader rejects an unknown value before decryption, and a writer cannot select a generic fallback.

| Tag | Fields after tag |
|---|---|
| `message-v1` | realm, scope, scope_id, message_id, sender_id, key_epoch, content_kind |
| `blob-v1` | realm, account_id, blob_purpose, schema_version |
| `account-ek-wrap-v1` | realm, account_id, key_purpose, account_key_generation, credential_generation |
| `recovery-wrap-v1` | realm, account_id, key_purpose, recovery_purpose, recovery_key_generation, account_key_generation |
| `recovery-prefs-wrap-v1` | realm, account_id, key_purpose, recovery_purpose, recovery_key_generation, credential_generation |
| `attachment-v4` | realm, scope, scope_id, file_id, uploader_id, key_epoch, file_nonce_b64, flags, chunk_index, total_chunks, chunk_size |
| `channel-key-capsule-v1` | realm, scope, scope_id, key_epoch, recipient_id, recipient_key_generation, distributor_id, distributor_root_digest_b64 |

For `attachment-v4`, `file_nonce_b64` decodes to exactly 16 bytes, `flags` is `0`, `chunk_size` is exactly `8388608`, `total_chunks` is an unsigned 32-bit wire field limited to `1..10000` by the existing multipart upload contract, and `chunk_index` is an unsigned 32-bit wire field in `0..total_chunks-1`. Readers reject out-of-range geometry before allocation or decryption. The binary header is exactly 28 bytes. Changing any of these wire constraints requires a new attachment tag and version.

`key_purpose` is valid only in the listed tag-purpose pairs. `account-rsa-oaep4096-pss-sha256` is the only value for both `account-ek-wrap-v1` and `recovery-wrap-v1`: the RSA account key pair may decrypt OAEP/SHA-256 account-key capsules and make its existing PSS/SHA-256 age claim. This does not designate the separate P-384 authority signing root. `preferences-aes256-gcm` is the only value for `recovery-prefs-wrap-v1`; it identifies the raw 32-byte AES-GCM preferences key derived for the named credential generation. Readers reject every unlisted tag-purpose pair before unwrap, and the corpus mutates each applicable wrap.

`account_key_generation` comes from protected account-key authority state and identifies the RSA account key being recovered. `credential_generation` is the exact generation from the authenticated `split-auth-wrap-v1` descriptor and identifies the preferences key derived from that credential. A legacy account without that authenticated split descriptor cannot emit `recovery-prefs-wrap-v1`; its existing preferences-key recovery ciphertext remains legacy-readable. `recovery_key_generation` is a monotonic per-account value reserved under authenticated step-up before client encryption and committed by compare-and-swap with the recovery-key row. The private-key and preferences-key wraps created by one enrollment or replacement carry the same generation. It is never inferred from ciphertext, cached client state, or a post-write database value. The current server-internal `user_recovery_keys.material_version` assignment is not this pre-encryption reservation contract; that contract must exist before either new recovery writer activates.

| Enum | Allowed v1 values | Rule |
|---|---|---|
| `content_kind` | `message-body` | The existing encrypted message body. A distinct plaintext semantic needs a new registered value and vector set. |
| `blob_purpose` | `preferences`, `saved_gifs`, `friend_organization`, `presence_overrides` | Each listed preference-domain producer uses its own value. `link_preview_policy` has no value yet and keeps its current format until one is registered. A blob cannot be accepted under another purpose. |
| `(blob_purpose, schema_version)` | `(preferences, 1)`, `(saved_gifs, 1)`, `(friend_organization, 1)`, `(presence_overrides, 1)` | These are the only v1 blob schema pairs. Both writer and reader select the expected pair locally; every other pair fails before decryption. |
| `recovery_purpose` | `user-account-recovery-key` | The current user-held account recovery key only. Trusted-device recovery v2 and future social recovery remain separate protocols. |
| `attachment-v4.flags` | `0` | Every nonzero value is reserved and rejected. |

Expected context comes from authenticated or local sources, never from unauthenticated server metadata alone:

| Field | Required provenance |
|---|---|
| `realm` | The credential realm that the client remembers for the selected server, under the rules of "Credential domain separation". |
| `scope`, `scope_id` | The selected channel or DM route. |
| `account_id` | Authenticated account identity from the protected session or account authority. |
| `message_id` | On write, client allocation before encryption and idempotent server persistence. On read, the candidate persisted ID from the selected route's message record; the GCM tag must authenticate its equality before plaintext release. The record alone is not trusted. |
| `sender_id`, `uploader_id` | On write, the authenticated local session. On read, the candidate server-derived author in the selected route's message record and, for uploads, the verified enclosing message and authenticated attachment reference. The GCM tag must authenticate the declared identity; caller-supplied identity or ciphertext metadata alone is not trusted. |
| `key_epoch` | On write, the current authorized epoch in verified conversation-key state. On read, the candidate historical message epoch must resolve to verified key state for that exact epoch and authenticate under its GCM tag; an attachment read inherits the epoch from its verified enclosing message. The current epoch is never substituted for a historical one. |
| `content_kind`, `blob_purpose` | The closed local producer registry above. |
| `schema_version` | The reader's locally expected version for the closed `blob_purpose` pair; never an unauthenticated server-selected schema. |
| `key_purpose`, `recovery_purpose` | The closed tag-specific local registry and protected key or recovery handle. |
| `file_id` | Upload initialization, cross-checked against the authenticated message reference. |
| `file_nonce_b64` | Writer-generated 16-byte cryptographic random value carried in the v4 header. The reader validates its canonical encoding and length, uses it only as candidate AAD, and releases no chunk until its tag authenticates that value. It is not the attachment identity. |
| `flags`, `chunk_index`, `total_chunks`, `chunk_size` | Fixed zero flags and a bounded local chunk plan on write; on read, the expected ordinal and authenticated v4 header geometry, checked against actual chunk boundaries before plaintext release. |
| Account and key generations | Protected authority or credential state, with the pre-encryption recovery-key reservation and compare-and-swap rule above. |
| Capsule recipient and distributor fields | Protected handles and authority state, never raw server key JSON. |
| `distributor_root_digest_b64` | Standard padded base64 of exactly 48 bytes, equal to `active_root_digest` in independently verified account-authority status for the distributor. It is not a product-root `delegation_gen`, a control-plane key object, or a caller-supplied value. |

For a new message, the client allocates `message_id` before encryption and the server persists that ID. An identical retry by the same sender returns the existing message; reuse with different protected fields conflicts. For an attachment, upload initialization already returns `file_id`; the client retains it and binds it to every v4 chunk and final authenticated message reference. The server checks that session, committed file, and message metadata name the same ID. A v4 reader takes `realm` from the credential realm that the client remembers for the selected server, `scope` and `scope_id` from the selected channel or DM route, and `file_id`, `uploader_id`, and `key_epoch` from the verified enclosing message context and its authenticated attachment reference. It rejects any disagreement with server file metadata before constructing per-chunk AAD; server metadata alone is never the expected context. The v4 reader therefore depends on the verified new message context and cannot activate first. `fileNonce` remains random nonce material, never the attachment identity.

AES-GCM uses a fresh 12-byte nonce from the platform cryptographic random source (Web Crypto `getRandomValues` or the native equivalent), a 16-byte tag, and the exact context bytes as `additionalData`. A test-only random-source seam must prove nonce generation and reject reuse; production never accepts caller-supplied nonces. New text envelopes have distinct non-base64 prefixes (`m1:`, `b1:`, `ek1:`, `rw1:`) followed by standard padded base64 of `nonce || ciphertext || tag`; readers dispatch by prefix before decryption. The attachment v4 binary header retains the v3 28-byte geometry with version byte 4, and each chunk authenticates its expected `attachment-v4` context. The writer must retain v3's uniform multipart geometry. A missing or mismatched expected context fails; it never triggers trial decryption with an older format.

Both recovery-wrap tags may use `rw1:` because their existing storage slots are distinct and typed. The reader chooses exactly one expected tag from its local recovery operation and target key purpose, never from a server-supplied slot label; it never tries the other recovery tag after an authentication failure.

### Channel-key distribution

Only a protected verified recipient-key handle may enter a new wrap. The RSA-OAEP-4096/SHA-256 `label` is exactly the canonical `channel-key-capsule-v1` context bytes. A complete distribution must bind the capsule digest, recipient and distributor identities, protected key generations, scope, and epoch to a distributor proof from its authority-bound P-384 root. The recipient must verify that proof, protected account-to-key bindings, a trusted control-plane authorization receipt, and equality of all envelope and expected-context fields before RSA decryption.

This ADR does **not** register `distribution-intent-v1` or `distribution-authz-v1` as wire formats or authorize a distribution writer. The follow-on channel-distribution decision must freeze the distributor's signed bytes and signature encoding, the control plane's delegated-CAK signer and trust-generation reference, the receipt's signed bytes, signature bytes, storage representation, and verification inputs. It must also prove transaction-fenced membership, VIEW permission, distributor key possession, recipient key generation, and channel or DM rotation rules before a receipt can be issued. An incomplete wrap is not readable as complete until its receipt is durable. A removal prevents later receipts; it does not expire a historical receipt or destroy previously decryptable ciphertext. These are required invariants under the stated control-plane membership trust model, not yet an interoperable receipt format.

### Migration and activation

New readers explicitly dispatch by stored format. Legacy messages, whole-file attachments, chunked attachment v2/v3, and old account wraps remain readable during migration; new-format verification failure never falls back to a legacy reader. Generic untyped blob encryption and unauthenticated shared-secret helpers are not new-protocol writers. Trusted-device recovery v2 remains its own existing protocol.

S0-A freezes this document's registries, provenance rules, and required vector categories, not generated bytes or a corpus serialization. S0-B0 freezes the test-only carrier in `docs/design/nonmedia-e2ee-v1-vector-serialization.md`; no corpus bytes are generated until its independent review is complete. S0-B then creates the shared, read-only conformance corpus; it must contain a positive context for every tag including `recovery-prefs-wrap-v1`, exact canonical bytes, Argon2/HKDF outputs including invalid-Unicode rejection, AES-GCM AAD mutations including tampered attachment metadata, RSA label, distributor-root-digest, and cross-tag key-purpose mismatches, descriptor uniformity, the legacy login proof, the upgrade challenge with its wrong-tag, wrong-ticket and wrong-length refusals, the upgrade proof, upgrade replay/race outcomes, and one altered-context case per bound field. The small single-chunk corpus rejects altered attachment `chunk_index` and `total_chunks` at geometry validation; the carrier also requires separate full-size AES-GCM regressions for valid alternate values of those fields before production activation. The same corpus must pass in Go, shared TypeScript, Desktop, Swift, and Kotlin. Its generator and contents receive SHA-384 pins before this ADR is Accepted. Distributor and CAK signature vectors remain in the follow-on channel-distribution decision; S0 only vectors the `channel-key-capsule-v1` context and label.

**Corpus SHA-384:** `fa59cd5708b3522e380f28b7e5de7ea980b0781b46e42ce89d13489b6b8edf76d0aa597e457432bf2cbf2a2158235ec7`

**No way back.** The first upgraded account sets the lowest server version that may run against that database, and the down migration refuses while a split account exists. There is no switch that returns a client to raw-password sign-in, because a hostile server could use it. New clients refuse a server without this protocol.

**Acceptance requires:** the pinned credential parameters, the legacy login proof and the credential upgrade have documented security-owner design signoff. Exact tag-scoped `key_purpose`, `recovery_purpose`, `content_kind`, `(blob_purpose, schema_version)`, attachment flag and geometry registries, every producer's expected-context provenance, and the shared byte vectors must still be frozen and reviewed. A separate channel-distribution decision must freeze its proof and receipt format before that writer can activate. Except for the server's credential writers, the Proposed layouts are not an implementation license until those reviews pass.

Writer activation, old-client exclusion, future encryption material, rollback, and legacy-reader retirement require a separate client-cutover decision and cross-client evidence. Protected recipient/root handles require the account-key authority work. The final social-recovery transcript waits for verified contacts and Recovery Circle share policy. Raw wrap-key persistence has a separate owner. This ADR does not decide those interfaces, and apart from the server's credential writers it enables no new writer.

## Rejected shortcuts

- A raw-password fallback, with or without a proof that the account is legacy, gives a hostile server the wrapping key.
- A renderer signing root or first-contact pin duplicates the account-key authority and leaves first contact unauthenticated.
- An API-origin KDF binding changes credential identity when transport hostnames move.
- A client-selected account UUID transfers identity allocation to an unauthenticated client.
- An expiring distribution receipt strands historical or offline ciphertext.
- A universal one-byte envelope prefix can collide with legacy binary formats; each producer gets explicit dispatch.
