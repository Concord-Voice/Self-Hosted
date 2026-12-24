# ADR-0052: Post-quantum epoch grants and recovery

**Status:** Proposed. This ADR selects a packaged-pilot profile and acceptance gates. It does not authorize protected-epoch writers or production suite activation.
**Scope:** Per-device conversation-key grants, protected epoch activation, stale-client refresh, and recovery of account key material for the post-quantum migration in [#46](https://github.com/Concord-Voice/Self-Hosted/issues/46).

## Context

An E2EE conversation epoch needs a fresh symmetric conversation key delivered to every eligible recipient device. The resulting grant set must remain tied to the verified recipient roster, device-key generations, conversation scope, epoch, and protection floor. It must also survive membership changes, device replacement, client retries, and recovery without returning a current key to a retired recipient.

The immediate migration must accommodate a standardized post-quantum KEM, a code-based alternative, versioned envelopes, and existing clients. The server's role is to distribute authenticated opaque grants and to activate a complete epoch. It does not learn the conversation key.

## Decision

### Packaged-pilot profile

The first packaged pilot uses the IRTF CFRG draft `MLKEM1024-P384` application KEM profile. It combines ML-KEM-1024 with P-384 using the draft's fixed encodings and combiner. The implementation must reject noncanonical component encodings and validate the complete draft profile against its published vectors. This profile is a pilot choice, not a final production suite decision.

HQC-5 v5.1 remains the alternate candidate. It offers a code-based assumption distinct from ML-KEM's module-lattice assumption. The implementation reserves explicit suite identifiers and envelope capacity for HQC rather than treating it as a fallback after a protected epoch begins.

ML-KEM-1024 with X25519 remains an experimental cost baseline. It is useful for comparing implementation and transport cost, but it is not named as a production application-KEM profile unless a reviewed, fixed combiner and vector corpus are adopted. X-Wing is not interchangeable with this profile because it uses ML-KEM-768.

ML-KEM-1024 is standardized in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). The packaged-pilot profile follows [CFRG concrete hybrid KEM draft -04, section 4.3](https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.html#section-4.3). HQC remains a retained candidate in line with [NIST's HQC selection](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption).

### Epoch distribution and activation

For every protected epoch, the distributor creates one fresh conversation key and one authenticated grant for each eligible device. The authenticated grant context includes, at minimum:

- protocol and suite identifiers;
- authority realm, conversation scope and scope identifier;
- epoch, protection floor, predecessor commitment and activation revision;
- recipient account, recipient device identifier and recipient key generation;
- distributor identity and verified distributor-key generation;
- canonical roster and proposal commitments.

The distributor computes a canonical roster and proposal digest before constructing any grant. Each grant authenticates that precomputed digest, its recipient, and its intended epoch. The completed canonical grant set is then hashed into a signed activation manifest that also names the precomputed digest. The grants do not authenticate the completed ciphertext-set digest because that would be circular. Sends reference the activated manifest and its epoch.

The control plane accepts bounded staged grant uploads. It activates an epoch atomically only after the completed grant set, signed activation manifest, verified roster, required protection floor, and the distributor's active permission and verified signing-key generation agree. Clients verify the activation manifest and its authorization chain before accepting the grant. A membership, device-key, permission, predecessor, or activation-revision change invalidates an incomplete stage. Activation is the point at which sends under the epoch can proceed.

The independently retained checkpoint for the roster, recipient generations, activation revision, and authorization chain must be current. On rollback, witness lag, or checkpoint unavailability, protected writes and recovery release pause. A protected epoch key is never wrapped under a weaker suite. The product decision whether an incapable member is excluded or delays the epoch remains open.

A client that presents an otherwise authenticated stale roster or grant must receive `refresh_required`. It fetches a fresh signed roster and its own grant, verifies continuity from retained trust state, opens the grant locally, and reseals the pending draft under the activated epoch. Channel HTTP, channel WebSocket, and group-DM WebSocket writes use the same admission rule. A refusal stores no message. A successful refreshed retry stores one message. Grant fetch verifies that the requesting device is currently eligible. Before resealing, the sender verifies the authorized manifest, its own recipient generation, and the suite floor. A removed recipient receives no successor grant.

Automatic retry after a lost acknowledgement remains disallowed until a stable operation identifier and server-side deduplication contract are specified and tested.

### Recovery and device replacement

Recovery material is a protected release. Before release, the recovering client signs or otherwise proves possession of the private key corresponding to its currently enrolled recovery or recipient key. The server issues an expiring, request-bound challenge that binds the account, recipient key identifier and generation, recovery purpose, and exact independently authenticated commitment. The proof is verified and the challenge is atomically consumed with release. Possession of a challenge alone proves nothing. The commitment covers the recovery purpose, account, recipient key identifier and generation, suite, backup generation, ciphertext, salt, and every additional released protected field.

The release transaction verifies the current commitment and requester eligibility while holding the recovery row lock through the protected-field read. It returns no recovery token, ciphertext, salt, or auxiliary protected fields if either check fails. A client authenticates the commitment before installing recovered material. The backup-row lock does not serialize a concurrent device replacement at the authority. The release transaction therefore verifies the retained current authority state and its checkpoint within the same admission decision. Replacement and release must have a single observable order. If replacement commits first, release to the retired recipient returns no protected fields. If release commits first, it grants access only to the generation authorized at that point. If that order cannot be established, hold the release.

When a device loses eligibility, the system rotates any shared recipient secret known to that device and issues the successor epoch only to eligible recipients. Removing a device record, advancing an epoch, or rejecting its sends does not revoke a copied shared private key. The design must define an independent recovery path for the case in which no enrolled device remains.

### Measured pilot inputs

The following local, same-provider measurements inform the pilot choice. They were measured with Bouncy Castle 1.87 on an Apple M5 Pro in one warm JVM. Each result represents one device per account, one fresh 32-byte conversation key per rekey, 100 warmup exchanges, and nine 500-device repetitions. The direct JSON body includes one grant per device.

| Profile | 500-device sender median | Direct JSON body |
| --- | ---: | ---: |
| ML-KEM-1024 + X25519 experimental baseline | 49.87 ms | 1,149,559 B |
| MLKEM1024-P384 draft profile | 293.95 ms | 1,191,559 B |
| HQC-5 v5.1 + X25519 experimental baseline | 804.49 ms | 9,717,559 B |

The MLKEM1024-P384 profile matched ten published draft vectors in Go and Java before timing. At 500 devices with a 64 KiB staging cap, its modeled grant distribution required 20 data uploads and 1,249,310 total staged bytes. The HQC baseline required 167 uploads and 9,808,251 bytes. These costs occur during rekey and activation. Ordinary active-epoch sends use the symmetric conversation key.

The measurements do not establish physical-device latency, energy use, network time, service concurrency, constant-time behavior, or production capacity. They support selecting a pilot profile that can be measured on packaged clients while retaining the alternative suite. The public measurement receipt is recorded on [#46](https://github.com/Concord-Voice/Self-Hosted/issues/46#issuecomment-7613756015).

## Evidence and boundaries

Isolated handler tests exercised an eligible recovery of the current encrypted backup in three runs. They also exercised a proposed release gate at the existing recovery response boundary. A backup accepted under generation 1 was refused when replayed against a retained generation-2 commitment. A retired device proof was refused without secret-bearing fields. An eligible generation-2 device received and opened the current backup. These tests establish the required check order for the design. They do not show that the released HTTP contract currently carries device proof, commitment, generation, or enrollment authority.

Isolated write-path tests exercised stale grant admission through channel HTTP, channel WebSocket, and group-DM WebSocket. Each stale attempt stored zero messages. Each client refresh, local grant open, reseal, and retry stored one message. The signed-grant publication, refresh reads, and device credentials were controlled test fixtures. Production activation requires the durable protocol and client implementations described below.

## Delivery plan

### v1.1 before the Rust port

1. Freeze canonical envelope, suite, grant, roster, commitment, error, and operation-identifier formats, including vector generators and rejection cases.
2. Add bounded staging, atomic activation, stale-head invalidation, and exactly-once retry semantics to the control plane.
3. Add authenticated device eligibility and commitment verification at every recovery writer and release path, including replacement and no-surviving-device recovery.
4. Keep RSA compatibility readable during migration. A client that cannot meet a protected epoch's suite floor withholds its grant and does not downgrade the epoch.

### Packaged-client and mobile acceptance

[Desktop #142](https://github.com/Concord-Voice/Desktop/issues/142) supplies the shared Rust core and custody work required for packaged Desktop verification. [Desktop #151](https://github.com/Concord-Voice/Desktop/issues/151) supplies signed release packages. [Mobile #63](https://github.com/Concord-Voice/Mobile/issues/63) adopts those packages for iOS and Android.

v1.2 runs the vector corpus, malformed-input rejection, mixed-version behavior, recovery, device replacement, full rekey timing, peak memory, battery, and network measurements on signed Desktop, physical Android, and physical iOS builds. A protected epoch cannot ship until these clients interoperate under the selected suite and recover without lowering the required protection floor.

## Conditions that reopen the choice

The pilot profile or the production suite decision must be revisited when any of the following occurs:

- credible cryptanalysis or standards guidance materially changes the assessment of ML-KEM-1024 or the pinned HQC revision;
- independent review finds a flaw in the exact hybrid transcript, component validation, implicit rejection, or constant-time implementation;
- packaged Desktop or physical mobile clients cannot meet defined rekey, memory, battery, or interoperability requirements;
- measured service, storage, replication, or network bounds make the selected distribution strategy unacceptable at required membership and churn;
- recovery, device replacement, or rollback tests show that a retired holder can obtain future protected material;
- an eligible client cannot refresh, verify, and activate the complete current grant set without a downgrade or unsafe automatic retry.

## Consequences

The project can begin versioned protocol and staging work before the Rust port lands. The first packaged pilot has a concrete profile and a measurable capacity budget. The code-based candidate remains available while the pilot validates client support and operational cost.

Production enablement remains gated on the exact hybrid construction, independently authenticated device eligibility and backup commitment, complete cross-client vectors, packaged-client evidence, and a reviewed retry contract. This ADR deliberately does not convert a benchmark, an isolated fixture, or a standardized component into permission to enable a protected epoch.
