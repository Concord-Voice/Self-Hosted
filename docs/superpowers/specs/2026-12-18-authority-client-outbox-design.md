# Account-Authority Client, Config and Outbox (Dormant) — Design

**Date:** 2026-12-18
**Status:** Approved (Phase 2)

---

## 1. Problem and goal

The account authority (`cmd/account-authority`, `internal/authority/*`) and the shared message contract (`internal/authoritycontract`) are built, but the control plane (CP) has no way to talk to the authority. Every later step of the account-key work needs the same three pieces first:

- a typed client that reaches the authority over the pinned mTLS channel,
- the CP's authorization key (CAK) and the configuration that names the realm, and
- an outbox that stores each signed request before it is sent, so every retry is byte-identical.

This slice builds those pieces and ships them **dormant**: merged and tested, but not wired into `cmd/server` or any route, and off on every deployment.

## 2. Scope

| Lands in this slice | Deferred |
|---|---|
| `internal/authority/credfile`: the authority's credential-file reader moved into a leaf package, so the CP reads its key under the same rules | Wiring into `cmd/server`, the signer poll, the monitor, the relay pool. *The wiring and the signer poll have shipped; see the [signer poll design](2026-12-21-authority-signer-poll-design.md).* |
| `internal/authorityclient`: configuration loading and startup checks | The CP bundle store and `authority_device_bundles` |
| `internal/authorityclient/send`: transport, leader walk, size caps | The rotation fence on `public_keys` |
| `internal/authorityclient/outbox` and migration `authority_outbox` | The local development authority verb |
| `internal/authorityclient/sign`: `TxSign` (refuses every operation) and `RelayCancelSign` (complete) | `ErasureRemintSign`, `OperatorTxSign`, `RelayRecoverSign` |

Each later step enables its own `TxSign` operations together with their preconditions and a named refusal test for each.

## 3. Decisions

1. **Signing is a package tree, not one package.** `sign/internal/cak` holds the key; `sign/txsign` may use the database (it runs inside the handler's transaction and writes the outbox row); `sign/relaysign` must not, and a `go list -deps` test refuses `database/sql` and `lib/pq` in its closure. Each entry package has its own importer allowlist. `send` imports nothing under `sign/`, so a retry can never re-sign.
2. **Registration uses the same outbox** (`lane = registration`) instead of a separate column on `pending_registrations`, so there is one byte-identical retry path.
3. **No server-name setting.** `tlspin.ClientConfig` already fixes the server name to `tlspin.ServerName`; a setting that must always equal a constant is removed.
4. **No wiring in this slice.** A test asserts that neither `cmd/server` nor `internal/api` depends on any `internal/authorityclient` package. *Superseded by the [wiring design](2026-12-20-authority-client-wiring-design.md): `cmd/server` now starts the client when it is configured, and the test allows that but no `sign/...` package.*
5. **The runtime database role cannot delete outbox rows** or change their stored bytes or keys. This narrows a runtime-role SQL compromise; against a database writer with DDL, the CAK signature over the stored bytes is the control.
6. **TLS is hybrid post-quantum only** (`SecP384r1MLKEM1024`, TLS 1.3, no classical fallback), through `tlspin`. Message size caps come from `authoritycontract`'s constants, which already reserve room for post-quantum keys and signatures; this slice adds no new limits and passes algorithm identifiers and required capabilities through unchanged.

## 4. Configuration

All-or-nothing, read by `authorityclient.LoadConfig`:

| Variable | Meaning |
|---|---|
| `ACCOUNT_AUTHORITY_URLS` | 1 to 3 `https` URLs. Unset: the client is disabled. |
| `ACCOUNT_AUTHORITY_TRUST_PATH` | The realm's trust file |
| `ACCOUNT_AUTHORITY_ANCHORS_PATH` | The realm's anchors |
| `ACCOUNT_AUTHORITY_CREDENTIALS_DIR` | Holds `cak` and `cp-tls-key` (`tls-key` until the wiring slice renamed it to match the installer), each a P-384 PKCS#8 key, read by `credfile` |

If `ACCOUNT_AUTHORITY_URLS` is set and any other variable is missing, loading fails. At load, the CAK's public key must be one the trust file lists for the CP, and the CP's TLS key must be pinned there.

## 5. Outbox

Table `authority_outbox`, keyed `(account_id, request_id)`, the authority's deduplication key. It has no foreign key to `users`: a row must exist before the account does (registration) and outlive it (erasure).

- **Write** (in the handler's transaction): lock the key; the same intent digest returns the stored row without signing again, a different digest is refused, otherwise sign and insert. The authority never receives bytes that are not already stored.
- **Send**: claim a row with a short lease (`SKIP LOCKED`), send outside any transaction, record the result in a short transaction guarded on `state = 'pending'`.
- **Outcomes**: 200 `committed` or `refused` is final. 400 is `rejected` and 409 is `conflict`; both are security events and never retried. 503, timeouts and connection errors stay `pending`, with exponential backoff from 1 s to 60 s and full jitter; the authority's replay lookup and expiry refusal make every row converge.
- **Persist before reply**: `Deliver` returns only an outcome that is already recorded, and `RecordOutcomeTx` lets later steps store the outcome in the same transaction as the data that depends on it.

## 6. Delivery

| PR | Content |
|---|---|
| 1 | `credfile` extraction (no behaviour change), code-owner protection for the new packages, this spec |
| 2 | Configuration and the `send` transport |
| 3 | Migration, outbox, sign tree and allowlists, `Deliver` and the worker |

PRs 2 and 3 may proceed in parallel after PR 1. Each merges dormant.

## 7. Testing

- `credfile`: the moved rule, ACL, FIFO, swap and size tests.
- `send`: an `httptest` server using `tlspin.ServerConfig`, asserting the negotiated group, the leader walk on `not_leader` and connection errors, and the size caps.
- `outbox` and `sign`: integration tests on an isolated `DATABASE_URL` for idempotent writes, claim leases, every outcome class and backoff; `go list -deps` tests for the allowlists and for dormancy.

## 8. Cost

None while dormant: no connections, goroutines or database load. The migration adds one empty table and one partial index. *For a configured server this is superseded by the [wiring design](2026-12-20-authority-client-wiring-design.md) § Cost.*
