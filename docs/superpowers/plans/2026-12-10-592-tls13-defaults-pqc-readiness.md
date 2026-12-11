# Self-Hosted TLS 1.3 Defaults & PQC Readiness Reporting — Implementation Plan (Issue #592)

- **Issue:** `Concord-Voice/Self-Hosted#592`
- **Spec:** `docs/superpowers/specs/2026-12-10-592-tls13-defaults-pqc-readiness-design.md`
- **Branch:** `feature/592-tls13-defaults-pqc-readiness`
- **Approach / Mode:** `--approach=dynamic --mode=on-the-loop`
- **Date:** 2026-12-10

---

## Execution Waves & Dynamic Dispatch Plan

| Wave | Task | Dispatch Mode (D0–D5) | Owned Files | Dependencies |
|---|---|---|---|---|
| **Wave 1** | **T1: Nginx TLS 1.3 hardening** | Inline (D0: small targeted edits to files already in context) | `infrastructure/deploy/nginx/concordvoice.conf`, `infrastructure/deploy/nginx/admin-console.conf.template` | None |
| **Wave 1** | **T2: Coturn TLS 1.3 hardening** | Inline (D0: 3-line config edit) + `test-writer` (D3) for live consumer negative test | `infrastructure/docker/coturn/turnserver.conf`, `infrastructure/deploy/tests/test-selfhost-tls-selected-consumer.py` | None |
| **Wave 1** | **T3: `selfhost-tls.py` TLS 1.3 + PQC reporting & unit tests** | Inline (D0/D4: production edit in `selfhost-tls.py`) + `test-writer` subagent (D3: isolated test authoring in `test_selfhost_tls.py`) | `infrastructure/deploy/selfhost-tls.py`, `infrastructure/deploy/tests/test_selfhost_tls.py` | None |
| **Wave 2** | **T4: Integration & defaults test suites** | `test-writer` subagent (D3: isolated test authoring) + orchestrator execution | `infrastructure/deploy/tests/test-selfhost-tls-readiness.sh`, `infrastructure/deploy/tests/test-selfhost-tls-defaults.sh`, `infrastructure/deploy/tests/test-selfhost-byo-s3.sh`, `scripts/tests/run-selfhost-deploy-tests.sh`, `.pre-commit-config.yaml` | After T1–T3 |
| **Wave 2** | **T5: Runbook documentation** | `docs-writer` subagent (parallel with T4) | `docs/runbooks/self-hosted-tls.md` | After T1–T3 |

---

## Detailed Task Breakdown

### T1 — Nginx TLS 1.3 Hardening
- **Files:**
  - `infrastructure/deploy/nginx/concordvoice.conf` (lines 188–194, 426–431, 483–488)
  - `infrastructure/deploy/nginx/admin-console.conf.template` (lines 20–28)
- **Changes:**
  - In all 3 HTTPS `server` blocks of `concordvoice.conf`, replace `ssl_protocols TLSv1.2 TLSv1.3;` and the TLS 1.2 `ssl_ciphers ...;` line with:
    ```nginx
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve auto;
    ssl_prefer_server_ciphers off;
    ```
  - Preserve `ssl_session_timeout`, `ssl_session_cache`, `ssl_session_tickets off;`, and all renderer markers (`# CONCORD_CLIENT_IP_PROVENANCE`, `# CONCORD_MANAGED_HSTS_OWNER`, `# HTTPS — API + WebSocket Hub`, `# HTTPS — Media Plane`, and the 3 location-scoped HSTS lines).
  - In `admin-console.conf.template`, add `ssl_protocols TLSv1.3;`, `ssl_ecdh_curve auto;`, and `ssl_prefer_server_ciphers off;` under `ssl_certificate_key`, preserving `# CONCORD_ADMIN_CLIENT_IP_PROVENANCE` and single `server {` block.
- **Verification:**
  - `bash infrastructure/deploy/tests/test-control-plane-bluegreen-nginx.sh`
  - `bash scripts/tests/test-install-selfhost.sh`

### T2 — Coturn TLS 1.3 Hardening + Live Consumer Negative Check
- **Files:**
  - `infrastructure/docker/coturn/turnserver.conf`
  - `infrastructure/deploy/tests/test-selfhost-tls-selected-consumer.py`
- **Changes:**
  - Add `no-tlsv1_2` with explanatory comment under `# ── Security ──` in `turnserver.conf` (after `fingerprint`).
  - In `test-selfhost-tls-selected-consumer.py`, add a pure-stdlib TLS 1.2-only loopback probe (`maximum_version = ssl.TLSVersion.TLSv1_2`) against the booted `coturn:4.19.2-alpine` listener asserting `ssl.SSLError` refusal, proving live `no-tlsv1_2` enforcement alongside the existing TLS 1.3 `observe_tls` success check.
- **Verification:**
  - `python3 -m py_compile infrastructure/deploy/tests/test-selfhost-tls-selected-consumer.py`
  - Run `bash infrastructure/deploy/tests/test-selfhost-tls-selected-consumer.sh` (Docker-backed) if Docker daemon + image pull are available.

### T3 — `selfhost-tls.py` TLS 1.3 Enforcement & PQC Readiness Reporting + Unit Tests
- **Files:**
  - `infrastructure/deploy/selfhost-tls.py`
  - `infrastructure/deploy/tests/test_selfhost_tls.py` (authored via separate `test-writer` dispatch per D3)
- **Changes (`selfhost-tls.py`):**
  - Add constants `TLS_VERSION_REQUIRED = "TLSv1.3"`, `PQC_HYBRID = "hybrid"`, `PQC_CLASSICAL = "classical"`, `PQC_UNKNOWN = "unknown"`, `PQC_UNAVAILABLE = "unavailable"`, and closed `TLS_GROUP_CATALOG` mapping casefolded OpenSSL/IANA group names to `(canonical_token, pqc_status)`.
  - Add pure helper `_classify_key_exchange(raw_group: object) -> tuple[str, str]` and socket wrapper `_observe_key_exchange(tls_socket: ssl.SSLSocket) -> tuple[str, str]` (catching `AttributeError`, `NotImplementedError`, `OSError`, `ssl.SSLError`, `RuntimeError`, `TypeError`, `ValueError`).
  - Update `_tls_context()`: require `bool(getattr(ssl, "HAS_TLSv1_3", False))` and `hasattr(ssl, "TLSVersion")` and `hasattr(ssl.TLSVersion, "TLSv1_3")`; set `context.minimum_version = ssl.TLSVersion.TLSv1_3`.
  - Update `_observe_tls_until()`: enforce `_need(tls_socket.version() == TLS_VERSION_REQUIRED, HANDSHAKE_REFUSAL)`; capture `(key_exchange, pqc_status)` before closing `tls_socket` and return `{"tls_version": TLS_VERSION_REQUIRED, "key_exchange": key_exchange, "pqc_status": pqc_status}`.
  - Update `_main()` (`ready` branch): print `f"self-host coturn TLS ready (tls={observation['tls_version']} key_exchange={observation['key_exchange']} pqc={observation['pqc_status']})"`.
- **Changes (`test_selfhost_tls.py`):**
  - Extend `LoopbackTLS.start_server` with optional `maximum_version: ssl.TLSVersion | None = None`.
  - Add tests for:
    1. TLS 1.3 happy path + returned telemetry dict (`tls_version == "TLSv1.3"`, allowlisted `key_exchange`/`pqc_status`; on Python 3.15+ OpenSSL 4.1.1 asserts live hybrid/classical detection, on Python < 3.15 asserts `unavailable`).
    2. TLS 1.2-only server refusal (`maximum_version=ssl.TLSVersion.TLSv1_2`, bounded budget `0.6s`, `HANDSHAKE_REFUSAL_REASON`).
    3. Post-handshake version defense-in-depth (`SSLSocket.version` returning `"TLSv1.2"` or `None` → `HANDSHAKE_REFUSAL_REASON`).
    4. Prerequisite guard fail-fast (`HAS_TLSv1_3=False` → `"self-host TLS prerequisite unavailable"` without retry delay).
    5. `_classify_key_exchange` / `_observe_key_exchange` matrix: hybrid (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, lowercase), classical + aliases (`x25519`, `X448`, `prime256v1`, `P-256`, `secp384r1`, `P-384`, `secp521r1`, `P-521`), hostile/unknown strings (`"brainpoolP256r1"`, `"X25519; injected=1"`, `" X25519 "` → `("unknown", "unknown")` never echoed), and unavailable (`None`, `""`, `123`, missing `group`, `NotImplementedError`, `ssl.SSLError` → `("unavailable", "unavailable")`).
    6. `_main(["ready", ...])` stdout contract across all 4 `pqc_status` values + unchanged `admit` stdout.
- **Verification:**
  - `python3 -m unittest infrastructure/deploy/tests/test_selfhost_tls.py -k "not TestMetadataAdmission"` on host Python 3.15 (verifying live `X25519MLKEM768`!).
  - Full `test_selfhost_tls.py` (including root `TestMetadataAdmission` on Ubuntu 24.04 Python 3.12) via `test-selfhost-tls-readiness.sh` in T4.

### T4 — Integration & Defaults Test Suites
- **Files:**
  - `infrastructure/deploy/tests/test-selfhost-tls-readiness.sh`
  - `infrastructure/deploy/tests/test-selfhost-tls-defaults.sh` (new, `chmod +x`)
  - `infrastructure/deploy/tests/test-selfhost-byo-s3.sh`
  - `scripts/tests/run-selfhost-deploy-tests.sh`
  - `.pre-commit-config.yaml`
- **Changes:**
  - In `test-selfhost-tls-readiness.sh`:
    - Assert `ready.out` and `byo-ready.out` match `^self-host coturn TLS ready \(tls=TLSv1\.3 key_exchange=[A-Za-z0-9]+ pqc=(hybrid|classical|unknown|unavailable)\)$` (and on Python < 3.15 specifically `unavailable`).
    - Add a TLS 1.2-only loopback listener test (`ctx.maximum_version = ssl.TLSVersion.TLSv1_2`) verifying `selfhost_tls_ready 1` exits non-zero with `self-host TLS handshake refused` and leaks zero forbidden strings.
  - Create `infrastructure/deploy/tests/test-selfhost-tls-defaults.sh`:
    - Static checks on `concordvoice.conf` (exact count 3 HTTPS server blocks, each has `ssl_protocols TLSv1.3;`, `ssl_ecdh_curve auto;`, `ssl_prefer_server_ciphers off;`, zero `TLSv1.2` or `ssl_ciphers`), `admin-console.conf.template` (same 3 directives, zero `TLSv1.2`/`ssl_ciphers`), and `turnserver.conf` (`no-tlsv1_2`, zero `ec-curve-name`/`cipher-list`, passes `coturn-entrypoint.sh` config guards).
    - `install-selfhost.sh render_nginx` check: render `concordvoice.conf` unprivileged and assert the rendered config preserves all TLS 1.3 directives and zero `TLSv1.2`.
    - Live `nginx` check (runs whenever `nginx` is on `PATH`; fails closed when `CI` is set and `nginx` is missing, skips cleanly locally if `nginx` is absent): starts an ephemeral loopback `nginx` wrapping the rendered `concordvoice.conf` inside an `http` block with poisoned `ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve prime256v1;`, runs `nginx -t`, and proves all 3 HTTPS vhosts accept TLS 1.3 and reject TLS 1.2-only handshakes.
  - Register `infrastructure/deploy/tests/test-selfhost-tls-defaults.sh` in `SUITES` in `scripts/tests/run-selfhost-deploy-tests.sh`.
- **Verification:**
  - `bash infrastructure/deploy/tests/test-selfhost-tls-defaults.sh`
  - `bash infrastructure/deploy/tests/test-selfhost-tls-readiness.sh`
  - `bash infrastructure/deploy/tests/test-selfhost-tls-callers.sh`
  - `bash infrastructure/deploy/tests/test-control-plane-bluegreen-nginx.sh`
  - `bash scripts/tests/test-concord-selfhost.sh`
  - `bash scripts/tests/test-install-selfhost.sh`

### T5 — Runbook Documentation
- **Files:** `docs/runbooks/self-hosted-tls.md`
- **Changes (via `docs-writer`):**
  - Update intro and completion sections to reflect TLS 1.3 verification and the structured `selfhost-tls.py` status line.
  - Add **TLS protocol floor and post-quantum readiness** section covering:
    - TLS 1.3-only floor on host nginx (`443/tcp`, all server blocks including Admin Console) and coturn (`5349/tcp`; DTLS listeners disabled by default and unsupported under `no-tlsv1_2` on pinned `coturn:4.19.2-alpine`).
    - `X25519MLKEM768` hybrid PQC active by default on `coturn/coturn:4.19.2-alpine` (OpenSSL 3.5+); host nginx uses `ssl_ecdh_curve auto;` for automatic upgrade once host OpenSSL ≥ 3.5.
    - Structured `selfhost-tls.py` / `concord-selfhost health` readiness output (`tls=TLSv1.3 key_exchange=<token> pqc=<token>`) and graceful `unavailable` reporting on Python < 3.15 / OpenSSL < 3.2.
    - Manual verification command (`openssl s_client -connect <host>:5349 -servername <domain> -tls1_3 -brief` and `-tls1_2` negative check).
- **Verification:** Cross-check exact directives, token names, and security notes against T1–T3.

---

## Phase 4 Validation & Security Review Plan

1. Run all unit, integration, defaults, and regression test suites (recording actual outputs).
2. Run `verify-quality-gate` and count-drift probe per `dev-lifecycle` Phase 4.
3. Dispatch `fleet-security-reviewer` (read-only) against the complete diff (`infrastructure/` is a protected path and `#592` has `risk: security`) and `code-reviewer` + `docs-reviewer` before Phase 5 draft PR push.
