# Self-Hosted TLS 1.3 Defaults & PQC Readiness Reporting — Final Spec (Issue #592)

- **Issue:** `Concord-Voice/Self-Hosted#592`
- **Parent Epic:** `#591` — Transport-Layer Post-Quantum Cryptography & TLS 1.3 Defaults
- **Date:** 2026-12-10
- **Milestone:** `v1.0.0`
- **Labels:** `release: 1.0`, `area: media-plane`, `area: ops`, `risk: security`, `type: enhancement`
- **Design Panel:** `fleet-architect` (Modes 1–3), `fleet-system-engineer`, `fleet-researcher` (Context7 verified)

---

## 1. Problem Statement

Self-hosted Concord Voice deployments currently permit TLS 1.2 downgrade on both host nginx (`infrastructure/deploy/nginx/concordvoice.conf` across all 3 HTTPS server blocks, plus `infrastructure/deploy/nginx/admin-console.conf.template` omitting `ssl_protocols` and inheriting host defaults) and `coturn` TURNS (`infrastructure/docker/coturn/turnserver.conf`, port `5349/tcp`). Although `coturn/coturn:4.19.2-alpine` already supports `X25519MLKEM768` out of the box via Alpine's OpenSSL 3.5+, clients can still downgrade to TLS 1.2, and `infrastructure/deploy/selfhost-tls.py` currently floors verification at `ssl.TLSVersion.TLSv1_2` without confirming TLS 1.3 or reporting negotiated key-exchange / post-quantum readiness.

---

## 2. Verified External Contracts (Context7)

- **nginx (`ngx_http_ssl_module`, Context7 `/websites/nginx_en`, `https://nginx.org/en/docs/http/ngx_http_ssl_module.html`):**
  - `ssl_protocols TLSv1.3;` enforces TLS 1.3 only (supported on OpenSSL 1.1.1+, including Debian 12 / Ubuntu 24.04 OpenSSL 3.0).
  - `ssl_ciphers` configures TLS ≤ 1.2 cipher lists only and has no effect on TLS 1.3 AEAD suites; omitting it removes dead configuration.
  - `ssl_ecdh_curve auto;` (default since nginx 1.11.0; explicit setting overrides any outer `http`-block curve list) delegates group selection to OpenSSL's built-in list, automatically negotiating `X25519MLKEM768` on OpenSSL 3.5+ with zero config changes while remaining valid on OpenSSL 3.0.
  - `ssl_prefer_server_ciphers off;` overrides Debian/Ubuntu `/etc/nginx/nginx.conf` defaults (`on`) and lets clients select preferred TLS 1.3 AEAD suites.
- **OpenSSL (Context7 `/openssl/openssl`, `openssl-3.5.9/NEWS.md`, `wiki/TLS1.3`):**
  - OpenSSL 3.5.0+ includes and prefers hybrid PQC KEM groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) by default; `ssl_conf_command` is unnecessary.
- **coturn (`turnserver(1)`, Context7 `/coturn/coturn`, `man/man1/turnserver.1`):**
  - `no-tlsv1_2` enforces `TLSv1.3` minimum on `5349/tcp` (`SSL_CTX_set_min_proto_version(tls_ctx, TLS1_3_VERSION)`). Although `turnserver(1)` states `TLSv1.3`/`DTLSv1.2`, upstream `coturn` `4.19.2` (`src/apps/relay/mainrelay.c:4522-4537`) disables DTLS listeners by default unless `--dtls` is passed and calls `SSL_CTX_set_max_proto_version(dtls_ctx, DTLS1_VERSION)` when `no-tlsv1_2` is set; opt-in DTLS is therefore unsupported on pinned `coturn:4.19.2-alpine`.
  - Default `--ec-curve-name` and `--cipher-list` use OpenSSL library defaults for TLS 1.3 (automatically negotiating `X25519MLKEM768` on `coturn/coturn:4.19.2-alpine`).
- **Python `ssl` (CPython, Context7 `/python/cpython`, `Doc/library/ssl.rst`, `v3.14.10` & `main`):**
  - Python 3.10+ requires OpenSSL ≥ 1.1.1 (PEP 644); `ssl.HAS_TLSv1_3` still guards custom `no-tls1_3` builds.
  - `SSLSocket.version()` returns `"TLSv1.3"`.
  - `SSLSocket.group()` was **added in Python 3.15** and is absent in Python 3.11–3.14 (Debian 12 / Ubuntu 24.04). It backs onto `SSL_get0_group_name()`, which returns lowercase / OpenSSL-alias group names (`x25519`, `prime256v1`, etc.) and raises `NotImplementedError` on OpenSSL < 3.2.

---

## 3. Design Decisions & Panel Reconciliation

| # | Decision | Choice | Rationale |
|---|---|---|---|
| **D1** | PQC key-exchange detection & sanitization | Pure stdlib `SSLSocket.group()` feature detection + closed `TLS_GROUP_CATALOG` | Preserves zero-subprocess, single-monotonic-deadline, zero-ambient-trust, and zero-raw-diagnostic-leak invariants (`selfhost-tls.py`, `test_selfhost_tls.py`, `test-selfhost-tls-readiness.sh`). Unrecognized non-empty strings map to `("unknown", "unknown")`; absent `group()`, `None`, `""`, non-`str`, or `NotImplementedError`/`ssl.SSLError`/`OSError` map to `("unavailable", "unavailable")`. |
| **D2** | Case sensitivity & OpenSSL aliases | Casefolded lookup table (`raw_group.casefold()`, no `.strip()`) | Handles OpenSSL's `"x25519"`, `"prime256v1"`, `"p-256"` aliases accurately while mapping whitespace-padded or hostile strings to `("unknown", "unknown")`. |
| **D3** | Local pre-commit parity vs hook image | Register `test-selfhost-tls-defaults.sh` in `scripts/tests/run-selfhost-deploy-tests.sh` `SUITES`; extend `.pre-commit-config.yaml` (`selfhost-deploy-tests` `files:` regex) and `test-selfhost-byo-s3.sh` (`tls_inputs`) to cover `infrastructure/deploy/nginx/concordvoice.conf`, `infrastructure/deploy/nginx/admin-console.conf.template`, and `infrastructure/deploy/tests/test-selfhost-tls-defaults.sh`; do **not** modify `Dockerfile.selfhost-hook` | Ensures local pre-commit triggers `run-selfhost-deploy-tests.sh` on nginx TLS template and suite edits as well as `selfhost-tls.(sh\|py)` and `turnserver.conf`, while CI (`pr-ci.yml`) installs `nginx` and auto-runs all `infrastructure/deploy/tests/test-*.sh`. `test-selfhost-tls-defaults.sh` runs static + `render_nginx` + coturn-config checks everywhere and live `nginx` TLS 1.3/1.2 handshakes whenever `nginx` is on `PATH` (failing closed if `CI` is set and `nginx` is absent). |
| **D4** | Coturn protocol floor directive | `no-tlsv1_2` alone | Enforces `TLSv1.3` minimum on TCP TURNS (`5349/tcp`) in one directive while satisfying `coturn-entrypoint.sh`. DTLS listeners are off by default (`--dtls` is not enabled) and explicitly documented as unsupported under `no-tlsv1_2` on pinned `coturn:4.19.2-alpine` (whose `mainrelay.c` caps `dtls_ctx` to `DTLS1_VERSION`). |
| **D5** | Live coturn TLS 1.2 refusal verification | Daemon-free `test-selfhost-tls-defaults.sh` + live stdlib TLS 1.2-only refusal probe in `test-selfhost-tls-selected-consumer.py` | Keeps `test-selfhost-tls-defaults.sh` compatible with `--network none`; `test-selfhost-tls-selected-consumer.py` already boots pinned `coturn:4.19.2-alpine` with the shipped `turnserver.conf`. Runbook documents external `openssl s_client -tls1_3 -brief` verification for `X25519MLKEM768`. |
| **OQ1** | `admin-console.conf.template` scope | **Included in #592** | `admin-console.conf.template` currently omits `ssl_protocols` and silently inherits TLS 1.0–1.2 defaults from `/etc/nginx/nginx.conf`. Hardening it closes the last TLS 1.2 vhost in `infrastructure/deploy/nginx/` with zero renderer/test breakage (`concord-ctl.sh` `render_admin_config()` checks `server_blocks == 1` and `# CONCORD_ADMIN_CLIENT_IP_PROVENANCE`). |
| **OQ3** | Installer `render_nginx` verification | **Included in `test-selfhost-tls-defaults.sh`** | Exercises the real unprivileged `install-selfhost.sh render_nginx` output through `nginx -t` and live loopback TLS 1.3/1.2 handshakes. |

---

## 4. Component Specifications

### 4.1 Host nginx (`infrastructure/deploy/nginx/concordvoice.conf` & `admin-console.conf.template`)

In all **3** HTTPS `server` blocks of `infrastructure/deploy/nginx/concordvoice.conf` (API/apex lines 189–191, Media lines 426–428, TURN 444-sink lines 483–485):
- Replace `ssl_protocols TLSv1.2 TLSv1.3;` and `ssl_ciphers ...;` with:
  ```nginx
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve auto;
  ssl_prefer_server_ciphers off;
  ```
- Preserve `ssl_session_timeout 1d;`, `ssl_session_cache shared:SSL:10m;`, `ssl_session_tickets off;`, and all renderer markers (`# CONCORD_CLIENT_IP_PROVENANCE`, `# CONCORD_MANAGED_HSTS_OWNER`, `# HTTPS — API + WebSocket Hub`, `# HTTPS — Media Plane`, and the 3 location-scoped HSTS lines) byte-for-byte.

In `infrastructure/deploy/nginx/admin-console.conf.template` (under `ssl_certificate_key` before `# CONCORD_ADMIN_CLIENT_IP_PROVENANCE`):
- Add:
  ```nginx
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve auto;
  ssl_prefer_server_ciphers off;
  ```

### 4.2 Coturn (`infrastructure/docker/coturn/turnserver.conf`)

Under `# ── Security ──` (after `fingerprint`):
```ini
# Enforce TLS 1.3 minimum on 5349/tcp. DTLS listeners are off by default
# (no --dtls flag) and unsupported with no-tlsv1_2 on coturn 4.19.2, which
# caps dtls_ctx max version to DTLS1_VERSION in mainrelay.c.
# OpenSSL 3.5+ defaults in coturn/coturn:4.19.2-alpine negotiate X25519MLKEM768 automatically.
no-tlsv1_2
```
- Do not add `ec-curve-name` or `cipher-list`.
- Complies with `coturn-entrypoint.sh` (lines ≤ 1022 bytes, bare `use-auth-secret`, no credential source).

### 4.3 Self-Host TLS Observer (`infrastructure/deploy/selfhost-tls.py`)

1. **Prerequisite guard (`_tls_context`):**
   - Require `hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN")`, `hasattr(ssl.SSLContext, "hostname_checks_common_name")`, `bool(getattr(ssl, "HAS_TLSv1_3", False))`, `hasattr(ssl, "TLSVersion")`, and `hasattr(ssl.TLSVersion, "TLSv1_3")` — failing closed pre-loop with `TLSRefusalError("self-host TLS prerequisite unavailable")`.
   - Set `context.minimum_version = ssl.TLSVersion.TLSv1_3`.
   - Keep exclusive leaf anchor (`load_verify_locations(cadata=first_leaf_pem)`), `hostname_checks_common_name = False`, `VERIFY_X509_PARTIAL_CHAIN`, and zero ambient trust/keylog exposure.
2. **Post-handshake enforcement & telemetry (`_observe_tls_until`):**
   - After `tls_socket.do_handshake()` and deadline/peer-DER validation, enforce `_need(tls_socket.version() == "TLSv1.3", HANDSHAKE_REFUSAL)`.
   - Keep existing retry-until-deadline loop and `HANDSHAKE_REFUSAL` stage reason (preserving `test-selfhost-tls-selected-consumer.py` exit-code-3 mapping).
   - Capture `(key_exchange, pqc_status) = _observe_key_exchange(tls_socket)` while `tls_socket` is open, before the TOCTOU `_read_public_leaf` check and `finally: tls_socket.close()`.
3. **Closed-vocabulary classification (`TLS_GROUP_CATALOG`, `_classify_key_exchange`, `_observe_key_exchange`):**
   - Hybrid (`"hybrid"`):
     - `"x25519mlkem768"` → `("X25519MLKEM768", "hybrid")`
     - `"secp256r1mlkem768"` → `("SecP256r1MLKEM768", "hybrid")`
     - `"secp384r1mlkem1024"` → `("SecP384r1MLKEM1024", "hybrid")`
   - Classical (`"classical"`):
     - `"x25519"` → `("X25519", "classical")`
     - `"x448"` → `("X448", "classical")`
     - `"secp256r1"` / `"prime256v1"` / `"p-256"` → `("secp256r1", "classical")`
     - `"secp384r1"` / `"p-384"` → `("secp384r1", "classical")`
     - `"secp521r1"` / `"p-521"` → `("secp521r1", "classical")`
   - Unrecognized non-empty `str` → `("unknown", "unknown")` (never reflected verbatim).
   - Missing/non-callable `group`, `None`, `""`, non-`str`, or `AttributeError`/`NotImplementedError`/`ValueError`/`TypeError`/`RuntimeError`/`ssl.SSLError`/`OSError` → `("unavailable", "unavailable")`.
4. **Return & CLI output contract:**
   - `_observe_tls_until()` and `observe_tls()` return `{"tls_version": "TLSv1.3", "key_exchange": key_exchange, "pqc_status": pqc_status}`.
   - `_main()` (`ready`) prints:
     ```text
     self-host coturn TLS ready (tls=TLSv1.3 key_exchange=<token> pqc=<token>)
     ```
     matching `^self-host coturn TLS ready \(tls=TLSv1\.3 key_exchange=[A-Za-z0-9]+ pqc=(hybrid|classical|unknown|unavailable)\)$`.
   - `_main()` (`admit`) stdout remains `"self-host TLS admission ready"`.
   - `concord-selfhost health --json` remains `schema: 1` unchanged (`health_checks >&2` keeps observer stdout off JSON stdout).

---

## 5. Security Invariants

- **OWASP A02 / A04:** Removes TLS 1.2 downgrade surface across host nginx (`443/tcp`) and coturn (`5349/tcp`).
- **Zero diagnostic / secret leakage:** All refusal reasons and emitted readiness tokens come strictly from closed constant vocabularies; raw OpenSSL group names, paths, domains, certs, and errors are never printed.
- **No key reads / no ambient trust / single monotonic deadline:** Preserved across all `selfhost-tls.py` paths.

---

## 6. Acceptance Criteria

1. All 3 HTTPS server blocks in `infrastructure/deploy/nginx/concordvoice.conf` and the HTTPS server block in `infrastructure/deploy/nginx/admin-console.conf.template` enforce `ssl_protocols TLSv1.3;`, `ssl_ecdh_curve auto;`, `ssl_prefer_server_ciphers off;`, contain zero `TLSv1.2` or `ssl_ciphers` directives, and preserve all renderer markers.
2. Rendered `concordvoice.conf` (via `install-selfhost.sh render_nginx` and `concord-ctl.sh render_nginx_config`) passes `nginx -t`, accepts TLS 1.3 handshakes, and rejects TLS 1.2-only handshakes.
3. `infrastructure/docker/coturn/turnserver.conf` declares `no-tlsv1_2`, satisfies `coturn-entrypoint.sh` validation, and live `coturn/coturn:4.19.2-alpine` in `test-selfhost-tls-selected-consumer.py` accepts TLS 1.3 and rejects TLS 1.2-only handshakes.
4. `infrastructure/deploy/selfhost-tls.py` enforces `ssl.TLSVersion.TLSv1_3` and `tls_socket.version() == "TLSv1.3"`, fails closed on TLS 1.2-only listeners with `TLSRefusalError("self-host TLS handshake refused")`, fails fast when TLS 1.3 prerequisite is absent, and emits the sanitized structured readiness line.
5. `infrastructure/deploy/tests/test_selfhost_tls.py` covers happy-path TLS 1.3, TLS 1.2-only rejection, post-handshake version defense-in-depth, prerequisite refusal, casefolded `hybrid`/`classical` groups, hostile/unrecognized `unknown` sanitization, `unavailable` degradation, and `_main()` stdout format.
6. `infrastructure/deploy/tests/test-selfhost-tls-readiness.sh` verifies structured TLS 1.3 stdout, rejects a TLS 1.2-only loopback listener, and retains zero-leak + shared-deadline checks.
7. `infrastructure/deploy/tests/test-selfhost-tls-defaults.sh` passes locally and in `scripts/tests/run-selfhost-deploy-tests.sh` (failing closed under `CI=true` if `nginx` is absent).
8. Existing regression suites pass: `test-control-plane-bluegreen-nginx.sh`, `test-selfhost-tls-callers.sh`, `scripts/tests/test-concord-selfhost.sh`, `scripts/tests/test-install-selfhost.sh`.
9. **Docs to update:** `docs/runbooks/self-hosted-tls.md` documents the TLS 1.3 floor on nginx + coturn `5349/tcp` (with DTLS listeners explicitly documented as disabled by default and unsupported under `no-tlsv1_2` on pinned `coturn:4.19.2-alpine`), PQC `X25519MLKEM768` readiness, `selfhost-tls.py` status tokens and graceful `unavailable` fallback, and manual `openssl s_client` verification.
10. **Out of scope (tracked under `#591`):** `.github/SECURITY.md` (org-wide Hosted + Self-Hosted doc) and `docs/runbooks/selfhost-machine-output.md` (`health --json` `schema: 1` unchanged).
