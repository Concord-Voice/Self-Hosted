# Concord Voice Architecture

> **Last audited:** 2026-06-10 — counts and code references verified against `main` at this date via `scripts/update-claude-md-counts.sh` and a per-plane source sweep with adversarial claim-by-claim re-verification (issue #587). Cite file paths + symbol names rather than line numbers so this document resists drift.

## Overview

Concord Voice is a distributed real-time communications platform with clear separation of concerns. Three service planes are **implemented and run in production**, and no fourth is planned.

1. **Client Layer** — the Electron desktop application (the only shipping client).
2. **Control Plane** (Go) — auth, business logic, RBAC, messaging hub, E2EE ciphertext relay, object-storage proxy.
3. **Media Plane** (Node.js + mediasoup) — WebRTC SFU for voice/video.

> **Cancelled, not pending.** A fourth "Licensing Authority" plane (runtime issuance and validation of per-server license tokens) appeared in earlier revisions of this document. It was **cancelled** in #210 on 2026-08-27 and its stub was removed in #1785 — do not re-propose it. Licensing terms are a legal matter, not an architectural one; see [`docs/legal/commercial-license.md`](legal/commercial-license.md).

## Quick Overview

> Summary for AI assistants. For detailed diagrams and schema, see the sections below.

### System Overview

Concord Voice is a distributed real-time communications platform with three service planes:

```text
┌──────────────────────────────────────────────────────────────────┐
│  Desktop Client (Electron + React + TypeScript)                  │
│  - Zustand stores, E2EE via WebCrypto, safeStorage tokens       │
└──────┬────────────────────────────────┬──────────────────────────┘
       │ HTTP/WebSocket :8080           │ Socket.IO + WebRTC :3000
       ▼                                ▼
┌──────────────────────┐    ┌─────────────────────────────────────┐
│  Control Plane (Go)  │    │  Media Plane (Node.js + mediasoup)  │
│  Gin 1.12 API        │    │  WebRTC SFU, Socket.IO signaling    │
│  Auth, RBAC, chat,   │    │  Voice/video routing, RoomManager   │
│  WebSocket hub       │    │  1 router per room, transport/user  │
└──────┬───────┬───────┘    └──────┬──────────────────────────────┘
       │       │                   │
       ▼       ▼                   ▼
┌──────────┐ ┌───────┐      ┌───────┐
│PostgreSQL│ │ Redis │      │ Redis │
│ 16       │ │ 7     │      │ 7     │
│          │ │       │      │       │
└──────────┘ └───┬───┘      └───┬───┘
                 │              │
                 └──── NATS ────┘
                   2.x (events)
```

### Service Responsibilities

#### Control Plane (Go + Gin, port 8080)

- User authentication (JWT access 15min + HttpOnly refresh 30d)
- Server/channel/member CRUD, RBAC permission enforcement
- WebSocket hub for real-time messaging and presence
- DM system (8 tables, E2EE with key-epoch enforcement)
- MFA (TOTP, WebAuthn), email verification, ownership transfer
- Redis-backed per-account MFA step-up attempt budget shared by session, account-security, ownership, and DM-purge actions; exhaustion returns 429 and unavailable checks fail closed
- API route registrations across 20+ route groups. Generated counts are checked by `scripts/update-claude-md-counts.sh`

#### Media Plane (Node.js + mediasoup, port 3000)

- WebRTC SFU for voice and video (Opus codec, 7 quality tiers)
- Socket.IO signaling for transport negotiation and validated `refresh-auth` token renewal
- When a second session of the same account joins a channel or a DM, the media plane disconnects the replaced session's socket. A media socket that stays outside a room for 30 seconds is disconnected
- `RoomManager` is authoritative for produce/consume/transport lifecycle
- Frames are E2EE _above_ the SFU (see [Media E2EE](#media-e2ee-frame-encryption)). The SFU forwards opaque RTP
- NATS integration for participant state events to control plane

#### Desktop Client (Electron 43 + React 19)

- Secure IPC via preload bridge (contextIsolation ON, nodeIntegration OFF)
- E2EE: AES-256-GCM message encryption, RSA-OAEP 4096-bit key wrapping
- Token storage via Electron safeStorage (OS keychain)
- Zustand stores for state management
- Adaptive renderer load: remote SPA (Cloudflare Pages) with bundled `app://` fallback

### Data Flow

1. **Authentication:** Client → POST /auth/login (email + password) → JWT pair → access token in memory, refresh token in safeStorage
2. **Messaging:** Client → WebSocket (ticket-auth) → hub routes ciphertext to channel/DM subscribers
3. **E2EE:** Client encrypts (AES-256-GCM) → server relays ciphertext → recipient decrypts
4. **Voice:** Client → Socket.IO signaling → Media Plane (mediasoup SFU) → DTLS-SRTP transport carrying E2EE-encrypted frames → routed to other clients

### Infrastructure

- **Database:** PostgreSQL 16 (schema under `services/control-plane/migrations/`)
- **Cache:** Redis 8 for sessions, presence, RBAC cache, rate limiting (both planes connect to the same server)
- **Managed Redis credentials (source prepared, default off):** a dedicated controller writes the Redis ACL while each service reads its own scoped runtime credential and acknowledges rotation. Production activation remains gated by [ADR-0048](adr/0048-managed-redis-runtime-credentials.md) and the [runbook](runbooks/managed-redis-runtime.md).
- **Messaging:** NATS 2.x for inter-service events
- **CI/CD:** GitHub Actions → SonarQube Quality Gate (≥ 80% coverage)
- **Security:** pre-commit hooks, SAST (Semgrep), secret detection (gitleaks, TruffleHog)
- **Deployment:** Docker Compose (base + production overlay). SPA on Cloudflare Pages

### Key Design Decisions

- **Privacy-first:** E2EE by default, no server-side plaintext message storage
- **Hybrid deployment:** Same codebase for SaaS and self-hosted
- **Defense in depth:** Electron hardening + CSP + pre-commit secrets + SAST + SonarQube
- **Explicit over implicit:** All error paths handled, all state transitions visible

## High-Level Architecture

```mermaid
flowchart TB
    subgraph Clients
        Desktop["Desktop Client<br/>Electron + React"]
    end

    subgraph Edge
        CFP["Cloudflare Pages<br/>spa.concordvoice.chat<br/>(SPA bundle)"]
        CF["Cloudflare proxy<br/>api.concordvoice.chat"]
    end

    subgraph Services
        CP["Control Plane<br/>Go + Gin :8080"]
        MP["Media Plane<br/>Node.js + mediasoup :3000"]
    end

    subgraph Infrastructure
        PG[("PostgreSQL 16<br/>55 tables")]
        RD[("Redis 8<br/>sessions / presence / RBAC")]
        NATS["NATS 2.x<br/>inter-service events"]
        OBJ[("MinIO / S3<br/>avatars, attachments")]
        TURN["coturn<br/>STUN / TURN (TLS)"]
    end

    Desktop -- "remote SPA (HTTPS)" --> CFP
    Desktop -- "app:// bundled fallback" --> Desktop
    Desktop -- "HTTP / WebSocket" --> CF --> CP
    Desktop -- "Socket.IO signaling" --> MP
    Desktop -- "WebRTC (DTLS-SRTP, E2EE frames)" --> MP
    Desktop -. "ICE via" .-> TURN

    CP --> PG
    CP --> RD
    CP --> OBJ
    CP <-- "voice.* events" --> NATS
    MP <-- "voice.* events" --> NATS
    MP --> RD
```

## Component Details

### Client Layer

#### Desktop Client (Electron + React + TypeScript)

The desktop client is the only shipping client. Source: `client/desktop/`.

- **Process layout** (`client/desktop/src/` has five top-level source dirs):
  - `main/` — the Electron main process:
    - packaged-macOS `/Applications` placement gate, before `BrowserWindow` creation (`applicationsFolderGate.ts`)
    - `BrowserWindow` creation, `app://` scheme registration, IPC dispatch, updater wiring, and quit lifecycle (`main.ts`)
    - secure token persistence (`tokenManager.ts`)
    - adaptive renderer loading (`spaLoader.ts`)
    - the `app://` resolver (`appProtocol.ts`)
    - device fingerprint (`machineId.ts`)
    - userData path pinning (`pinUserDataPath.ts`)
    - auto-update trust chain (`updater.ts`, `updateSafety.ts`, `verifyWindowsSignature.ts`)
  - `preload/preload.ts` — the single `contextBridge` bridge exposing a minimal typed `window.electron` API.
  - `renderer/` — the React SPA: `stores/` (Zustand stores), `services/` (singletons incl. `e2eeService.ts`, `mediaEncryption.ts`, `searchService.ts`, WebSocket, API client, voice), `components/`, `hooks/`, `types/ws-events.ts` (zod WS schema).
  - `shared/` — three cross-process modules: `clientBehavior.ts` (window close/minimize routing), `spaIpcTypes.ts` (self-heal IPC contract), `spaUrlPattern.ts` (the shared SPA chunk-URL regex). #1657 removed the legacy `SPA_URL_PATTERN` in favor of runtime base-dir matching.
  - `constants/` — typed constants + build-time generators (e.g. `updateEndpoint.mts`), included in the Istanbul coverage set.
- **Responsibilities:** browser-inspired UI (server bar, channel panel), WebRTC media handling (Opus, 7 quality tiers), voice controls (mute/deafen/PTT, device selection, per-user volume), screen sharing, video calls, E2EE encrypt/decrypt via `e2eeService` (`encryptForChannelWithVersion` / `decryptForChannel`), secure token storage via `safeStorage`. _(This list is non-exhaustive — the renderer also carries TTS (`ttsService.ts`), keyboard-shortcut customization, OS-permission management (`permissionManager.ts`, macOS screen-recording/mic TCC), and a startup splash window.)_
- **Security posture:** `contextIsolation` ON and `nodeIntegration` OFF unconditionally, and no `@electron/remote`. The renderer `sandbox` is ON for every window unconditionally, dev/unpackaged runs included (`browserWindowConfig.ts`); only `webSecurity` is relaxed in dev (`webSecurity: isPackaged`), which lifts same-origin/CORS checks so the Vite-served renderer can call local services and load `file://` assets. Every window also gets one window-open handler (`externalizeWindowOpen`, registered in `web-contents-created`) that denies in-app windows and hands `https:` to the OS browser. IPC handlers that reach privileged side effects validate the sender frame via `isPermittedFrameUrl` (`src/main/ipc/frameValidation.ts`).
- **Packaged hardening and capture protection:** Electron Forge V1 fuses disable `RunAsNode` and `EnableNodeCliInspectArguments`, enable `EnableEmbeddedAsarIntegrityValidation`, `OnlyLoadAppFromAsar`, and `EnableCookieEncryption`. CI reads those fuses back from every packaged build, and on macOS also the asar integrity digest in the Electron Framework binary (`scripts/verify-packaged-app.mts`), because the plugin and the packager both fail open. The main process owns the exact-boolean, default-off content-protection preference and exposes only narrow trusted get/set preload IPC. It applies the preference to main and PiP windows before renderer load. The control is available on macOS and Windows only and is best-effort, not an absolute anti-capture guarantee; off-platform the main process refuses the call rather than reporting a success the OS never delivered.
- **Token storage:** when Remember Me is enabled, `tokenManager.ts` persists the refresh token and E2EE session keys via Electron `safeStorage` (OS keychain — Keychain / DPAPI / libsecret). SaaS keeps the historical pinned-userData files (`secure-token.dat`, `secure-e2ee.dat`, `token-meta.json`, `machine-id.json`). Validated self-hosted origins use `profiles/<sha256(origin)>/`, with an active-profile pointer at the pinned root. Persistence goes through `secureStorage.ts` and needs an OS-protected key. On Linux, the `basic_text` backend or a keyring that fails to return a key leaves only Chromium's hardcoded-key fallback, which counts as no secure storage: nothing is written under it, and sign-in and registration are refused while it is the only key.

  The client accepts a self-hosted origin only after the main-process `selfHosted:probeServer` IPC probes `/api/v1/client/config` and `/api/v1/server/capabilities`. Renderer URL helpers then route API, WebSocket, and media calls to the selected runtime base.

  When Remember Me is disabled, the refresh token **and the E2EE key material** stay in main-process memory only (`inMemoryRefreshToken` / `inMemoryE2EEKeys`), and the client deletes the disk token files. A renderer soft reload restores both from that process memory, so session-only content stays decryptable across a reload. An app restart still requires login. `clearTokens()` and logout wipe the in-memory E2EE keys. On every successful session restore the renderer re-runs `hydratePostLogin()` so a session-only soft reload reloads servers/profile/preferences rather than landing authenticated-but-empty (#1870). The access token is **memory-only** and never reaches disk. Main returns it to the renderer via IPC, and also caches it in main-process memory (`cachedAccessToken`) for proactive refresh.

- **Auth continuation and credential ownership:** asynchronous login, MFA, verification, and SSO continuations capture both the renderer's `authGeneration` and a runtime-server selection epoch. Either changing invalidates the continuation, including an A→B→A server switch. Main-process credential storage returns an opaque `CredentialOwner`. It stays stable across refresh-token rotation, and it gates conditional token or E2EE writes and cleanup. A stale continuation therefore cannot overwrite or erase its successor. Renderer code must not assign ordering or identity semantics to it. A reservation is **retired** on abandonment as well as on completion (IPC v21, #2394). The zero-argument `sso:abandonReservation` channel releases a reservation that has no live main-process continuation, which reopens the pre-credential E2EE staging lane for a subsequent password registration. It releases only when the slot is reserved, current-generation, and unfilled. It is therefore a structural no-op once a credential is published, and it cannot be used as a logout. Direct Apple/Google SSO accepts only an exact production, current, or previously probed self-host API origin, uses one shared provider generation to reject late completions, and keeps the refresh credential in main while returning a sanitized access-token/session/owner result.
- **Refresh lineage and IPC v19 compatibility:** refresh establishes explicit S1 → S2 lineage: the control plane returns S2 as `session_id` and S1 as `previous_session_id`, and the renderer rotates only when both that lineage and its captured `authGeneration` match. A successful login, restore, or clear advances the renderer generation. An accepted refresh does not. These shapes and owner-scoped channels are the load-bearing `IPC_CONTRACT_VERSION = 19` surface across main, preload, renderer, and tests. A remote SPA that requires it sets the corresponding `spaIpcContract` minimum, so older shells fall back to bundled content and update.
- **SSO MFA custody and owner-bound admission (v19, #2424):** the SSO `CredentialOwner` reserved at sign-in survives an MFA challenge. MFA completion runs in main, through the sender-, origin-, and owner-validated `sso:completeMFA` handler. That handler stores the refresh credential under the reserved owner, and returns only a sanitized access-token, session, and owner result. The SSO MFA refresh token never crosses into the renderer.

  Both the direct and MFA admit paths arm the owner-bound E2EE unlock gate (`needsSSOUnlock`) synchronously, before they publish authenticated state. They roll it back only while it still belongs to that owner. A stale continuation therefore cannot overwrite successor custody, and cannot momentarily admit authenticated UI against a prior account's encryption readiness.

- **E2EE initialization cleanup ownership:** after `e2eeService.initialize()` commits, an auth flow captures an `E2EEInitializationReceipt` containing the exact `sessionKeys` object and committed attempt. Its stale cleanup may call `clearKeys()` only through `clearKeysIfInitializationCurrent()`, which requires the key identity, `sessionKeysInitAttempt`, and latest-started `initAttemptSequence` to still match that receipt. This preserves both a newer committed keyset and a newer initializer that has started but not yet committed.
- **Path identity:** `pinUserDataPath.ts` pins `userData` to `<appData>/ConcordVoice` as `main.ts`'s first import, decoupling the machine path-identity from the mutable display name. The Applications-folder prompt stores version-keyed suppression in `install-preferences.json` under that pinned `userData` path.
- **Video acceleration startup:** before `app.whenReady()`, `main.ts` reads the persisted hardware-acceleration preference. Enabled requests Chromium's accelerated encoder and decode features, plus `WebRtcAV1HWEncode`. Disabled calls `app.disableHardwareAcceleration()`. Changing this backend preference requires a full relaunch because Chromium constructs its encoder factory at process startup. Codec/profile and HDR target changes can re-produce active publishers live. The feature flags and exact WebCodecs probes express eligibility only. Active WebRTC `powerEfficientEncoder` stats remain the runtime source of truth. An explicit `false` demotes matching hardware targets for the session.
- **Communication:**
  - HTTP/WebSocket → Control Plane
  - Socket.IO → Media Plane (signaling)
  - WebRTC (DTLS-SRTP carrying E2EE frames) → Media Plane (audio/video)

#### Per-process screen-share audio: a third process (ADR-0043, #3195, #3197, #3198)

The desktop topology is main / renderer plus a third, narrowly-scoped process: an Electron
**`utilityProcess`** that hosts the first-party `concord-audiocap` native addon
(`client/desktop/native/concord-audiocap/`). It exists so a memory-safety bug in that native code
cannot own the main process, which holds SSO tokens and the update path (ADR-0043 D5); the
renderer is not a candidate host either, since `nodeIntegration` stays off there.

**The per-process path is live on supported macOS machines.** `canCarryScreenAudio` returns
`'none' | 'system-loopback' | 'per-process'`, and its production callers pass the machine
capability that can select the third rung. Main revalidates the trusted sender, window-shaped
source ID, and live window before starting the native host. A monotonic operation epoch prevents
an awaited source lookup from starting a host after a trusted stop or newer start has superseded
it. Renderer reproduce-token checks and the shared screen-audio teardown keep stale switches and
emergency cleanup from publishing or retaining a bridge, track, child, or OS tap.

**macOS 14.4+ has the Core Audio process-tap backend** compiled into release builds
(`rt/platform/macos/`). Windows still has no producer (#3196), and below the macOS 14.4 product
floor `platformBackend()` returns `nullptr`, so `NoBackend` remains correct on both.

Two independent `MessagePort` pairs carry the two things that cross this boundary:

- **Main ↔ child, control only, never PCM** — a `MessageChannelMain` pair created at fork. A
  closed `hello` / `fault` / `start` / `started` / `stop` message set; anything else kills the
  child (`src/main/audiocapHost.ts`, `src/main/audiocapChild.ts`). `started` is the child's ack
  after a successful `addon.start`, and `audiocap:start` settles on it rather than on `hello`
  (#3394).
- **Child → preload → main world, PCM only** — the child hands its PCM port to **preload**
  (`audiocap:port`; the current shell version is authoritative in
  `client/desktop/src/main/ipcContract.ts`), which validates every 3872-byte quantum and
  relays it over a **second, preload-created `MessageChannel`** to the main world, delivered
  exactly once (`src/preload/audiocapRelay.ts`). The main world builds the `AudioData` and
  `MediaStreamTrackGenerator` (`src/renderer/services/voice/screenAudioBridge.ts`); it never holds
  a port into the child. A raw `MessagePort` cannot cross `contextBridge` (C2), so the bridge
  exposes only `audiocap.getPortMessageTag()` — the discriminator on the one-shot `window` message
  that carries the main-world port end.

The property this buys: the main world is **structurally unable to send anything to the process
that loads native code**, not that it cannot see the audio — it has to decode every quantum to
build the track. See [ADR-0043](adr/0043-per-process-screen-share-audio-capture.md) § As-built
addendum for the wire format, the flow-control policy, and why a third teardown rail was deleted
rather than shipped unwired.

#### SPA Deploy Lifecycle (ADR-0001, ADR-0015)

SPA serving stays decoupled from the Go control-plane. Self-Hosted defaults to the desktop's bundled renderer; it does not deploy or enable a hosted Cloudflare Pages stream. Operators may configure compatible Stable and Pre-Release remote streams through the [control-plane discovery settings](../services/control-plane/README.md#remote-spa-discovery). The desktop bundle stays decoupled from its serving origin at build time: Vite's `base: './'` makes every chunk resolve relative to the URL that loaded `index.html`.

Hosted publishing belongs to a separate release pipeline. This repository supplies public discovery of operator-configured streams, not a publishing pipeline. `SPA_VERSION` and `SPA_PRERELEASE_VERSION` are optional internal audit annotations and grant no publisher authority.

Five invariants enforce the contract:

1. **Build invariant** — `vite.config.ts` keeps `base: './'`. Locked by `vite-base-relative.test.ts`.
2. **Configuration invariant** — live reload is opt-in through `SPA_CONFIG_FILE`. Mount the containing directory, not an individual file, so replacements remain visible. Writers must prepare a complete configuration in that directory and atomically rename it over the watched file; in-place writes can expose partial snapshots. Valid replacements update both streams together, with absent streams disabled. Invalid replacements retain the entire previous snapshot. Base Compose reads `spa.env` only at container creation; the production overlay clears that `env_file` and requires an operator override to opt in.
3. **Runtime safety net** — the renderer self-heals on chunk-load failures via two-layer detection (renderer-side listeners in `spaSelfHealClient.ts` + main-process `did-fail-load` in `spaSelfHeal.ts` / `spaSelfHealMainFrame.ts`) feeding a shared recovery primitive with R2 retry.
4. **Bundled fallback** — when `spaLoader.ts`'s `resolveSpaSource()` cannot validate the remote SPA (HTTPS + IPC-contract checks fail), it falls back to `mode: 'bundled'`, loading `app://concord/index.html` from the asar bundle. `main.ts` registers the `app://` scheme as privileged (`standard`/`secure`/`supportFetchAPI`/`corsEnabled`). `appProtocol.ts` resolves it, with a host check and path-traversal rejection.
5. **Freshness check** — `clientConfigService.ts` asks main's `spaUpdate.checkForUpdate()` to compare the served entry bytes at startup, every five minutes, on focus, and on visible-resume. If newer bytes are available, it applies through main's `spa:reloadLatest` soft-reload path, which re-runs `resolveSpaSource()` and uses no-cache `net.fetch` / `loadURL` options. Auto-apply waits during the voice connecting, connected, and reconnecting states, while screen share is active, and while a DM call rings or is in progress.

The project's architecture decision records capture historical hosted deployment rationale. The discovery settings above describe the current Self-Hosted configuration contract.

#### Desktop Auto-Update Trust Model

The SPA hot-update path above is distinct from the **binary** auto-update path that ships new Electron app versions. The latter is a security-critical, signature-verified pipeline in `src/main/` (see the [update trust model](https://github.com/Concord-Voice/Desktop/blob/main/docs/policies/update-trust-model.md) in the Desktop repository):

- **`updater.ts`** — `electron-updater` wiring with `autoDownload = false` (the download is a deliberate, user-gated step, not silent), prerelease opt-in gating, and a static public GitHub recovery feed (`releases/latest/download`). It pins the Windows publisher chain by monkey-patching `verifyUpdateCodeSignature` to require the Microsoft Trusted Signing intermediate (`verifyWindowsSignature.ts`). The API host carries no TLS certificate pin — see [`docs/policies/api-tls-trust-model.md`](policies/api-tls-trust-model.md).
- **`verifyWindowsSignature.ts`** — independently verifies the Authenticode signature on the downloaded Windows installer.
- **`updateSafety.ts`** — update-safety gating that refuses unsafe transitions, before it applies an update.
- **`userDataMigration.ts`** — migrates the userData tree across versions, tied to the path-identity pinning described above.

Packaged clients fetch binary update manifests and signed installers from the public `Concord-Voice/Concord-Voice` GitHub Releases `latest/download` feed. Every trust decision (signature, cert-chain, and safety) happens client-side in the main process. API-host certificate pinning remains defense-in-depth for the API host, not the binary updater feed.

### Control Plane (Go)

**Port**: 8080 · Source: `services/control-plane/`

**Tech Stack:** Go (toolchain in `services/control-plane/go.mod`), Gin web framework, PostgreSQL 16, Redis 8, `gorilla/websocket`. `NewRouter` in `internal/api/router.go` assembles the router.

**Account-root authority** (`cmd/account-authority`, `internal/authority/*`): a separate binary on its own database, not part of the control plane's process. Its design is the account-key authority design of record (DoR), and nothing calls it until the control plane's client integration ships. Self-host runs it from `docker-compose.authority.yml`, layered after `docker-compose.selfhost.yml`: `authority` (`serve`, image `services/control-plane/Dockerfile.account-authority`, uid 65532), the one-shot `authority-owner` job (profile `authority-owner`, `restart: "no"`, for `migrate` and the owner verbs) and `authority-postgres`, the authority's own cluster, which has no network and listens only on sockets: in a volume shared with those two services, and in its own container's default socket directory for its init scripts. Credentials are compose file secrets under `${AUTHORITY_DIR}` (default `/etc/concord-authority`), with passfiles rather than passwords in the URLs; each file is mode 0400 and owned by the uid that reads it (70 for the three postgres password files, 65532 for the passfiles, RSK and TLS key). `infrastructure/deploy/tests/test-selfhost-authority-overlay.sh` renders the stack and checks the overlay's contract. The overlay is dormant: the installer does not add it yet, and no CP service is on its network. `concord-selfhost authority init --export-dir DIR` (`infrastructure/deploy/selfhost-authority.sh`) sets it up once, as root, on an installed stack. It builds the authority image and the ceremony tool (the tool from source in the Go builder image, into `${AUTHORITY_DIR}/tools`, never into an image), generates the RSK, the authority TLS key, the CAK and the CP TLS key with `account-authority keygen` (the last two in `${AUTHORITY_DIR}/cp`, owned by the CP image's uid 10006, for the client integration), generates the four product-root P-384 keys with OpenSSL, writes the anchors and the first delegation (serial 1, the full scope, DoR Tier 2 τ, Δ and G, 180 days) signed with primaries A and B, and keeps A and B in `${AUTHORITY_DIR}/root-keys` for renewal. Recovery keys A′ and B′ go only to DIR, as scrypt-encrypted PKCS#8 under a passphrase typed twice; their plaintext never touches the host's disk, and the anchors take each recovery point by decrypting its export. It then starts `authority-postgres`, runs `migrate`, `replication-gate off` and `seal-legacy` with the empty population's digest through `authority-owner`, and starts `authority`. Because the seal is permanent, init refuses a control plane that already has accounts. `concord-selfhost authority upgrade --export-dir DIR` does the same setup on such an install (D-234) and never seals: sealing existing accounts is step 3 of the activation sequence (DoR §2.17), whose control-plane side ships with the client integration. Init counts the accounts again just before the seal and skips it if any exist by then. This narrows the window for an account made during setup but does not close it, because the control plane still accepts sign-ups. It also refuses before writing anything when `${AUTHORITY_DIR}` exists, a directory above it or DIR itself can be changed by a user other than root, `AUTHORITY_SUBNET` overlaps a Docker network, `AUTHORITY_IP` is not a host in it other than the gateway, or DIR already holds an export. The postgres init script reads the two role passwords inside psql, so they never appear on a command line. Init also records the delegation's `not_after_ms` in `${AUTHORITY_DIR}/public/delegation-not-after-ms` and, as its last step, the realm in `public/realm-id` (both mode 0644). Once `public/trust` exists, `concord-selfhost up`, `stop` and `down` run the overlay after the stack's own step: `up` (which `update` runs) builds the authority image, stops `serve`, runs `migrate` (which refuses while `serve` holds its lock, D-171) and recreates `authority`, then checks it stays up; `down` removes the overlay's containers and keeps its volumes. `up` leaves an authority without `realm-id` alone, because its setup did not finish. While nothing calls the authority, a failure in its step is a warning, so `update` does not roll back a healthy stack. Backups do not include the authority's database, so a rollback does not move its schema back. `concord-selfhost authority renew`, as root, signs the next delegation with A and B (DoR §2.16): serial and `min_valid_serial` one above the current one, a new RSK and a new CAK, a new 180-day window, and the same CP TLS pins, scope and bounds. The authority TLS key rotates only with `--rotate-tls` (it is not a validity control, D-204), by overlap (DoR T11): the delegation lists the live key and a new one, the authority switches to the new one, and the next renew lists only the key in use, so run it only after every client holds the delegation that lists both. Renew refuses to run if the key in use is not the last one listed, or if a `.prev` or `.next` file is left from a failed rollback. It checks the delegation against the current trust with the ceremony tool, swaps the trust, RSK, CAK and any new TLS key in, and recreates the `authority` container (file secrets are bind mounts, so a restart would keep the old files). A failure before the swap leaves the old files as they were. After the swap renew only goes forward: the authority installs the new delegation in its database when it starts, after which the old RSK is no longer in the high-water delegation, so if the authority does not stay up renew keeps the new files and says to fix the cause from its logs. The CP's switch to the new CAK belongs to the client integration. `concord-selfhost health` reads the record: it warns (`authority_delegation_expiring` in `--json`, still passing) from 21 days before expiry and fails once the delegation has expired. It checks nothing before init. Run as root, it rewrites a missing record from the trust, for an authority set up before the record existed, but only when nobody other than root can change the ceremony tool or a directory above it. `infrastructure/deploy/tests/test-selfhost-authority.sh` covers init, upgrade, renew (with and without `--rotate-tls`), up, stop, down and the health check with stubbed Docker, under `set -e` as the wrapper runs. `cmd/authority-ceremony` is the operator tool that signs its delegations and successions: with two YubiKeys for the managed realm, or with two P-384 key files (`--key-file`, owner-only mode) on a self-hosted install. It also writes the realm's anchors file from the four product-root points (`make-anchors`, which prints the file's SHA-384 to record out of band), and prints a trust file's high-water mark and current delegation window as `key=value` lines (`show-trust`; it does not read the clock, so a caller compares the window with the time). Its JSON specs must spell every field exactly once. It is never built into a server image.

**Internal packages** (`services/control-plane/internal/`, with the count generated by `scripts/update-claude-md-counts.sh`):

| Package           | Responsibility                                                                                                                                                                        |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `api`             | Router wiring — assembles all handlers into the Gin engine                                                                                                                            |
| `attestation`     | Client attestation registry: verify, publish, revoke, cache, OIDC, prune                                                                                                              |
| `auth`            | Register, login, refresh, logout, recovery flows, WS ticket issuance, SSO adapter                                                                                                     |
| `channels`        | Channel CRUD, key distribution, unread tracking, epoch validation                                                                                                                     |
| `clientconfig`    | Serves dynamic runtime config (SPA URL, media-plane URL, TURN, feature flags, minVersion)                                                                                             |
| `database`        | PostgreSQL connection + migration runner                                                                                                                                              |
| `dm`              | DM conversation CRUD, DM messages, DM voice calls (ring/decline/cancel), DM key distribution                                                                                          |
| `dmvisibility`    | Shared DM hidden-range visibility predicate and ordered participant-lock helper for writers and WebSocket delivery                                                                    |
| `email`           | Email sending (verification codes, notifications) via SMTP/Resend                                                                                                                     |
| `expiration`      | Shared channel/DM message-expiration policy and bounded resumable backfill; coordinates audited expiry purge through the purge engine, startup preflight, and five-minute live sweeps |
| `friends`         | Friend requests, acceptance/decline, blocking, friend codes                                                                                                                           |
| `invites`         | Server invite code generation, listing, revoking, joining, preview                                                                                                                    |
| `klipy`           | KLIPY GIF API + media proxy with SSRF egress guard                                                                                                                                    |
| `managedredis`    | Managed Redis ACL policy, credential lifecycle, rotation journal, and controller state                                                                                                  |
| `media`           | Object-store handler: avatar, banner, server-icon, attachment up/download. Tier-1 uploads are decoded and re-encoded, which strips EXIF/XMP/IPTC (#2469)                              |
| `members`         | Server membership: add, update role, remove, ban/unban (optional purge-on-ban/kick of the removed user's messages, #1353)                                                             |
| `messages`        | Channel + DM message CRUD, reactions, pins, embed suppression                                                                                                                         |
| `mfa`             | TOTP, WebAuthn, backup codes, recovery key, trusted devices, recovery circle                                                                                                          |
| `middleware`      | Auth, CORS, rate-limiting, security headers, attestation gate, request-ID                                                                                                             |
| `models`          | Shared Go struct types                                                                                                                                                                |
| `notifications`   | Notification mute preferences (per-server/channel/DM)                                                                                                                                 |
| `oauth`           | OAuth 2.0 / OIDC provider integrations for SSO (Google, Apple)                                                                                                                        |
| `opsmetrics`      | Closed-schema aggregate host, service, control, and media metrics collection and retention                                                                                            |
| `ownership`       | Server ownership transfer: start, confirm, cancel, reverse                                                                                                                            |
| `presencehistory` | Opt-in self-only activity ledger, disclosure, retention, reconciliation, and admin controls                                                                                           |
| `privacy`         | GDPR Article 17 account-erasure endpoint                                                                                                                                              |
| `rbac`            | Role-based access control: resolver, cache, middleware, audit log                                                                                                                     |
| `securityevent`   | Closed-schema security-event emission for Nightwatch collection                                                                                                                       |
| `servers`         | Server CRUD, unread-status aggregation                                                                                                                                                |
| `sessions`        | Session listing, per-session and all-session revocation                                                                                                                               |
| `storage`         | S3-compatible (MinIO) client wrapper                                                                                                                                                  |
| `testhelpers`     | Integration-test utilities                                                                                                                                                            |
| `updates`         | Legacy/private update manifest surface. Packaged clients use the public GitHub recovery feed                                                                                          |
| `users`           | User profile, keys, password, SSO identities, search, account deletion, E2EE blob sync                                                                                                |
| `voice`           | Voice channel join authorization, participants, server-mute/deafen, NATS subscriber                                                                                                   |
| `websocket`       | WS hub, client pump, message dispatch, broadcast routing                                                                                                                              |

**Responsibilities:**

- authentication
- server and channel CRUD
- membership and RBAC
- user presence
- opt-in, self-only Activity History
- WebSocket signaling and message relay
- E2EE ciphertext relay (the server never decrypts)
- MFA
- SSO
- account erasure
- object storage
- client attestation
- rate limiting

**API:** REST handlers + the single `/ws` upgrade endpoint across 20+ route groups (`/auth`, `/auth/sso`, `/mfa`, `/users`, `/sessions`, `/servers`, `/channels`, `/categories`, `/e2ee`, `/messages`, `/dm/conversations`, `/friends`, `/invites`, `/voice`, `/media`, `/notifications`, `/privacy`, `/klipy`, `/updates`, `/ws`). The authenticated `/users/me/presence-history` and `/users/me/presence-history/settings` operations contain no target-user identifier and expose only the caller's settings and history. The Klipy routes register only when `KLIPY_API_KEY` is set. Some media routes register a 503 fallback when object storage is unconfigured. See [API Documentation](./api/README.md). `scripts/update-claude-md-counts.sh` checks the generated route counts.

**E2EE relay (zero-knowledge):** the server relays ciphertext and never decrypts. On the REST path, `messages` handlers (`internal/messages/handlers.go`) validate ciphertext structurally (`isValidCiphertext` — base64 + ≥28-byte decoded length) and enforce epoch revocation (`enforceE2EE`). Channel and DM edits require a positive `key_version`. Channel edits require the author to retain `PermManageOwnMessages` itself, checked again inside the edit transaction (only delete lets `PermManageAllMessages` stand in for it), while DM edits require participant and author checks. Both refuse server-authored rows, such as expiration-policy events and DM call events, because only rows of type `user` are editable. Their handlers then validate the ciphertext and epoch and store `content` and `key_version` atomically.

Migration 000085 serializes edits against revocation inserts on the stable channel
or conversation row: the revocation trigger takes `FOR SHARE`, while the edit
transaction takes `FOR NO KEY UPDATE` before a fresh ledger check and conditional
update. Group-DM membership and deletion transactions follow the same parent-first
lock order: add/remove take `FOR NO KEY UPDATE` on `dm_conversations` before touching
`dm_participants`, while group deletion takes `FOR UPDATE` before deleting children.
Taking a participant-row or foreign-key lock first can deadlock when PostgreSQL later
upgrades the parent lock, so new child-table mutations must preserve this order.

On the WebSocket path, the hub validates the envelope (`validateEnvelope` — `key_version` present, length cap) and enforces epochs (`enforceWSEpoch` in `internal/websocket/hub.go`). It stores the `content` column verbatim. The E2EE-everywhere posture (#201) removed all per-row `is_encrypted` flags (migration 000062) — encryption is structural, not a runtime branch.

**Outbound SSRF egress guard:** the Klipy media proxy (`internal/klipy/handlers.go`) is the reference SSRF-hardened outbound surface. A cloned transport installs `net.Dialer.Control` running `isDeniedEgressIP` (post-DNS, pre-connect). It defends redirect-SSRF and DNS-rebinding with no TOCTOU window, and denies loopback / private / ULA / link-local / multicast / CGNAT / deprecated site-local, after `Unmap()`), and `http.Client.CheckRedirect` re-validates scheme + host against `allowedMediaHosts` on every hop.

**WebSocket hub** (`internal/websocket/hub.go`): a single `Run()` goroutine owns the subscription maps (`clients`, `userClients`, `channelSubscriptions`, `serverSubscriptions`, `dmSubscriptions`) and drains buffered broadcast channels. `handleIncoming` dispatches inbound frames by `type` (subscribe, message, typing, presence, DM variants, …). Outbound fan-out is `BroadcastToChannel` / `BroadcastToServer` / `BroadcastToUser` / `BroadcastToDM` / `BroadcastToAll`; channel delivery applies channel authorization, including Server Voice visibility, while DM delivery queues visibility-gated frames in order.

**Presence and relationship privacy:** server-list counts, member activity, and group-DM ringing treat `hiddenPresence`, missing or unknown presence, and Redis-read failure as offline. Member `last_seen` is the last disconnect and appears only in that member's own row; other viewers see no timestamp whether the member is invisible or offline. Invisible activity still advances the private timestamp used by the inactivity policy. Direct profile lookup uses username-search eligibility and symmetric block exclusion, returning the same not-found result for an absent or excluded target. `ownership_transfer_initiated` reaches only the current owner and transfer target. A block target receives `friend_removed` only for a prior accepted friendship; the blocker's own key-revocation delivery remains unconditional.

#### Database Schema

PostgreSQL 16 (schema under `services/control-plane/migrations/`). Under E2EE-everywhere (#201) the `is_encrypted` columns were dropped (migration 000062) from `channels`, `messages`, `dm_conversations`, `dm_messages`, and `media_files` — they are intentionally absent below.

**Connection pool timeouts:** the control plane's single pool (`internal/database.New`) sets `idle_in_transaction_session_timeout=60s` as a connection run-time parameter, so a transaction left idle cannot hold a pool connection indefinitely. There is deliberately no pool-wide `statement_timeout`, because the same pool runs the boot-time migrations. Channel and DM key-distribution and DM key-rotation transactions set their own `lock_timeout` (5 s), `statement_timeout` (15 s) and `idle_in_transaction_session_timeout` (15 s) with `SET LOCAL`, and a lock or statement timeout there returns 503. The nginx `/api/` location sets `proxy_read_timeout 60s`. If a connection pooler that refuses startup parameters is ever placed in front of PostgreSQL, move the pool parameter to `ALTER ROLE … SET`.

**Identity, auth, RBAC & server structure:**

SSO-issued refresh-token rows may initially have NULL device, IP, and User-Agent metadata. The control plane normalizes those absent values at read time, so the first refresh succeeds, rotates the lineage with request metadata, and keeps the session visible in Active Sessions. A retry of a revoked token within the 30-second grace window needs at least one recorded signal and an exact presented match for every recorded IP and User-Agent. A machine ID recorded on either the revoked token or its live successor also requires the exact presented `X-Machine-Id` before the successor is replaced. A no-known-signal retry receives a quiet 401, while an outside-window retry retains the replay alert.

```mermaid
erDiagram
    users ||--o| user_keys : "has"
    users ||--o{ public_keys : "has"
    users ||--o{ refresh_tokens : "has"
    users ||--o| user_mfa_totp : "has"
    users ||--o{ user_mfa_webauthn : "has"
    users ||--o| user_recovery_keys : "has"
    users ||--o{ user_sso_identities : "links"
    users ||--o{ server_members : "joins"
    servers ||--o{ channels : "contains"
    servers ||--o{ server_members : "has"
    servers ||--o{ channel_groups : "organizes"
    servers ||--o{ roles : "defines"
    servers ||--o{ server_bans : "enforces"
    servers ||--o{ audit_log : "records"
    servers }o--|| users : "owned by"
    roles ||--o{ member_roles : "assigned via"
    server_members ||--o{ member_roles : "carries"
    channels ||--o{ channel_permission_overrides : "scopes"
    channel_groups ||--o{ category_permission_overrides : "scopes"

    users {
        UUID id PK
        VARCHAR email UK
        VARCHAR username UK
        TEXT password_hash
        VARCHAR display_name
    }
    user_keys {
        UUID user_id PK, FK
        BYTEA wrapped_private_key
        BYTEA key_derivation_salt
        INTEGER key_version
    }
    refresh_tokens {
        UUID id PK
        UUID user_id FK
        TEXT token_hash UK
        TIMESTAMPTZ expires_at
        TIMESTAMPTZ revoked_at
    }
    servers {
        UUID id PK
        VARCHAR name
        UUID owner_id FK
    }
    channels {
        UUID id PK
        UUID server_id FK
        VARCHAR type
        UUID linked_voice_channel_id FK
        INTEGER expiration_window_seconds "nullable; 1h, 1d, 7d, or 30d"
        TIMESTAMPTZ expiration_updated_at "nullable"
        BIGINT expiration_revision
        TEXT expiration_backfill_mode "nullable; apply or clear"
        TIMESTAMPTZ expiration_backfill_cutoff "nullable"
    }
    server_members {
        UUID server_id PK, FK
        UUID user_id PK, FK
    }
    roles {
        UUID id PK
        UUID server_id FK
        VARCHAR name
        BIGINT permissions "bitfield"
    }
    member_roles {
        UUID role_id FK
        UUID server_id FK
        UUID user_id FK
    }
```

**Durable DM-block and credential-epoch enforcement:**

DM-block reconciliation records directional obligations under the canonical
subject and conversation locks. Membership is re-read before an obligation is
acknowledged, and stale callbacks are fenced by the captured generation. Voice
ejection delivery and credential-epoch ejection are independent durable outboxes;
negative, timeout, and no-responder results remain retryable. The reconciliation
worker has no WebSocket dependency and emits effects only after the guarded
transaction commits.

**Messaging & DM system (the 8-table DM core plus later message extensions):**

```mermaid
erDiagram
    channels ||--o{ messages : "contains"
    channels ||--o{ channel_read_states : "tracks"
    messages ||--o{ message_reactions : "has"
    messages ||--o{ message_attachments : "carries"
    messages |o--o| messages : "reply_to"
    users ||--o{ friendships : "requests"
    users ||--o{ dm_message_hidden_ranges : "owns"
    users ||--o{ dm_conversations : "creates"
    dm_conversations ||--o{ dm_participants : "has"
    dm_conversations ||--o{ dm_messages : "contains"
    dm_conversations ||--o{ dm_read_states : "tracks"
    dm_conversations ||--o{ dm_message_hidden_ranges : "filters privately"
    dm_messages ||--o{ dm_message_attachments : "carries"
    dm_messages ||--o{ dm_message_reactions : "has"
    media_files ||--o{ message_attachments : "stored as"
    media_files ||--o{ dm_message_attachments : "stored as"

    messages {
        UUID id PK
        UUID channel_id FK
        UUID user_id FK
        TEXT content "ciphertext"
        INTEGER key_version "required; >=1; no default"
        UUID reply_to_id FK
        UUID pinned_by FK
        TIMESTAMPTZ edited_at
        TIMESTAMPTZ expires_at "nullable; server-stamped"
    }
    dm_conversations {
        UUID id PK
        BOOLEAN is_group
        VARCHAR name
        TEXT icon_url
        UUID created_by FK
        INTEGER expiration_window_seconds "nullable; 1h, 1d, 7d, or 30d"
        TIMESTAMPTZ expiration_updated_at "nullable"
        BIGINT expiration_revision
        TEXT expiration_backfill_mode "nullable; apply or clear"
        TIMESTAMPTZ expiration_backfill_cutoff "nullable"
    }
    dm_participants {
        UUID conversation_id PK, FK
        UUID user_id PK, FK
        VARCHAR role "admin or member"
        TIMESTAMPTZ hidden_at "nullable; private list hide"
    }
    dm_messages {
        UUID id PK
        UUID conversation_id FK
        UUID user_id FK
        TEXT content "ciphertext"
        INTEGER key_version "required; >=1; no default"
        VARCHAR type "incl. call_event"
        UUID pinned_by FK
        JSONB call_event_payload
        TIMESTAMPTZ expires_at "nullable; server-stamped"
    }
    dm_message_hidden_ranges {
        UUID id PK
        UUID user_id FK
        UUID conversation_id FK
        TIMESTAMPTZ hidden_from
        TIMESTAMPTZ hidden_to
        TIMESTAMPTZ created_at
        BOOLEAN includes_own "Clear provenance"
    }
    message_reactions {
        UUID message_id FK
        UUID user_id FK
    }
    dm_message_reactions {
        UUID message_id FK
        UUID user_id FK
        VARCHAR emoji
    }
    media_files {
        UUID id PK
        SMALLINT media_tier "1=server-readable, 2=E2EE"
    }
```

#### Image metadata handling (#2469)

Uploaded images carry EXIF, XMP, and IPTC metadata — GPS coordinates, device
identifiers, capture timestamps. Both tiers remove it, by **different mechanisms
for a structural reason**: the server can only strip what it can read.

**Tier 1 (avatars, banners, server icons, group-DM icons, bug-report
screenshots) — server-side.** `internal/media/processing.go` fully decodes and
re-encodes every upload through Go's standard-library encoders, which emit no
EXIF/XMP/IPTC segment. The animated-GIF branch builds a fresh `gif.GIF`
struct, so comment and application extension blocks are dropped too.
Re-encoding also neutralises polyglot and malformed-image payloads, which a
metadata-only strip would leave intact.

Bug-report / feedback screenshots (`purposeFeedbackScreenshot`, #1747) go
through this same path, which is what makes the feature's "removes embedded
camera metadata such as GPS location" claim true rather than aspirational.
They live under the `feedback-screenshots/` object-key namespace and are
served publicly by unguessable UUID (`/api/v1/media/feedback-screenshots/<uuid>`)
through a control-plane proxy. The proxy requires a live Tier-1 `media_files`
row and reads the object from that row's `storage_backend`; missing rows or
backends never fall back to another bucket. New screenshot writes can be moved
to a dedicated private R2 bucket with `FEEDBACK_SCREENSHOT_WRITE_BACKEND`,
while legacy rows remain readable from MinIO. New uploads keep their selected
backend in both the media row and lifecycle ledger until deferred offload.
These screenshots are plaintext. Their media URLs are public bearer capabilities
immediately after upload, even if no issue is submitted, so users must review
them before uploading. Successful proxy responses use `no-store`;
external issue image caches may retain copies after account erasure. The proxy
does not require authentication so the report image proxy can fetch them. A screenshot
lifecycle ledger admits staged pending or pinned images. Pending uploads
expire after 72 hours; submission validates ownership and pins images before
calling the issue provider. Historical images with metadata are preserved
because their submission evidence is unavailable.

`internal/feedbackscreenshots` stages processed image bytes, lifecycle state and
media metadata in one PostgreSQL transaction. Pending allowance is 8 images/40 MiB
per account; total retained allowance is 128 images/128 MiB per account and
10,000 images/10 GiB globally. Pending usage includes provisional pins that are
neither published nor permanently retained; pinning cannot free pending capacity.
Staged logical image bytes have an additional
512 MiB global cap, including pinned images awaiting offload; this is not a limit
on PostgreSQL physical storage or WAL. Pinned images remain charged.

A minute worker expires abandoned pending bytes and metadata transactionally after 72 hours.
Account erasure clears staged screenshot bytes and tombstones their lifecycle rows
in the erasure transaction. Confirmed published, pinned images and permanently
retained images are offloaded to their immutable keys in the backend selected
at upload. The shared-disk watermark is checked before legacy-store PUTs.
Offload holds the owner, ledger and media rows through the object write so erasure can
reclaim a completed placement or prevent a later write. Already offloaded
objects use the best-effort deletion queue and daily orphan sweep; a dropped
queue item can leave private bytes beyond 24 hours after erasure.
Blocked, failed or uncertain
offloads keep the PostgreSQL bytes readable and charged for retry. Offload batches
contain at most five images. A durable counter allows at most three application
PUT attempts per image; exhaustion stops automated PUT and requires operator
reconciliation while staged bytes remain readable and charged. SDK retries can
create additional physical writes or versions. An hourly aggregate warning counts
capped images needing operator reconciliation; alert routing is planned. The
proxy reads staged bytes until offload is
confirmed, and all screenshot streams use `Cache-Control: no-store`. Unresolved
publication pins become permanently retained at a separate `retained_at` deadline,
72 hours from the first unresolved pending-to-pinned transition. Later pins do
not extend it. This makes images eligible for offload without recording
publication success.
Definitive rejection before permanent retention releases only that submission's
pin and restores pending state when no other attempt protects the image, clearing
`retained_at` so a later independent pin starts a new retention window. Pending
`expires_at` stays fixed at staging plus 72 hours; a late rejection can therefore
make the image immediately eligible for cleanup.
The development stub leaves uploads pending.
Pin returns an internal durable UUID receipt stored in ledger `pin_tokens`.
Initial pinning validates ownership. A direct user-row deletion can null the owner
without clearing the receipt, but full account erasure tombstones the ledger and
clears its receipts and staged bytes. A later publication outcome cannot settle
that receipt; erasure takes precedence, and the public proxy requires a live media
row. Screenshot upload admission also applies the shared PostgreSQL disk watermark.

Removal is therefore a **side effect of processing**, not a dedicated step.
`processing_metadata_test.go` pins it as an invariant — including the
no-resize-required path, which is what a future "skip the re-encode for images
already within bounds" optimisation would take.

**Tier 2 (message attachments) — client-side, before encryption.** These are
end-to-end encrypted, so the server never sees plaintext and cannot strip
anything; a GPS-tagged photo would reach every recipient intact and could not be
remediated after the fact. `client/desktop/src/renderer/utils/ui/imageMetadata/`
rewrites the container byte-for-byte before `encryptFile` runs.

That module parses containers rather than re-encoding pixels, which keeps the
strip lossless — no recompression, no ICC loss, APNG and animated GIF keep their
frames. Three decisions are load-bearing:

- **Dispatch on magic bytes, not the declared MIME.** `file.type` comes from the
  OS and is attacker-influenced by renaming.
- **Fail closed.** A file that sniffs as a handled container but will not parse
  throws and the upload is rejected. It never falls back to sending the original,
  which would silently void the control.
- **Identifying metadata only.** ICC colour profiles, GIF `NETSCAPE2.0` loop
  counts, and EXIF Orientation are preserved — stripping them degrades the image
  while buying no privacy. Orientation in particular shares a block with GPS, so
  JPEG rebuilds a minimal Orientation-only APP1 rather than dropping the block
  and rendering every portrait photo sideways.

HEIC is stripped offset-stably: where its `iloc` box holds absolute file offsets
(`construction_method = 0`), the EXIF item's bytes are zeroed in place and its
extent length cleared rather than removing the box and rewriting every offset
after it. The idat- and item-relative methods are refused rather than resolved —
zeroing a relative offset as if it were absolute would destroy an unrelated byte
range while the real EXIF survived, and report success. TIFF is the exception
that needs a true rewrite, because there the container _is_ the metadata format —
EXIF is an IFD, and pixel data is addressed by offsets living in the same
directory as GPS.

Video metadata is not yet stripped; the ISO-BMFF walker this module already
carries is the path to it, since HEIC and MP4/MOV share a container.

**E2EE key material (epoch-tracked, with server channels and DMs in parallel):**

```mermaid
erDiagram
    users ||--o{ public_keys : "publishes"
    channels ||--o{ channel_keys : "wrapped per-member"
    channels ||--o{ pending_key_requests : "awaiting distribution"
    channels ||--o{ key_revocations : "epoch ledger"
	channels ||--o| channel_initial_key_distributions : "incomplete epoch 1"
	users o|--o{ channel_initial_key_distributions : "creator (nullable)"
    dm_conversations ||--o{ dm_channel_keys : "wrapped per-member"
    dm_conversations ||--o{ dm_pending_key_requests : "awaiting distribution"
    dm_conversations ||--o{ dm_key_revocations : "epoch ledger"

    channel_keys {
        UUID id PK
        UUID channel_id FK
        UUID user_id FK
        TEXT wrapped_key
        INTEGER key_version "epoch"
    }
    key_revocations {
        UUID id PK
        UUID channel_id FK
        INTEGER revoked_epoch
        INTEGER successor_epoch
        UUID rotation_distributor_id FK "nullable"
        BOOLEAN rotation_distributor_claimed "nullable"
        TEXT rotation_key_fingerprint "nullable; client assertion"
    }
	channel_initial_key_distributions {
		UUID channel_id PK, FK
		UUID creator_id FK "nullable; ON DELETE SET NULL"
		INTEGER key_version
	}
    dm_channel_keys {
        UUID id PK
        UUID conversation_id FK
        UUID user_id FK
        TEXT wrapped_key
        INTEGER key_version "epoch"
    }
    dm_key_revocations {
        UUID id PK
        UUID conversation_id FK
        INTEGER revoked_epoch
        INTEGER successor_epoch
    }
```

`messages.key_version` and `dm_messages.key_version` are required positive
integers with no server default (migrations 000171–000176). Ciphertext writers
persist the client-supplied epoch after server-side validation. Server-authored
`call_event` and `expiration_event` rows explicitly store 1 solely as a
noncrypto metadata placeholder; it is not a ciphertext epoch claim. Existing
version-1 rows retain their stored value, and their historical provenance is
ambiguous.

**Supporting tables**, covered for completeness. Most carry a simple `user_id → users` FK:

| Domain                     | Tables (creating migration)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Auth / registration        | `pending_registrations` (000058)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| MFA / recovery             | `user_mfa_totp`, `user_mfa_webauthn` (000029); `user_recovery_keys` (000043); `trusted_recovery_devices`, `recovery_requests` (000044; hash-only trusted-recovery v2 context and state in 000163); `recovery_circles`, `recovery_circle_shares`, `recovery_circle_requests`, `recovery_circle_responses` (000045)                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Profile / prefs            | `user_preferences` (000016); `privacy_settings` (000027); `username_history` (000046); `saved_gifs` (000055); `notification_preferences` (000063, polymorphic target); `user_presence_settings` (000074, eight Activity History fields added by 000087 and five category controls by 000089); `friend_organization` (000075); `presence_override_preferences`, `user_presence_overrides` (000084); `presence_settings_pending_operations` (000087); `activity_settings_pending_cleanups` (000098, durable Rich Presence policy-cleanup evidence)                                                                                                                                                                                                                                           |
| Activity history           | `presence_history` (000087, category-neutral self-owned interval ledger)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Voice                      | `voice_participants` (000020) and `dm_voice_participants` (000026). Both gain authoritative `lifecycle_event_at` watermarks in 000093. Server Voice gains the PostgreSQL-observed `lifecycle_observed_at` lease in 000132, preserved on exact replays by 000133; 000140 adds `server_voice_terminal_outbox` for retrying stale-leave notifications through local Hub admission, 000141 adds its account-erasure index, 000142 admits six aggregate operations counters, and 000143 adds its recoverable delivery claim. DM block enforcement adds `dm_block_reconciliations` (000146), `dm_block_voice_ejections` (000147), and `credential_epoch_voice_ejections` (000151). Durable exact-session voice enforcement adds `voice_enforcement_sessions` and its rollout singleton (000154). 000195 adds the nullable `voice_participants.admission_id` and `admission_socket_id`, the admission and socket a Server Voice join consumed, which mark a redelivered join as a replay. |
| Media                      | `media_files` (000042)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Social / server-mgmt       | `friend_codes` (000027); `server_invites` (000009); `ownership_transfers` (000047)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Compliance                 | `audit_log` (000035); `account_deletions` (000059); `tier1_erasure_delete_obligations` (000117, 000118); immutable profile generations, slots, and pre-PUT intents (000119–000126)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Subscriptions / redemption | `subscriptions` (000070; status expanded with `expired` by 000083; `source` constrained exactly to `code` \| `stripe` by 000110); `redemption_codes` (000071); `code_redemptions` (000072); `redemption_code_issuance` (000076); Stripe billing (#2033): every Stripe status plus `plan`, `billing_interval`, `founders_rate`, `cancel_at` (000178), per-source live-row indexes (000179), `stripe_customers` (000180), `stripe_webhook_events` (000181), `billing_erasure_outbox` (000182); 000183 admits the two billing operations metrics; 000186 adds the billing credit outbox; 000187 adds `stripe_unit_amount`, `stripe_schedule_id` and pending plan, interval and effective-date fields to `subscriptions`                                                                                                                                                                                                                                              |
| Attestation                | `release_binaries`, `release_spas` (000066)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Admin console              | `admin_users`, `admin_webauthn_credentials`, `admin_audit_log` (000077) — sessions are Redis-backed (opaque sids), not a table                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Operations metrics         | `ops_metric_samples`, `ops_metric_rollups` (000086) — opaque node ID, fixed key, timestamp, and scalar values only. `users.ops_last_active_at` private activity marker cleared beyond the 30-day window and catalog expansion (000091). Restricted reader role (000088)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

> Notable schema history:
>
> - group-DM admin roles added `dm_participants.role` (`admin`/`member`) and `dm_conversations.icon_url` (000053)
> - `dm_messages` gained a `call_event` type and a `call_event_payload` JSONB (000064). The transient `kind` column was dropped in favor of `type` (000065)
> - `account_deletions.sentry_delete_attempted` was dropped (000060) when Sentry was removed
> - `key_revocations.revoked_by` changed to `ON DELETE SET NULL` (000059), so account erasure is not blocked
> - migrations 000093–000097 added, backfilled, validated, and enforced microsecond lifecycle watermarks on both active voice-participant tables
> - migration 000098 added one privacy-critical pending Rich Presence settings-cleanup marker per user
> - migrations 000127–000129 added shared channel/DM expiration policy state, nullable message expiry timestamps, and dedicated partial indexes for expiry lookups
> - migrations 000130–000131 add and validate the audited `expiry` purge reason used by the startup preflight and five-minute sweeper
> - migrations 000132–000133 added the database-observed Server Voice participant lease used by the bounded active-presence reconciliation pass
> - migration 000134 repairs far-future DM voice lifecycle stamps; migrations 000135–000136 add the camera-layering and presence-liveness operations metrics, migration 000137 adds durable expiration-policy system-message rows, and migrations 000138–000139 add per-participant DM list hides, Clear-history provenance, and the concurrent partial index supporting hidden-participant lookups
> - migrations 000140–000143 add the guarded Server Voice terminal outbox, its account-erasure index, six aggregate operations counters, a recoverable delivery claim, and retry delivery through local Hub admission; account erasure or channel deletion cancels a retained user-owned obligation
> - migration 000144 binds member roles to their server; migrations 000145–000153 serialize DM revocation, add durable block and media-ejection reconciliation, fence delivery generations, add credential-epoch ejections and rollout grace, and validate blocked-friendship compatibility
> - migrations 000155–000156 widen and validate the `message_purges` reason check to admit `clear`, the reason the DM clear-reap purge-engine terminal writes when it deletes messages every current participant has cleared
> - migration 000169 adds the typed voice-command outbox and transactional allocation/publication cursor; exact targets and published receipts survive account or room deletion, and rollback refuses retained evidence
> - migration 000170 adds recorded acknowledged-prefix retirement and outstanding admission accounting; it keeps publication predecessors and permanent SQL evidence, backpressures new mutations before commit, and refuses rollback while capacity evidence remains
> - migration 000159 adds `voice_authorization_revision_seq`, a database-assigned monotonic watermark carried by voice authorization snapshots so media admission can reject stale snapshots; its down migration refuses to drop a consumed sequence and thereby prevents revision reuse

DM participant visibility is private to the requesting account. `dm_participants.hidden_at`
removes one participant's conversation from list reads without changing read state;
`dm_message_hidden_ranges.includes_own` distinguishes Clear-history ranges, which hide
the actor's own pre-cutoff messages as well as peers' messages. The shared predicate is
owned by `internal/dmvisibility` and consumed by purge and WebSocket delivery. Rollout
replaces and drains the singleton control-plane reader before Clear traffic is admitted;
the guarded 000138 downgrade refuses live visibility data rather than deleting it. See
the [participant visibility design](superpowers/specs/2026-09-13-2820-dm-participant-visibility-design.md).

A restricted purge-engine terminal, `RunClearReapBatch`, garbage-collects rows
that Clear has already made unreadable to every current participant (#3462).
It shares one SQL fragment with a discovery sweeper (`internal/dmvisibility`)
that derives the watermark W — the earliest cutoff every current participant
has cleared through — inside the conversation lock, on every batch; no caller
ever supplies a cutoff. A conversation with zero current participants reaps
unbounded. Both the periodic sweeper (five-minute cadence, alongside expiry
and retirement) and the pre-bind preflight run it in the fixed order **expiry
→ clear reap → retirement**, so a conversation the reap empties can retire in
the same preflight pass. The reap deletes messages, reactions and attachment
links, and writes a `message_purges` audit row per non-empty batch — it never
deletes E2EE key material itself; retirement remains the only event that
destroys keys, including for a conversation the reap has just emptied. It emits no WebSocket event and adds no metric key.

The DM expiration writer locks conversation participants before inserting its
server-authored `expiration_event` row, returns the persisted `created_at`, and
applies the same strict respawn rule as ordinary message and call-event
writes. Its participant-visible delivery uses the shared visibility-gated
message path, including the actor; the separate striped publication gate is
reserved for actor-only Hide/Unhide/Clear invalidation events.

Every respawning writer (WebSocket message, call-event, expiration-event)
takes the respawned participants from `dmvisibility.Respawn` and, after the
transaction commits, publishes `dm_conversation_hidden` with `hidden_at: null`
to exactly those users. A hidden thread's client has discarded its view and
unsubscribed, so a message-derived frame alone cannot bring the thread back;
the null state makes the renderer refetch its conversation list. The hub's own
message path publishes directly on `Run` (the only consumer of the user
broadcast channel); every other writer goes through `Hub.PublishDMRespawn`.

#### Admin auth surface (#1688)

The admin console is a **separate identity domain** — it never shares state with end-user auth (no JWT, no `users` table, no refresh tokens).

**Identity:** `admin_users` table (separate from `users`). The `control-plane admin bootstrap` CLI
subcommand creates the first admin, inside the running container. A signed-in admin creates each subsequent pending admin in
two calls, and a session alone is not enough:

1. `POST /admin/api/v1/admins/stepup` (body `{}`) begins a WebAuthn assertion for the acting admin, bound to the `create_admin` action, with user verification required. It returns `{handle, publicKey}`; the handle lives 2 minutes under its own Redis prefix, in a key that names the admin who began it, so a Server-action step-up handle cannot be used here, nor this one for a Server action, and another admin's attempt neither redeems nor spends it. The stored record also names the admin session that began it, as a domain-separated SHA-256 of the session id (never the id itself), and only that session can redeem it. A body that is not empty or `{}` (any field, or more than 1 KiB) is a 400. An admin with no enrolled key gets a 403 `stepup_unavailable` and a denied row; a credential-lookup fault is a 503 and a ceremony or store fault a 500, each with a failure row.
2. `POST /admin/api/v1/admins` with `{username, password, stepup: {handle, assertion}}`, decoded strictly: an unknown field, trailing data or a body over 16 KiB is a 400. The handle is redeemed once (`GETDEL`) and must belong to the same admin and the same admin session; another session of that admin is a 403 `stepup_failed` audited as `stepup_wrong_session`, and because the `GETDEL` runs first that attempt spends the handle, so the owning session begins a new step-up; the assertion must verify, advance the credential counter and raise no clone warning. A missing step-up is a 403 `stepup_required` and one that does not verify a 403 `stepup_failed`. A storage fault while checking it (the Redis load, the credential lookup or the counter write) is a 503 `service_unavailable`; every such refusal fails closed. Malformed input is a 400, and the password is hashed, before the handle is spent. Malformed input includes a username refused by `ValidateAdminUsername`, which allows only 1 to 64 lowercase ASCII letters (`a`-`z`), digits, `.`, `_` and `-`, beginning and ending with a letter or a digit (so no new name reads as an adminctl option or ends in a separator the skeleton trims), so a new name holds no invisible, default-ignorable, non-ASCII or uppercase character and no second Unicode normalization form. It also includes a name that reads like an existing admin's: the repository compares confusable skeletons (`UsernameSkeleton`, computed for every existing name, including a legacy one the current rule would refuse: NFKD normalization and Unicode case folding; combining marks, format, control and default-ignorable characters dropped; whitespace, dash punctuation, `.`, `_`, `-`, the minus sign and the middle dot mapped to one separator, runs collapsed and separators trimmed at both ends; a curated table of Cyrillic, Greek and Latin letters drawn like another Latin letter mapped to that letter, applied before NFKD as well as after it because NFKD turns the Greek lunate sigma symbol into a final sigma; `1`, `i`, `l` and `|` folded to `l` and `0` and `o` to `o`; then `m` expanded to `rn`, `w` to `vv` and `d` to `cl`, which keeps the pair rules confluent), so `alice`, `Alice`, `aIice`, `a1ice` and `alice` with a Cyrillic `а` cannot coexist, nor `ops0` and `opso`, `zoe` and `Zoë`, `ops-team` and `Ops Team`, `dave` and `dave.`, or `wvhank` and `vwhank`. That refusal is a 400 `username looks like an existing admin username`, checked before the step-up is spent and again inside the insert transaction, which holds a transaction-scoped advisory lock that serializes admin inserts, so two concurrent creations of lookalike names cannot both pass. Pairs outside these rules, such as letters of other scripts or letters missing from the table, are not detected; the Unicode TR39 confusables data is the upgrade path. `adminctl bootstrap` and the repository insert apply the same rules; sign-in, `reset-enrollment` and `unlock` look an existing admin up by its stored name without them, so an admin created before the rules, whatever its characters or case, still signs in. A duplicate username is a 409, also checked before the step-up is spent; a name taken between that check and the insert lock is a 409 after the step-up, audited as `username_taken`. The pending admin row and its `admin_created` success row (mapped to a `privileged_action` security event, and carrying the new admin's id as `detail.created_admin_id`) commit in one transaction, before the enrollment token is minted; if the audit row cannot be written the answer is a 503 `audit_unavailable`, no admin row or token exists, and a retry with a fresh step-up can create the same username. If the commit itself reports an error, its outcome is unknown (the reply may have been lost after the commit), so the still-unenrolled pending row is deleted if it is there and the answer is the same 503. If the enrollment token cannot be minted after that commit, the answer is a 500, the still-unenrolled pending row (pending, at its creation credential generation, with no hardware key) is deleted and a `token_mint_failed` failure row is written, so a retry with a fresh step-up succeeds. If no such row is left (it was enrolled or reset meanwhile) nothing is deleted and the reason is `token_mint_failed_row_changed`; if the delete fails the row is kept for `reset-enrollment` and the reason is `token_mint_failed_row_kept`. The earlier `admin_created` success row stays, because the log is append-only. Success is a 201 with `{username, status, enrollment_token}`, the token shown once.

Every attempt that reaches the step-up check writes an `admin_created` row: a refusal (`denied`, with the reason the step-up failed, such as `stepup_required`, `stepup_unknown_handle`, `stepup_wrong_session` or `stepup_assertion_rejected`), a creation (`success`), or a failure (`failure`, with a storage-fault reason such as `stepup_store_unavailable`, or after the step-up was spent `username_taken`, `username_confusable`, `create_failed`, `audit_unavailable`, `audit_commit_failed_row_removed`, `audit_commit_failed_no_row`, `audit_commit_failed_row_kept`, `token_mint_failed`, `token_mint_failed_row_changed` or `token_mint_failed_row_kept`). The refusal and failure rows are best-effort; one that cannot be written is logged at error level. Malformed, lookalike, taken (before the step-up) and rate-limited requests write none. The begin route writes a denied row for `stepup_unavailable` and a failure row for its faults. The sign-in count finds the admin's own sign-in and acknowledgement rows through the partial index `idx_admin_audit_login_success` (migration 000203) and `idx_admin_audit_event_result_ts` (migration 000204), and reads the `admin_created` and `bootstrap` successes through `idx_admin_audit_event_result_ts`, keeping those with a higher row id than the window floor. Every literal those indexes match on is written into the SQL, not bound, so a generic plan uses them too. Because the window is bounded by row id, not time, that index scan covers every admin-adding row rather than only the window, plus one heap fetch per row for its `detail`; there is one such row per added admin (on a log of 1M rows with 200 creations and 4,800 sign-ins by the viewer, with `plan_cache_mode = force_generic_plan`, the whole notice query takes about 1.5 ms), so neither a first sign-in nor a long gap since the previous one scans the log. Both routes sit behind their own fail-closed limit of 5 per hour, counted per acting admin and client IP (an IPv6 client by its /64), so another admin's session behind the same NAT or proxy cannot spend it (429; a limiter store fault, or a request without an admin id, is a 500). A stolen session of the same admin shares that admin's bucket for its address; the step-up is what stops it. The current Admin Portal does not expose admin creation in its UI.

**Admin CLI:** `control-plane admin <verb>` runs inside the running container, on host shell access only. It is never a deploy-pipeline step. The verbs are:

| Verb | What it does |
|---|---|
| `bootstrap --username <handle>` | Creates a pending admin and prints a one-time enrollment URL and token. |
| `reset-enrollment --username <handle>` | Revokes the admin's hardware keys and sessions, invalidates in-flight enrollment, returns the admin to pending, and prints a new enrollment token. It does not change the password. It refuses while the admin is still in the Host Agent's authorizer store; on a self-hosted install use `concord-selfhost admin reset-enrollment --username <handle> [--admin-id <uuid>]`, which revokes that trust first and needs `--admin-id` when it has no terminal to confirm on. |
| `export-agent-authorizer --username <handle>` | Prints an active admin's public keys and sign counters as the Host Agent import file, with its SHA-256 on standard error. Host root imports it with `concord-agent authorizer import`. |
| `unlock [--] <username>` | Clears the admin's sign-in lock, failed attempts and escalation level, so the next correct sign-in succeeds. A `--` ends the options, so a legacy name that begins with `-` is unlocked with `unlock -- <username>`; `reset-enrollment` takes such a name as `--username=<username>`. It does not touch the IP lock, which expires within an hour. It writes one audit row. |

After upgrading to the release that adds enrollment and session generations, every admin signs in once again, and enrollment tokens issued before the upgrade fail closed; reissue them with `reset-enrollment`. Do not run `reset-enrollment` or finish an enrollment while containers from an earlier release still serve, because they do not check the generations.

**Auth flow (2FA mandatory):**

1. `POST /admin/api/v1/auth/password` — constant-time password verify. Returns a short-lived challenge handle + WebAuthn `BeginLogin` assertion. **Password alone never yields a session.**
2. `POST /admin/api/v1/auth/webauthn` — `FinishLogin` with `userVerification: required`. The active admin and exact credential are rechecked under a database lock; the credential counter is persisted and an opaque Redis session is minted before that transaction commits. A failed finalization returns no session. The request may set `"signin_notice": true`, which the current portal always sends. With it, success returns `{"status": "authenticated", "admins_added": N}`, plus an opaque `"notice_cursor"` string when N is above 0. Without it, success returns exactly `{"status": "authenticated"}`, the shape a portal tab loaded before the notice existed accepts. That `login_success` row is written without a count or cursor, so the session has nothing to acknowledge and the notice waits for the next sign-in that asks for it. N is the number of distinct admins added, by a console creation (`admin_created` success) or by `adminctl bootstrap`, since this admin last acknowledged a notice, that still exist and are not this admin, capped at 100; it is 0 on a first sign-in that sends `signin_notice`. The count matches each row to `admin_users` by the added admin's id (`detail.created_admin_id`, or `admin_id` for a `bootstrap` row written before that key), never by username: the audit writer drops control characters from the actor, so a username match could miss an admin. An `admin_created` row with no well-formed id, such as one written before the id was recorded, counts as one admin, so an old or malformed row can only over-count; a `bootstrap` row whose admin was deleted has a NULL `admin_id` and is not counted. A success row can outlive its admin: when the enrollment token cannot be minted, or the create commit reports an error after it landed, `CreateAdmin` removes the pending admin but the append-only log keeps the success row, and a retry writes another for the same username. So a removed admin is not counted, a retried one is counted once, and one whose removal failed (`token_mint_failed_row_kept`, `audit_commit_failed_row_kept`) or found it enrolled or reset (`token_mint_failed_row_changed`) is counted because it still exists. An admin removed later by any other path also drops out of the count. The window is bounded by audit row id, not time, because a row's `ts` is when its transaction began, and a creation can commit long after that. After the session is minted, the count and this sign-in's `login_success` row commit in one transaction that holds a PostgreSQL advisory lock exclusive, and every row that adds an admin, from the console or from `adminctl bootstrap`, takes its id and commits in the same transaction as the admin, holding the same lock shared. So each such row is either seen by the count or has a higher id than the cursor, the highest admin-adding row id the count covered. The sign-in row records the count, the cursor and a SHA-256 binding of the new session (`detail.notice_session`); the session id itself is never stored. The window starts above the floor: the highest cursor this admin acknowledged, or the cursor of their newest sign-in that counted 0 (it had nothing to show), whichever is greater. A nonzero count moves no window until it is acknowledged (step 3), so a notice the admin never saw, because the client disconnected after the commit or the commit outcome was ambiguous, is shown again at the next sign-in. Without a floor, a `login_success` row written before this rule (no `notice_session`) opens the window at the rows above it and those from 10 seconds before it, as before; with neither (every sign-in so far went uncounted, such as a first sign-in that timed out on the lock or did not send `signin_notice`), the window opens above this admin's own earliest evidence of existing: the row that added them (`admin_created`, or a `bootstrap` naming them) or their oldest `login_success` row, whichever id is lower, so an admin added after them is still counted and the admins that predate them are not. Both fallbacks can only over-count. A failed read does not block sign-in: it is logged with its stage (`notice_read` for the lock wait or the count, `audit_write` for the insert or commit), the response leaves `admins_added` out, and the `login_success` row is written without the lock, without a count, and moves no window. The lock wait is bounded at 5 seconds, and a timeout is a failed read. The transactions that rely on the lock (this one, every admin insert and the audit write) run READ COMMITTED explicitly, because a REPEATABLE READ or SERIALIZABLE snapshot taken before the lock wait ends would miss the row the previous holder committed. The portal reads a missing field as no notice, rejects any other unexpected or out-of-range value as an unrecognized response, and shows an "Admins added" notice until it is dismissed or the session ends.
3. `POST /admin/api/v1/signin-notice/ack` with `{"cursor": "<notice_cursor>"}`. The portal sends it once it has displayed the notice; the response is a 204. It is a gated route (session cookie, `SameSite=Strict`) with its own fail-closed per-IP limit of 20 per 15 minutes, and it also refuses a body that is not `application/json` and a request the browser marks `Sec-Fetch-Site` other than `same-origin` (403). The cursor must be a positive decimal no greater than the cursor this session's sign-in row showed (bound by `detail.notice_session`), so a client cannot skip creations by acknowledging a higher one; otherwise it is a 400 `invalid_cursor`. A cursor below this admin's floor is a 409 `stale_cursor`, and one equal to it is already acknowledged and writes nothing. An accepted cursor is written as a `signin_notice_ack` audit row. A failed acknowledgement only means the notice is shown again.

During a rolling deploy, a control plane still on the previous release creates admins without the step-up and records each console creation as a `bootstrap` row with no detail, writes `login_success` rows without `notice_session`, and takes no notice lock. The new release counts each such creation row as one added admin and treats those sign-in rows as legacy, which can only over-count, but it cannot enforce the step-up, the lowercase rule, the confusable check or the lock ordering on a request the old replica serves. Finish the deploy, so that no replica of the previous release serves, before relying on them.

**Sessions:** 256-bit CSPRNG session id stored in Redis under `admin_session:{sid}` with the admin's durable `session_generation`. Cookie `__Host-cv_admin_sid`: `Secure; HttpOnly; SameSite=Strict; Path=/`. Idle TTL 30 min (sliding). Absolute cap 8 h. Logout `DEL`s the key (instant revocation). `AdminAuthRequired` validates the cookie → Redis → expiry → active admin with the same session generation for protected administration, metrics and Server routes. Reset increments that generation and a separate `credential_generation` in the same transaction that removes credentials; old sessions stay rejected after re-enrollment, and old enrollment tokens and ceremonies cannot activate the admin. The SPA shell, assets, authentication, logout, and enrollment routes remain outside the local-session gate.

Durable administrator session generations must be positive: legacy Redis sessions that lack the field decode as zero. Migration 000199 stops before installing the new check if an existing administrator row is nonpositive, then rejects future zero writes; 000200 validates the new check without an exclusive-lock scan.

**Hardware key requirement:** `attestation: direct` is enforced at enrollment. The server checks the AAGUID against `ADMIN_WEBAUTHN_ALLOWED_AAGUIDS` (canonical YubiKey 5-series set). Only approved hardware keys can become admin credentials.

**Lockout (#221):** per-account + per-source exponential backoff in Redis (the source is an IPv4 address or a native IPv6 /64 prefix, **hashed**, not stored raw). `PasswordLogin` and `EnrollBegin` count each guess on both axes in one Lua script *before* the user lookup and the Argon2id verify, so a burst of concurrent requests gets at most 5 password verifies per account and per IP (CWE-367); the sixth guess is refused unchecked and locks the axis. A failed fifth guess locks it at once. Each axis keeps three keys: `attempts` (expires 1 h after the latest guess; each guess restarts the hour), `lock` (exists while locked) and `level` (counts locks; lives for the lock window plus 1 h, so it outlives the lock). A lock lasts 1, 2, 4, 8, 16, 32, then 60 minutes (cap) for level 1, 2, 3 ... A completed sign-in or enrollment clears the account's `attempts` and `lock` and refunds the one IP guess that sign-in's password step reserved, on the IP it ran from (the challenge stores that IP's hash, so the refund cannot land on another source), but keeps both `level` keys, so an attacker who resumes straight afterwards escalates at once. It never lifts an IP `lock` or clears the rest of the IP count: a holder of one valid admin account must not be able to lift a spray lock or reset a spray budget; `admin unlock` clears all three for the account. Every guess is counted for unknown usernames too, so the lockout adds no enumeration oracle. A lockout store fault fails closed: 500 before any password verify. `WebAuthnLogin` re-checks the lock as a pure read (a rejected assertion is audited but not counted), and `EnrollFinish` has no lockout re-check, because an enrollment that has begun must be able to finish. Trade-off: a third party who knows an admin username can keep that admin locked for up to 60 minutes at a time from many IPs; the cap bounds it and `admin unlock` is the way out.

**Audit log:** `admin_audit_log` table — append-only, records every auth outcome and admin action with a sanitized actor identifier and opaque source reference. Never records passwords, assertion bytes, raw IPs, or end-user PII.

**Dormancy:** `ADMIN_CONSOLE_ENABLED` gates the entire surface (default `false`). All `/admin/*` routes return 404 when disabled. See the "Post-deploy: bootstrap the first admin (#1688)" section in the deploy runbook for provisioning.

**Hosted edge-gating:** Cloudflare Access wraps hosted admin traffic (identity allowlist + hardware-key requirement) before origin, then nginx serves the codename vhost with a Cloudflare Origin Certificate, and the Go `/admin` route group verifies `Cf-Access-Jwt-Assertion` against the Access JWKS/audience before any admin handler runs. The origin firewall helper restricts `:443` to Cloudflare IP ranges. The codename hostname is not the access control. Protected administration and metrics requests pass both Cloudflare Access and local admin-session gates. The SPA shell, auth, and enrollment routes pass the hosted outer gate without requiring a local session.

**Access JWKS refresh:** the verifier refreshes the Access JWKS at most once per second. A failed lookup for an unknown key is cached negatively (256 entries, 1 minute). The response body is limited to 1 MiB. Keys are refreshed ahead of expiry, 10 minutes before their TTL ends, and a key past its TTL is never served without a successful refresh. The policy fails closed: a cached key verifies only while its key set is under 1 hour old, and after that never without a successful refresh. A failed lookup caused by an unavailable key set returns 503 `jwks_unavailable` and is logged; it is distinct from the 403 returned when a fresh key set does not hold the key. During a Cloudflare certs outage that outlasts the refresh-ahead window, Access-gated admin sign-in fails with `jwks_unavailable` until a refresh succeeds. The host-root path on the machine still works.

**Self-hosted Server area (#186):** `GET /admin/api/v1/server/status`,
`/server/health`, and `/server/logs` run behind the local admin-session gate and
proxy to the root Concord Host Agent over `/run/concord-agent/agent.sock`, which
`docker-compose.host-agent.yml` mounts only on self-hosted installs with the
console enabled. The handler checks the log service against an allowlist and
the line count against 1–1000, then rebuilds the agent query itself and never
asks for follow mode. Each call writes one `server_read` audit row; the three
paths share a fail-closed limit of 30 requests/minute/IP. See
`docs/runbooks/selfhost-host-agent.md`.

**Host-agent write actions (#188):** the agent's socket also takes
`POST /v1/actions/{start,stop,restart,backup,restore,update}`, each mapped to a
fixed `concord-selfhost` run, one at a time, returned as an in-memory job that
`GET /v1/jobs[/<id>]` polls. The agent validates the update tag and restricts
restore to a CLI-named regular file in a root-only `backups/`; a marker file
held during a job stops the package scripts restarting the agent mid-run. The
console reaches them through `POST /admin/api/v1/server/actions/<action>` and
`GET /server/jobs[/<id>]`. The agent itself requires an expected peer UID and
a fresh user-verified WebAuthn assertion for all six actions, signed by one of
the admin's own keys (the same keys used to sign in, sharing one root-owned
sign counter per key). It refuses every write with 503
`alerts_not_configured` until host root configures an out-of-band alert
webhook (`/etc/concord-voice/agent-alert.json`), and then reports each
admitted action and refusal there; that alert is the detection control for a
compromised control plane spending a sign-in tap on a host action. `update`
refuses an older release (409 `update_downgrade_refused`). Its root-owned
authorizer store verifies a one-use, two-minute handle bound to the exact
normalized action arguments, persists the authenticator counter, then appends
a durable `host-agent-audit.v1` admission record before job creation. This
root-side stream is independent of the control-plane audit and Nightwatch
ingestion remains unverified. Every attempt also writes a `server_write` audit
row and a privileged-action security event; the row asking for the action is
written before the agent is called, and the call is refused if it cannot be.
`GET /server/backups` lists the archives restore accepts. The Server page's
Actions panel drives all of this. With `CONCORD_AGENT_MANAGED_BY=truenas` the
agent refuses writes, jobs and backups with 409 `appliance_managed`, and the
panel points to the appliance's UI instead.

**Self-hosted setup wizard (#187):** on a host with no `.env`, the Concord Host
Agent also listens on TCP 9443 with a fresh self-signed ECDSA P-384 certificate
and serves a separate wizard build of `client/admin` (`setup/`,
`vite.setup.config.ts`). Its two API routes, `GET /api/preflight` and
`POST /api/install`, need a one-time 32-byte bearer token written only to the
root-only file `/run/concord-agent/setup-token`, run `install-selfhost.sh --preflight-only --json` and
`--env-file` respectively. Setup closes for good after the first install that
writes `.env`, or after 60 minutes until the agent restarts with a new token.
Control-plane is not involved: it is not running yet. The setup listener admits
at most four connections per source (an IPv6 source is keyed by its /64), on
top of the global 16-connection cap. The install route's response has an
11-minute write deadline: the 10-minute install budget plus time to serialize
the result.

**Backup admission:** the agent admits one `backup` or `update` job (update
takes a backup first) per rolling hour and refuses another with 429
`backup_rate_limited`. The last admission time lives in the agent's root-only
audit directory, so a restart does not reset it, and the check runs before the
admin's approval is spent. `selfhost-backup.sh` refuses
when the target already holds 24 archives or when free space is below twice
the source size plus 1 GiB. It never prunes old backups.

The `concord-selfhost` `.deb` (`scripts/release/build-selfhost-deb.sh`) owns
the agent (`/usr/libexec/concord-agent`), its unit and the wizard pages, and
carries the release bundle under `/usr/share/concord-selfhost/`. Its postinst
unpacks that bundle into `/opt/concord` only when the directory is absent, so
dpkg never owns the operator's tree or `.env`.

**Read-only metrics API:** `GET /admin/api/v1/health`, `/metrics/current`,
`/metrics/series`, and `/counters` run behind both gates above. They expose only
fixed catalog metadata and scalar aggregates for the configured local node.
Current/health freshness is two collection intervals. Series are UTC hourly
`24h` or `7d` windows capped at 25 or 169 buckets. The server rejects unknown parameters and
mutating methods on these paths, and limits each path to 60
requests/minute/IP. That limiter fails closed with the same fixed
`metrics_unavailable` 503 if Redis cannot evaluate the request. All admin
responses are `private, no-store`. The handler uses a separate
maximum-two-connection pool as the database-scoped role
`concord_ops_metrics_reader_<md5(current_database())>`. Migration `000088`
ownership-marks that role and grants `SELECT` only on the two operations-metrics
tables. An unmarked name collision or any membership/effective privilege drift
fails closed. Its 256-bit password exists only in process memory. Startup first
commits `NOLOGIN PASSWORD NULL` and drains every cluster-wide session left by a
prior process, then activates a replacement credential only after router
construction succeeds. Shutdown repeats the revoke-and-drain sequence. If
collection is disabled the routes return the fixed 503. Active-mode reader setup
failure stops startup instead of falling back to the application pool. An absent
or already-`NOLOGIN` role requires no privileged role change, while a
login-enabled role must revoke successfully, or startup fails closed.

**Config env vars** (all `vars.*`, non-secret): `ADMIN_CONSOLE_ENABLED`, `ADMIN_WEBAUTHN_RP_ID`, `ADMIN_WEBAUTHN_RP_ORIGINS`, `ADMIN_WEBAUTHN_ALLOWED_AAGUIDS`, `CF_ACCESS_AUD`, `CF_ACCESS_TEAM_DOMAIN`.

#### Voice moderation authority

Mute and Deafen moderation routes are a narrow-only gate (`internal/voice/mod_authority.go`, ADR-0023 Decision 3): the server-scope bit stays necessary and channel overrides can only refuse. Since #452 (ADR-0023 amendment 2026-11-29), Move, Disconnect and Revoke Temporary Access decide Move Members per channel, with no server-scope step; the refuse-only `mayHoldMoveSomewhere` takes its slot.

- **Preamble before voice state.** `authorizeVoiceModWith` runs on the pool before the request body is parsed, before any voice-state read, and before any transaction or lock: path IDs (400, canonical UUID spelling) → membership (403 `Not a member of this server`) → server-scope bit, or `mayHoldMoveSomewhere` on Move, Disconnect and Revoke Temporary Access (403 `Insufficient permissions`) → hierarchy (403). A refused caller never takes the server visibility lock. `authorizeVoiceMod` is the `requireHierarchy: true` wrapper; move alone uses `requireHierarchy: false, allowSelf: true`.
- **Channel scope for session actions.** user-mute, user-deafen and disconnect capture their exact-session command specs inside the committing transaction, then resolve the actor at each spec's channel: user-mute and user-deafen use `filterAuthorizedSessionSpecsTx` (`ResolveChannelPermissionsTx`); disconnect uses `filterChannelScopedSessionSpecsTx`, which resolves with `resolveActorVoiceModChannelTx`, so a legacy channel allow of bit 62 never stands in for Move Members. A channel the actor cannot see is dropped; a visible channel without the bit refuses the whole request (403). No remaining spec returns the existing not-in-voice answer, so a hidden channel is indistinguishable from no session. Temp-access revoke requires `VIEW_VOICE_CHANNELS` and Move Members on the named channel inside the revoke transaction (`requireActorVoiceChannelPermTx`); a foreign, non-voice or inaccessible channel is 403. A refuse-only pool preflight (`preflightRevokeChannelScope`) returns that same 403 before the phase-1 presence capture and audience fence, so a refusal does no work in a channel the actor cannot see. A preflight lookup error falls through to the transaction, which stays authoritative.
- **Channel scope for move.** Inside the decision transaction, after the visibility lock and `credepoch.GuardFamilyTx`: the destination must be a voice channel of this server on which the actor holds VIEW, JOIN and (unless self) Move Members, every refusal collapsed to one 403; the source set is the target's voice channels sorted by ID, filtered to those the actor can see (none left → 409), and each visible source requires Move Members. The first remaining source is the signal's `from` and the grant's expected source.
- **Mover holds what a grant confers.** When the target needs a temporary grant, the actor's destination permissions must hold all of `tempGrantAllow` (`VIEW | CONNECT | SPEAK`). Multi-bit checks use `hasAllPerms`; `Permission.Has(A|B)` is any-of.
- **Grant always runs its authority closure.** `revalidateVoiceMoveAuthorityTx` recomposes the whole move decision and is the only closure passed to `grantTemporaryChannelAccessWithCredential`, which refuses a nil closure before `BeginTx` (`errTemporaryGrantAuthorityRequired`) and runs it whether or not the credential guard is on. `verifyTemporaryGrantSource` then confirms the source under the per-user lifecycle lock.
- **Server scope for persistent mute/deafen.** `ServerMute`, `ServerUnmute`, `ServerDeafen` and `ServerUndeafen` are decided at server scope only; a channel DENY of the bit does not affect them.
- **Audit.** `auditVoiceMove` writes one `voice_member_moved` row for every non-self move that crosses hierarchy or writes a temporary grant, with `hierarchy_crossed` and `temporary_grant` in its metadata. It is best-effort, after commit.

Lock order is unchanged: visibility advisory lock → users (credential guard) → per-user voice lifecycle lock. DM soft-mute (`POST /dm/conversations/:id/voice/:userId/user-mute`) is outside this gate: any participant of the conversation may soft-mute an in-call peer, 1:1 or group, with no admin role.

### Media Plane (Node.js + mediasoup) ✅ Implemented

**Port**: 3000 · **RTC ports**: 40000–40099/UDP (dev), 40000–41999/UDP (production) — UDP by default; ICE-TCP requires `MEDIASOUP_ENABLE_TCP=true` plus matching TCP ingress ([ADR-0040](adr/0040-ice-tcp-ingress-posture.md)) · Source: `services/media-plane/`

**Tech Stack:** Node.js 26, mediasoup 3.28.0, Socket.IO 4.8, NATS 2.x, `redis` (node-redis) client 6.x connecting to the shared Redis 8 server. The builder stage uses a custom GHCR base image (`ghcr.io/concord-voice/node-buildtools`, digest-pinned) that pre-bakes the mediasoup native-compile toolchain.

**Responsibilities:**

- WebRTC media routing (SFU, with no mixing and no transcoding)
- Opus audio with 7 quality tiers
- per-room router management
- transport, producer, and consumer lifecycle
- server-mute and server-deafen enforcement
- NATS event publishing

The optional two-colour rail uses the control plane's `internal/roomplacement`
package to claim room ownership in Redis. `ROOM_PLACEMENT_ENABLED` defaults to
`false`; managed deployment keeps the `media-single` profile until the explicit
blue/green gate is cleared. Because the voice-command owner record admits one
media process at a time, a cutover retires the old colour before the standby
starts rather than draining it beside the new one (#4210).
First East activation remains separately gated by the quiescent-bootstrap
procedure, and West remains staging-only. These source
defaults do not establish live host state; see [ADR-0042](adr/0042-blue-green-media-instances.md)
and the [deploy runbook](runbooks/deploys.md).

The SFU forwards opaque, E2EE-encrypted RTP frames (see [Media E2EE](#media-e2ee-frame-encryption)).

**Component split (authoritative vs. infrastructure):**

- `MediasoupService` (`src/lib/mediasoup.ts`) owns **workers and routers only** — `init()` creates the worker pool, `getOrCreateRouter(roomId)` / `removeRouter(roomId)` manage one router per room. It holds no participant state.
- `RoomManager` (`src/lib/roomManager.ts`) is **authoritative for everything else** — `joinRoom` / `leaveRoom`, `createTransport`, `connectTransport`, `closeRecvTransport`, `produce` / `consume`, producer/consumer pause/resume/close, and the server-mute/deafen methods. `MediasoupService` is injected as a dependency. The `Room` struct carries `{ id, router, audioLevelObserver, participants, createdAt, e2eeEpoch, mediaFrameCryptoVersion }` — **no `isEncrypted` field**.

`RoomManager.consume` reserves capacity before native allocation: each participant may hold at most 2,083 consumers, at most three copies of any one producer, and at most 1,026 duplicate consumers in total (one Frames PiP copy of every microphone and camera plus one screen PiP). A retry for the same producer and receive transport is idempotent; failed allocations and consumer close paths release capacity.

**Transport encryption is structurally mandatory.** Every transport comes from `router.createWebRtcTransport`, which is DTLS-SRTP by construction. There is no `createPlainRtpTransport` path and no per-room encryption flag anywhere in `src/`. The `e2eeEpoch` counter increments on every authoritative participant join/leave to synchronize the media keyId ratchet. Channel and DM A1 candidates remain provisional, and only successful A2 promotion advances the epoch. Channel-key rotation/re-wrap, not this counter, is the membership access boundary.

**Origin gate.** The Socket.IO `cors.origin` callback (`src/lib/originGate.ts`) maintains semantic parity with the control-plane CORS middleware:

- no-Origin → allow
- `'null'` / `'file://'` → reject (case-insensitive, whitespace-tolerant)
- allowlist or `'*'` → allow
- anything else → reject
  A production guard in `src/config/index.ts` fatal-exits if `ALLOWED_ORIGINS` contains `'*'` while `ENVIRONMENT=production` (CWE-942).

**Socket.IO events:** `join-room`, `update-rtp-capabilities`, `create-transport`, `connect-transport`, `produce`, `consume`, `request-keyframe`, `set-preferred-layers`, `update-test-status`, `pause-producer` / `resume-producer`, `close-producer`, `pause-consumer` / `resume-consumer` / `close-consumer` / `close-recv-transport`, and `leave-room`.

Room broadcasts include `participant-testing-changed` and `camera-layering-gate`. The server targets `screen-layering-gate` only to the sharer.

`join-room` carries `mediaFrameCryptoVersion`. A channel A1 candidate lives only in `pendingChannelParticipants`; A2 reauthorizes its credential epoch and membership before one synchronous promotion applies refreshed authority, commits Socket.IO membership, and may replace an admitted same-user session. An empty channel or DM room seeds its crypto version only when an A2-approved candidate is promoted. Every later authoritative join must exactly match the occupied room. Both higher and lower mismatches receive the same typed `CryptoVersionMismatchError`. The server never ratchets a live room underneath existing peers.

`join-room` participant summaries carry `isTesting`, so clients can render in-call device tests. The peer-facing `user-joined` event carries identity, epoch, and optional authoritative `isDeafened` / `isTesting` values. Desktop merges only present booleans, so a no-leave reconnect clears stale flags without clobbering legacy or consume-race media state.

The desktop waits for its own participant entry before applying solo-bandwidth roster counts, so an early peer `user-joined` event cannot pause local media while the initial roster is still arriving.

`request-keyframe` lets a receiver ask the SFU for a fresh video keyframe from a target sender, after E2EE epoch recovery. The media plane validates room membership and applies a 5s per-sender cooldown. It then calls mediasoup `consumer.requestKeyFrame()` (PLI/FIR).

`set-preferred-layers` carries receiver render demand for owned camera or screen video consumers: `consumerId`, desired layers, visibility, CSS size, device pixel ratio, and role, focus, and pressure flags. The media plane verifies ownership, video kind, and server-set source. It applies the camera entitlement cap only to camera demand. It calls mediasoup `consumer.setPreferredLayers()` only for simulcast and SVC consumers.

Camera demand drives the room camera gate. Non-SVC screen demand drives the per-sharer screen gate. SVC screen demand applies without entering gate state.

The camera gate turns ON immediately and delays OFF for 1.5 seconds, rechecking live room demand so a brief producer-replacement gap does not disable layered camera publishing. The desktop preserves local camera preview during an in-flight replacement and lets an attached remote camera reuse that same user's video slot. A remote tile can clear briefly if its old producer closes before the replacement attaches.

Receive consumers are scoped to the active media-session generation. Once a consume is queued, producer closure or peer departure cancels the matching operation before it can attach a track to the roster; stale results are closed through the requesting socket. Transport-close cleanup is registered before E2EE setup so a closed consumer cannot later attach its track. A new-producer event still awaiting decrypt-key setup has not queued its consume yet.

The `resume-producer` / `resume-consumer` handlers enforce `server_muted` / `server_deafened`. Voice quality tiers apply client-side through producer `codecOptions`, not through a Socket.IO event.
`close-recv-transport` validates a non-empty transport ID, derives ownership from authenticated socket state, and closes only the caller's mapped receive transport. Retries and non-owned IDs receive an acknowledgement that reveals no resource existence.

#### Durable voice command consumption

The media plane consumes versioned moderation and disconnect commands through
one serial JetStream pull consumer. `RoomManager` remains authoritative for
participant mutation and media teardown. The control plane records moderation
and membership-removal commands in their authoritative PostgreSQL transactions,
then publishes through a separate JetStream worker. Saved policy and durable
queue acceptance precede asynchronous media application. The consumer derives
compatibility subjects internally; unrelated lifecycle and permission traffic
keeps its existing rails.

| Resource              | Contract                                                                                                                                                  |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Command stream        | `VOICE_COMMANDS_V1`, subject `voice.commands.v1`                                                                                                          |
| Storage and retention | File, one replica, Limits retention, DiscardNew, no age expiry                                                                                            |
| Bounds                | 67,108,864 bytes; 50,000 messages; 4,096 bytes per message; 120-second duplicate window                                                                   |
| Pull consumer         | Stable durable `voice-enforcement-v1`; explicit ack; DeliverAll on initial creation; one pending acknowledgement; 30-second AckWait; unlimited deliveries |
| Owner store           | File-backed `VOICE_COMMAND_OWNER_V1`, key `authoritative`; history one; one replica; no TTL                                                               |
| Frozen defaults       | Synchronous persistence; no compression, placement, template owner or initial sequence offset; counter, scheduled, atomic and batched publishing disabled |

Migration 000169 adds `voice_command_sequence` and `voice_command_outbox`. The
authoritative membership or moderation transaction freezes registered session
targets, validates complete typed envelopes and allocates a contiguous command
batch under its final singleton row lock. Rollback restores both policy and
command allocation. An unprovisioned or unavailable broker does not prevent
durable enqueue; transient actions still require an exact registered target.

A dedicated worker claims only the next unpublished sequence for twenty seconds
and performs broker work outside SQL transactions. Each step is bounded to ten
seconds; individual NATS operations use two-second deadlines. Synchronous
publication supplies the immutable command ID and expected previous stream and
subject sequences. The original stream's global sequence makes broker sequence equal
command sequence. Broker predecessor CAS fences a paused publisher after lease
expiry, independently of temporary duplicate retention. A matching retained head
recovers lost PubAck/SQL receipt windows without another append. Receipt and
publication cursor advance atomically under the live claim token. Foreign or
deleted broker evidence and invalid queue heads stop advancement.

Persistent policy and membership responses use HTTP 200 with
`enforcement_status: queued`; transient user mute/deafen/disconnect uses 202.
These responses confirm saved state and durable acceptance. Native media
application remains asynchronous. The worker retries at 1/2/4/8/16/30 seconds,
cancels and awaits its current step before closing its dedicated connection,
and retains pending obligations across restart. Migration 000170 reclaims broker
capacity only after a verified consumer acknowledgement, with a SQL-prepared
interval and recorded retirement floor. It retains the latest published
predecessor, all uncertain commands and every permanent SQL command/receipt.
Prepared retirement excludes publication claims; broker work holds no SQL locks.
Unknown deletion still stops continuity. Outstanding admission is capped at
5,000 commands globally and 1,000 per authorized actor; quota refusal returns
503 with `voice_command_queue_full` and `Retry-After: 30` and rolls back the
mutation. SQL publication atomically releases operational actor accounting.
The paired down migrations refuse retained commands, nonzero cursors or
retirement/admission evidence. See the [operations runbook](runbooks/voice-command-transport.md).

The control plane commits one immutable `voice_command_transport` receipt after
verifying the broker resources. It binds the transport generation, both broker
resource creation identities, and the original initializing KV revision. Broker
creation identities are stored as canonical UTC RFC3339Nano text so PostgreSQL
cannot round away nanoseconds. Only the committed proof can release initial
ownership. After provisioning, a missing or changed command stream, owner store,
or owner key is continuity loss; startup does not create an empty replacement.

One media process acquires ownership by a compare-and-set from `released` to
`held`. Ownership has no expiry-based takeover. The process renews every two
seconds, bounds each broker request to two seconds, and accepts local authority
for at most five seconds from the request's start. A second boot cannot replace
a held predecessor merely because it is old or unreachable: that predecessor's
media workers could still forward audio. Uncertain ownership or consumer
continuity closes admission and readiness, stops fetching and acknowledging,
expires the signed enforcement lease, and terminalizes local media through the
existing quarantine fence.

Commands freeze the exact session generation, node boot, socket and credential
epoch before publication. A delayed command cannot act on a same-user successor.
Complete persistent moderation snapshots carry a monotonic authorization
revision; desired flags immediately gate publish/resume, while an independent
effect-completed revision advances only after required audio pauses finish.
Redelivery of an equal unfinished revision retries those pauses. Clearing server
moderation does not resume media against the participant's own mute/deafen
choices.

A command is acknowledged with broker confirmation only after its authoritative
effects and server fanout complete. A failed pause, disconnect, fanout or
confirmation leaves the delivery obligation pending. Fanout completion records
the Socket.IO server emit, not receipt by every client. The dispatcher retains
completion for the active command so a fanout retry does not repeat an already
applied transient action. New-format compatibility copies cannot run ahead of
the durable stream; legacy commands retain their established handling.

Startup awaits the first NATS connection, broker-confirmed installation of all
required core/request enforcement subscribers, and the required durable consumer
before accepting connections. Required subjects include compatibility moderation,
permission pushes, exact-session/credential/disconnect acknowledgements and
admission activation. Optional operations publishing does not control readiness.
Reconnect confirms retained live subscriptions and recreates only ended required
handles, with bounded, serialized verification qualified by connection epoch.

`/readyz` keeps its exact existing responses: HTTP 200 with
`{"ready":true,"voiceEnforcementProtocol":3}` only while signed enforcement,
the full required subscriber set, owner and consumer continuity are healthy;
HTTP 503 with `{"ready":false}` otherwise. Required-subscriber loss immediately
denies new handshakes, namespace connections and room admission. The approved
maximum grace for existing sockets is 30 seconds; recovery can cancel it only
after the complete required set is confirmed. Existing immediate quarantine on
durable authority loss remains stricter. Deadline disconnection holds exact
release obligations and never substitutes socket closure for native termination
proof. The compatibility subjects remain installed; removing them is a separate
change and is not necessary for durable delivery.

Graceful shutdown terminalizes local media and completes exact registry releases
before releasing ownership; it preserves the durable consumer. Incomplete
teardown retains `held`. After an unclean exit, replacement requires an operator
to prove the predecessor container and all its media workers are stopped and
cannot restart, then recover the exact held revision without changing its
proof. Recovery supports intact resources only. Ordinary broker snapshot restore
can change a stream's creation identity even when messages and KV revisions are
preserved, so restoring a snapshot alone does not restore authority. Missing
history or changed resource identities require complete generation reconciliation
before restart; automatic proof rebinding is unsupported.

Native termination is a completion boundary for enforcement. mediasoup's
JavaScript `close()` calls can return while the worker is still processing a
transport or router close. A `.closed` flag, cleared participant map, observer
close event or `Worker.died` event does not prove forwarding stopped.
`MediasoupService` captures each exact router, worker and transport set before
cleanup. A successful `worker.dump()` proves router absence; otherwise a
successful captured `router.dump()` must show every targeted transport absent.
A rejected dump must be followed by a successful worker dump proving router
absence, or by actual worker subprocess closure. Timeout, IPC loss or a failed
dump leaves termination unconfirmed.

`RoomManager` retains pending native-close proofs by exact room, user, socket and
session identity through leave, replacement and failed-join cleanup. A retry
cannot turn a cleared local map into proof of target absence or act on a
successor that reused the socket. Durable completion, signed exact-session
ejection replies and authenticated registry releases all await the relevant
proof. Every direct and queued registry release receives a required native
session verifier; there is no missing-local-state fallback. Credential-epoch
acknowledgements also await retained proofs for the superseded epoch while
preserving newer sessions.

Quarantine and recovery require successful dumps proving every live worker has
no native routers, including routers absent from JavaScript caches; in-flight
router creation blocks that proof. Native-proof failure immediately invalidates
owner authority and the admission lease. During graceful shutdown, exact registry
releases finish first, then `MediasoupService.close()` awaits actual
`subprocessClosed` / `subprocessclose` for every captured worker before ownership
is released. These steps share the existing 35-second deadline and retain the
ten-second HTTP-close reserve. Unconfirmed native or subprocess closure keeps
the owner held and commands pending.

#### Media E2EE (frame encryption)

Voice and **video frames are end-to-end encrypted above the SFU** — the media plane never sees plaintext media. This is a separate layer from transport DTLS-SRTP (which terminates _at_ the SFU). Implementation: `client/desktop/src/renderer/services/e2ee/mediaEncryption.ts` (+ `voiceE2eeTransforms.ts`):

- **Cipher/transform path:** per-frame **AES-256-GCM** runs before frames leave the sender. Every outbound producer attaches encryption synchronously through mediasoup-client's `onRtpSender` callback, before offer creation and server-side producer signaling. Setup failure aborts publish and cleans up the owning source. `encodedTransformSupport.ts` prefers `RTCRtpScriptTransform` (Web Worker) whenever present and falls back to `createEncodedStreams` (main thread) only when the Worker API is absent. The mediasoup-client `encodedInsertableStreams` transport option is set only for that legacy fallback. Neither transform API means media initialization fails closed.
- **Frame keys:** derived `HKDF-SHA256(channelCSK, salt="concord-voice-e2ee", info=senderUserId)` from the **same channel CSK** used for text messages — so media encryption shares the `channel_keys` / `key_revocations` epoch ledger and rotates on member join/leave (with a short overlap window), and ratchets via `HKDF(oldKey, "concord-e2ee-ratchet")`.
- **Frame-format admission (v6):** the desktop advertises `MEDIA_E2EE_FRAME_CRYPTO_VERSION = 6`. The media plane advertises `SUPPORTED_MEDIA_FRAME_CRYPTO_VERSION = 6` and accepts rollout versions `{3, 4, 5, 6}` while clients and servers are upgraded. Validation runs before authoritative participant storage, reconnect cleanup, or room-epoch mutation. The first accepted channel joiner seeds an empty channel room. Only a successful A2 promotion seeds an empty DM. An occupied room admits only the exact same version. A current v6-capable server returns the same actionable `CryptoVersionMismatchError` for either mismatch direction, so incompatible active peers never coexist and the server never runs a mid-call format ratchet. Desktop sends and receives v6 only; a v5 server rejects v6 through its generic unsupported-version acknowledgement, not the new typed mismatch path, and there is no v5 fallback.
- **Codec-aware framing and fail-closed receive:** each v6 frame stamps one authenticated scheme: Opus `1`, VP8 `2`, VP9 `3`, AV1 `4`, or H.264 `5`. VP9/VP8/Opus use a 23-byte whole-frame trailer: `[headerBytes:1][keyId:2 BE][keyVersion:4 BE][IV:12][version:1 (=6)][scheme:1][magic:2]`; AES-GCM AAD is `"concord-voice/media-frame\\0" || trailer || clearPrefix`. H.264 uses the same 22-byte mini-header as AV1 (`magic`, IV, key ID, key version, version `6`, scheme), authenticates it with the complete clear Annex-B prefix, and encrypts/stuffs the remaining access-unit suffix once so ciphertext cannot create false start codes. AV1 allows only clear sequence-header, frame-header, and padding OBUs plus protected frame/tile-group OBUs. It removes only an exact leading empty temporal delimiter (`12 00`), requires a protected OBU, and authenticates an ordered canonical manifest of every remaining OBU before emitting canonical decoder bytes. Unknown codec schemes, malformed structure, mismatched version or scheme, missing keys, and failed tags drop the non-empty frame. If a decrypt transform cannot attach, `voiceService` closes the consumer before store routing or server resume.
- **Key-work bounds:** receivers derive at most ten ratchet steps for one unauthenticated frame and do not cache a candidate key until that frame authenticates. Unauthenticated forward-ratchet work is additionally capped at ten steps per sender and 64 globally per 15 seconds; an exact-key retry backs off for 350 ms. Authority-installed keys bypass the frame-triggered request/work limiter. An active decrypt key has no wall-clock cutoff; a newer epoch or CSK version retires the old key after a ten-second overlap. The decrypt-key cache is capped at 2,048 entries.
- **Local epoch catch-up:** prepare all needed decrypt ratchets before advancing the local encrypt epoch. A sender key already authenticated at a higher epoch remains active; intermediate keys needed for delayed frames live only through the original overlap deadline, which a later rotation cannot extend. A failed derivation leaves the local epoch and decrypt cache unchanged.
- **AV1 authentication work:** SHA-256 hashes the complete canonical clear OBU manifest once per frame. Each protected OBU binds the manifest length, digest, and ordinal through 66 bytes of AES-GCM AAD, so a large allowed padding OBU cannot multiply AAD work by the tile count. This v6 wire format must match Desktop before rollout.
- **Video keyframe recovery:** when the receiver detects a missing or stale media decrypt key, `voiceService` pre-installs target-epoch decrypt keys for active participants, catches the worker up to the server epoch, and emits `request-keyframe { senderUserId }` for the affected video sender. The media plane validates requester/sender membership, finds the matching video consumers, and calls mediasoup `consumer.requestKeyFrame()` under the 5s per-sender cooldown.
- **Media plane is blind by design:** no frame-crypto code exists in `services/media-plane/src/`. The SFU forwards opaque encrypted RTP payloads.

**Proposed native outbound media path.** Hard control over capture pixel format, AV1 10-bit/HDR,
and NVENC selection cannot be added by piping WebCodecs chunks into `RTCRtpSender`. That browser
API does not exist. The proposed Windows-first path is a signed C++ screen-share sidecar using
WGC/D3D11, an injected libwebrtc encoder factory, Concord v6 frame encryption, and
libmediasoupclient. libwebrtc continues to own RTP/RTCP, congestion control, ICE/DTLS/SRTP, and
mediasoup interoperability. This remains a proposed, feature-flagged POC—not a current runtime
component. It must use the v6 frame format when that path becomes active.

### Admin Portal

The shipping React and TypeScript Admin Portal is a browser client served by the
control plane at `/admin/`. The build compiles its assets from `client/admin` into
the production image, and does not commit a `dist`. The request and authorization path is
deliberately layered:

```text
Operator browser
  -> hosted edge gate (Cloudflare Access)
    -> control-plane /admin/*
      |-> SPA shell, assets, auth, and enrollment (no local session required)
      `-> AdminAuthRequired -> protected admin and fixed aggregate metrics APIs
```

The local session, not a user JWT, authorizes the protected administration and
metrics APIs. The portal validates closed catalog identifiers and finite scalar
values before rendering, and its JavaScript does not persist fetched samples,
counter baselines, node IDs, or health changes. Compose supplies `client/admin`
as the named `admin_ui` build context while the primary control-plane context
remains `services/control-plane`. See
[ADR-0031](adr/0031-admin-portal-frontend.md).

### Aggregate Operations Metrics

Optional operations metrics use an isolated `ops-agent` as the sole Docker
socket owner. The agent and media plane publish HMAC-signed, scalar-only v1
snapshots over fixed NATS subjects. The control plane validates and stores raw
samples for 24 hours plus hourly rollups for eight days. Nothing persists user, room, server,
address, hostname, or free-form Docker metadata. Collection failure
degrades only this signal path. The trusted control plane reduces account
activity to fixed counts. It retains only a private latest-qualification
timestamp per user, and no identity enters the metrics store. The Admin Portal
reads these aggregates through
four Cloudflare- and admin-session-gated GET routes backed by a separate
two-connection PostgreSQL role that can select only the metrics tables. See
[ADR-0030](adr/0030-aggregate-operations-metrics-boundary.md).

## Data Flow Examples

### User Authentication

```mermaid
sequenceDiagram
    participant C as Client
    participant CP as Control Plane
    participant PG as PostgreSQL

    C->>CP: POST /api/v1/auth/login {email, password}
    CP->>PG: Look up user by email
    PG-->>CP: User record (password_hash)
    CP->>CP: Verify password (Argon2id)
    CP->>PG: Create refresh_token row (30d)
    CP-->>C: 200 {access_token (15min), user} + Set-Cookie: refresh_token (HttpOnly)
    Note over C,CP: MFA-enabled accounts get an interstitial challenge<br/>(Redis-stashed remember_me) before tokens issue.<br/>For WebSocket: client then requests a single-use<br/>ws-ticket (30s TTL, consumed on first use).
```

### Channel Message Flow (with client-side validation)

```mermaid
sequenceDiagram
    participant A as User A (sender)
    participant WS as WebSocket Hub
    participant PG as PostgreSQL
    participant B as User B (subscriber)

    Note over A,B: Connection & Subscription
    A->>WS: WS upgrade (single-use ticket)
    A->>WS: subscribe {channel_id}
    WS->>PG: Verify membership
    WS-->>A: subscribed

    Note over A,B: Sending a message (E2EE)
    A->>A: e2eeService.encryptForChannelWithVersion(channel_id, plaintext) → {ciphertext, key_version}
    A->>WS: message {channel_id, content: ciphertext, key_version}
    WS->>WS: validateEnvelope (key_version) + length cap + enforceWSEpoch
    WS->>PG: INSERT message (ciphertext stored verbatim)
    WS-->>A: message_ack {id, created_at?}
    WS-->>B: message {id, content: ciphertext, user, channel}
    B->>B: WebSocketEventSchema.safeParse (dispatch boundary)
    B->>B: e2eeService.decryptForChannel(channel_id, ciphertext) → plaintext
```

> **Client-side dispatch validation (PR #1184, closes #709).** Every inbound envelope is validated by `WebSocketEventSchema` (a zod 4 discriminated union over `type`) before any per-handler dispatch in `client/desktop/src/renderer/services/messaging/websocketService.ts`. Failed envelopes are dropped with a PII-scrubbed structural log (`scrubZodIssues`) and `connectionStore.wireViolationCount` is incremented. Handlers in `useWebSocketMessages.ts` operate on already-narrowed payloads. The `isInitialized` guard on `e2eeService` makes decryption fail-closed (render-as-error) when keys are not ready, and never leaks ciphertext.

`encryptForChannelWithVersion` encrypts edited channel and DM content. It returns the ciphertext and the exact epoch it selected before asynchronous WebCrypto work yields. The renderer sends that pair to the REST edit endpoint. A `409 epoch_revoked` response invalidates the cached channel key and permits one re-encryption attempt. Missing, zero, or repeatedly revoked epochs fail closed.

Incoming add and edit events share one per-message operation lane. A blank placeholder exists before add decryption. Only the newest live operation may update the store or search index, or emit notifications. Delete, unmount, and account teardown suppress stale continuations.

Initial and paginated history fetches bind decryption and publication to a request-local E2EE guard plus a message-invalidation journal. Reconciliation preserves newer live edits, live arrivals, and optimistic rows, and it refuses to restore deleted rows. An equal-timestamp loaded row remains present until the authoritative fetch replaces its content.

During an initial-history request, an edit or delete for a fetched-but-unloaded ID forces one fresh request. Unrelated invalidations do not. During pagination, the same conflict retries the cursor once. After a second conflict it leaves the cursor retryable, and it publishes no partial page. Ordinary key rotation retries or refetches, and access revocation is terminal.

Pinned-message batches and DM preview decrypts also assert a current channel-operation guard immediately before publication. A preview also verifies that its conversation and ciphertext still match.

### Message Search (client-side, E2EE-native)

Because the server holds only ciphertext, full-text **message search runs entirely in the renderer**. `searchService.ts` builds an in-memory MiniSearch index over _decrypted_ message content and keeps, beside it, a session-only record per message search decrypted plus per-channel coverage. Nothing writes plaintext to disk or sends it to the server. Older history is fetched in chunks of at most 90 days or 600 messages (desktop; `searchProfile.ts`), whichever comes first, from `GET /channels/:id/messages/bulk?since=`, paced below the route's 20 requests per minute and decrypted in slices that yield to the main thread. A 429 pauses the chunk for the server's `Retry-After`, and the automatic resume finishes that same chunk for the same channels only; logout resets the pacer. A row whose key may still arrive stops its channel's walk just before it, and the chunk ends as a retryable failure. The client cuts every page to the limit it asked for and bounds the length of each row's id and author fields, so a self-hosted server cannot size a chunk. A chunk runs automatically only for channels the session has not searched; later chunks run when the person scrolls toward the end of the results or asks for older messages. Records and coverage are released when the search panel closes, its channel changes, or the connection recovers, because only the open channel receives edit and delete events. The index is memory-only, capped at 50K messages and 8 MB including every field of each record, with per-channel LRU eviction; a search never evicts the channel it is filling, so a channel that reaches the cap on its own stops at the memory limit and the panel says so. Jump on a result reaches a message the chat view has not loaded by paging older history with the list route's `before` cursor, at most 10 requests (100 messages a page in a channel, 50 in a DM), switching channel first for a result elsewhere in the server; it adds no route.

The client indexes live content only after the current decrypt operation successfully updates an existing store row. Message deletion records its UUID for active backfill generations, so an in-flight decrypt cannot re-index or surface deleted plaintext. That auxiliary tracking is bounded, and overflow invalidates the affected backfill fail closed. An ID-level signal removes plaintext already emitted into an open search result.

Removing a channel or DM conversation invalidates its E2EE generation before it purges that search scope. A graceful account reset fences prior E2EE continuations before it clears the entire decrypted index. User-search and Klipy GIF-search, by contrast, are server-side.

### Encrypted Cross-Device Sync

User **preferences**, **saved GIFs**, and **friend organization** sync across devices as opaque E2EE blobs. The server stores ciphertext here too, not just for messages. The control-plane `users` package exposes encrypted-blob surfaces: `GET`/`PUT /api/v1/users/me/preferences`, `/me/saved-gifs`, and `/me/friend-organization`. Each stores an `encrypted_data` column with a monotonically increasing sync version, plus a metadata-only WebSocket broadcast on change.

The standalone PUTs are last-writer-wins sync pushes. Their version tells clients when to refetch. That version also becomes a compare-and-swap precondition inside the password-change transaction (#2200). An ordinary password change submits every domain's authoritative populated or absent state, pre-encrypted with the new preferences key. Absence asserts at `expected_version` zero without creating a row.

The control plane then locks the domain rows in migration-age order: `users` → `user_preferences` → `saved_gifs` → `friend_organization` → `presence_override_preferences`. It rotates them in the same transaction as the password, key material, and refresh-token revocation. Any domain conflict rolls the whole change back.

The client encrypts and decrypts via `e2eeService` through `e2eeBlobTransport.ts` (`preferencesSync.ts`, `savedGifsSync.ts`, and `friendOrgSync.ts`). Friend-category names, colors, and membership groupings therefore remain invisible to the server.

Post-login sync binds to one authenticated renderer lifecycle. Password, MFA, WebAuthn, and restored sessions start hydration after E2EE is ready. SSO deliberately defers the same encrypted hydration chain until `SSOEagerUnlock` initializes E2EE and App reruns it.

A shared generation guard and `AbortSignal` directly cover preferences, saved GIFs, notification preferences, and entitlement hydration. Friend organization and presence exceptions use service-local generations and controllers. The shared hydration chain verifies their current-generation result before it continues.

Logout or account switching invalidates the shared guard before it stops each service and invalidates that service's local work. A prior account's delayed decrypt, bootstrap push, entitlement response, or notification sweep therefore cannot mutate state, and cannot issue a write with the next account's credentials.

### Rich Presence Settings

Migration 000089 additively extends the `user_presence_settings` table created
by 000074. Migration 000166 changes defaults for new rows without rewriting
saved choices. `master_enabled` defaults to true and is the global disclosure gate.
A false value suppresses every category, including Private Call participants,
and erases no saved values.

The `server_voice_tier` field defaults to 1 (Friends in the active server), and
`server_voice_show_details` defaults to false. The `private_call_tier` field
defaults to 1. This includes call participants, friends, and opted-in
friends-of-friends while the master gate is on. `private_call_show_details`
defaults to false. Both tiers accept 0..2. The four
category-specific fields are policy inputs for #2231's authoritative Server
Voice and Private Call production, minimized live delivery, and freshly
authorized reconnect projection. The shipped Custom Status path also consumes
`master_enabled` as its global gate. Migration 000089 itself adds no table,
index, trigger, or speculative category columns.

Server Voice and Private Call live WebSocket frames are enabled per device only
when the authenticated `/api/v1/ws` upgrade has exactly one
`activity_rich_presence=1` query value. The handler records the immutable flag
before Hub registration and reconnect bootstrap. Missing, malformed, or
duplicate values fail closed. This preserves mixed-version sessions because
released clients can accept an activity clear while misapplying it to Custom
Status. The #2233 desktop ingestion contract is now landed: live updates enforce
strict minimized/detail coupling; sparse Server Voice/Private Call snapshots
omit self, build off-store, and atomically replace the complete category map.
Self remote activity is ignored, absent or legacy state clears, and Custom
Status replay remains separate and ordered. The detailed wire/store contract is
in the [Rich Presence design](superpowers/specs/2026-05-28-rich-presence-design.md).
Connection (`DISCONNECTED`, `RECONNECTING`, `ERROR`, and
connected-before-snapshot),
account/reset, and runtime-server epoch clears are synchronous. Local activity
selection is pure and settings-independent. Issue #2234 owns confirmed settings
and Issue #2235 owns presentation; issue #2233 introduces no outbound renderer
command, Rich Presence service, or API.

Activity settings and hidden-sender cleanup snapshot all users currently
connected to the local hub, then intersect their IDs with the prior
policy audience in batches of at most 512. SQL applies the connected-candidate
restriction before its row limit, and Server Voice retains fresh channel
visibility checks. The full local audience may span multiple batches; offline
server membership does not consume the cleanup bound or trigger global socket
teardown. Scope loading and generation validation run once around the audience
batches, including when the connected snapshot is empty. Category-specific clears
and targeted reconnects retain their delivery and cleanup-receipt semantics.
The best-effort `ClearSenderActiveCategory` terminal reaches only an opted-in
connection with a previously enqueued sender/category projection, and a successfully
enqueued clear consumes that receipt. Bootstrap snapshots and buffered updates publish
receipts only after a successful flush; cancellation or failure discards staged receipts.
Clients registering after capture receive a freshly authorized snapshot under the
existing sender publication gate.
Legacy devices are included because their reconnect snapshot can contain activity
even when live activity frames are disabled. A live clear reconnects only the
targeted legacy devices; capable devices consume the clear normally.

Migration 000098 adds `activity_settings_pending_cleanups`, one durable marker
per user containing the exact versioned before/after policy bracket committed
with a real activity-policy change. After successful suppression concludes its
inspection transaction, at most two fresh transactions write or verify the
exact durable receipt. Finalization deletes that receipt in another fresh
transaction. An ambiguous receipt commit is recovered without replay, but a
process failure in the unavoidable interval between external suppression and
receipt commit can leave evidence and cause replay. Suppression is replay-safe,
not crash-proof exactly-once. Policy writers serialize on the canonical
user/settings rows and recheck the marker in that transaction. Cleanup
resumptions hold a deterministic per-user advisory transaction lock around the
marker row and suppression. A writer that waited behind a committed writer
therefore sees its marker and routes through advisory-serialized resume. A
confirmed commit whose exact suppression or affected-recipient disconnect fails
returns 503 and keeps the marker. A same-value retry resumes that original
obligation before applying another policy write. A retry that finds a suppression
receipt skips suppression and only finalizes the exact operation. Successor
operation IDs fail closed. The destructive down migration takes an `ACCESS
EXCLUSIVE` table lock before checking emptiness and refuses to drop pending
privacy-repair evidence.

### Custom Status Recipient Exceptions

Custom Status combines a server-readable presence payload with a zero-knowledge organization preference and server-enforced recipient exclusions. The `PUT /api/v1/users/me/presence-overrides/custom_text` endpoint runs one compare-and-swap transaction: `presence_override_preferences` stores the opaque client-encrypted document, while `user_presence_overrides` materializes only `(sender_id, category, target_user_id)` rows needed to subtract recipients from the sender's declared tier audience. The renderer expands category selections to their current member UUIDs when the user saves. There is no server-side `target_group_id`, category identifier, category name, color, or membership partition.

The control plane does see the exact excluded user UUIDs because it must enforce the choice at the wire boundary. The effective audience is `tier audience - materialized exclusions` for both live fan-out and reconnect delivery. A successful replacement sends `rich_presence_clear` to newly excluded viewers. When a current Custom Status exists, it also sends `rich_presence_update` to newly restored viewers. It also sends a metadata-only `presence_overrides_updated {category, version}` event to the sender's connected clients so they can refetch and decrypt their own preference. The GET endpoint returns only that encrypted preference and its version. Materialized enforcement rows never cross the API.

Because the exception document uses the password-derived preferences key, an ordinary password change includes its newly encrypted ciphertext and expected version. Post-#2200 the same holds for every password-derived sync domain. The client fetches each domain's authoritative server row, decrypts it with the held old-password key, re-encrypts it with the new preferences key, and submits all of them. The submission is `sync_domains`, with a per-domain `expected_version`. Absence asserts at version zero from the server's explicit null, never inferred from an unhydrated local store. A present-but-undecryptable row is verified-and-preserved, rather than overwritten or blocking.

The control plane re-checks password and MFA step-up under the user-row lock. It then compare-and-swaps every domain ciphertext in the same transaction as the password, the wrapped private key, and refresh-token revocation, while leaving the matching materialized recipients unchanged. Any version conflict rolls the entire password change back.

Password-change rotations deliberately emit no per-domain update notifications. A session still holding the old preferences key would fetch-and-apply, and could overwrite a rotated row. The forced disconnect and re-login rehydration converge cross-device state instead.

The renderer binds the request and E2EE re-initialization to the initiating account, so logout or an account switch suppresses stale local key initialization and state application. Client cancellation does not prove that an in-flight server transaction did not commit. A transport failure on the password POST therefore reconciles against persisted key material (the per-attempt KDF salt) before it reports success or retryability.

A fulfilled 2xx is commit evidence even when its body is unreadable (#2422). The client classifies `response.ok` before it parses. A truncated or malformed 2xx body (a bad `presence_override_version` or `sync_domain_versions`) fails **closed to re-authentication**. That clears old renderer key custody and leaves the sync watchers stopped. The alternative would throw into an ordinary retryable failure, which would restart old-key watchers over an already-rotated server. Re-login is the recovery, because the #2397 continuation-token pair lives only in that unreadable body. A malformed non-2xx never becomes a committed outcome.

Destructive key replacement and recovery cannot preserve the exception document. They therefore atomically force Custom Status visibility Off, erase its stored text and emoji, and delete the encrypted preference, which cascades its materialized recipients. Erasing the payload prevents a later tier-only update from resurrecting the old status without its exclusions.

They then sender-coordinate a privacy-critical `rich_presence_clear`, only to the sender's current base presence audience, before they disconnect the reset account. Reset does not change friendships, opted-in friends-of-friends, or shared-server membership. That conservative audience therefore stays computable after commit, without exposing the sender UUID or the reset timing to unrelated connected clients.

Ordinary status edits and clears apply the materialized exclusions to both current and prior-tier audiences, so already-excluded viewers receive no repeated timing signal. If the reset audience query fails, the server suppresses fan-out rather than widening it, still disconnects the reset account, and future reconnect snapshots observe the forced-Off tier. If a destructive reset Commit result is ambiguous, its recovery marker stays consumed, and the same scoped clear attempt runs before disconnect. Issue #2201 tracks how to durably reject already-issued access tokens after destructive recovery. #2199 tracks complete same-account Recovery-A state restoration.

Within one control-plane process, live Custom Status updates, audience deltas, destructive-reset clears, and reconnect snapshot authorization/enqueue share a bounded per-sender delivery coordinator. Snapshot payload and audience state are re-read inside that boundary. A committed revocation or clear therefore either appears in the snapshot, or arrives after its older frame. A full recipient queue disconnects, rather than silently dropping a privacy clear. Distributed ordering remains a prerequisite for horizontally scaling the WebSocket hub.

### Activity History

Activity History is a separate, explicit-opt-in, server-readable ledger owned by `internal/presencehistory`. Migration 000087 adds eight history/version fields to `user_presence_settings`, a category-neutral `presence_history` interval table, and `presence_settings_pending_operations` for durable delivery reconciliation. The storage taxonomy has nine categories. Only the typed `custom_text` payload-version-1 adapter currently records and returns a payload. The taxonomy does not imply that every category has a runtime producer.

Audience-affecting Custom Status and recipient-exception mutations use the canonical lock order `users -> settings -> pending -> recipient exceptions -> history`. Their applicable settings, history, and version changes, their exact operation marker, and any pending quarantine all commit atomically before HTTP success. The resulting WebSocket delivery acknowledges that exact operation ID. Activity History enable, retention, and deletion use separate `presencehistory` transactions and do not synthesize WebSocket delivery markers. While a pending row exists, the hub suppresses that sender from live Custom Status fan-out and from reconnect snapshots. One bounded per-sender coordinator serializes mutation delivery and snapshot reads within the process.

Startup reconciles disclosure changes, then processes at most 100 eligible pending rows within 30 seconds before the listener starts. Rows that are unresolved, or not yet eligible, stay quarantined. A worker processes up to 1,000 eligible rows every five seconds. Reads delete rows at the exact `expires_at <= clock_timestamp()` cutoff before returning unexpired rows. A retention worker also runs at startup and daily, retrying failures after 15 minutes and warning when expired rows remain for more than 24 hours.

### DM Message Pinning

DM messages support pinning like channel messages: `dm_messages.pinned_by` (migration 000057) records the pinning user. Pin/unpin live in the **`messages`** package (`POST` / `DELETE /api/v1/messages/:id/pin`). The handler branches to `pinDMMessage` / `unpinDMMessage` for DM messages. Pinned-message decryption flows through `pinnedMessageUtils.tsx` and binds the raw-key batch plus final publication to one current E2EE channel-operation guard.

### Klipy GIF Proxy

```mermaid
sequenceDiagram
    participant C as Client
    participant CP as Control Plane (klipy pkg)
    participant K as klipy.com

    C->>CP: GET /api/v1/klipy/gifs/search?q=...
    CP->>K: Server-side request (tenant API key, never exposed to client)
    K-->>CP: GIF metadata + media URLs
    CP-->>C: Rewritten media URLs pointing at the proxy
    C->>CP: GET /api/v1/klipy/media?url=<encoded> (proxied fetch)
    CP->>CP: Guarded transport — isDeniedEgressIP (post-DNS, pre-connect)
    CP->>CP: CheckRedirect — re-validate scheme+host per hop
    CP->>K: Fetch media (only if host ∈ allowedMediaHosts)
    K-->>CP: media bytes
    CP-->>C: media bytes
```

The client never calls the Klipy API directly — the tenant key stays server-side and all media is proxied through the SSRF-guarded surface. Privacy-preserving by construction.

### Joining a Voice Channel

```mermaid
sequenceDiagram
    participant C as Client
    participant CP as Control Plane
    participant MP as Media Plane
    participant NATS as NATS

    C->>CP: POST /api/v1/channels/:id/voice/join (A1 authorize)
    CP->>CP: Lock authority and commit exact 30s pending reservation
    CP-->>C: { admission_id, media_server_url, ice_servers, server_muted, server_deafened }
    C->>MP: Socket.IO connect → join-room {roomId, admission_id, rtpCapabilities, mediaFrameCryptoVersion}
    Note over C,MP: userId is taken from the verified JWT, not the payload
    MP->>MP: RoomManager.joinRoom → defer provisional candidate and create router
    Note over MP: A1 state is provisional: no participant cap, epoch, or lifecycle promotion
    MP->>CP: A2 re-authorize exact reservation; signed read-only prepare
    CP-->>MP: positive authorization revision + prepare accepted
    MP->>MP: Sole promotion: RoomManager membership + lifecycle mutation
    MP-->>C: router RTP capabilities
    C->>MP: create-transport (send) + create-transport (recv)
    C->>MP: connect-transport (DTLS) → produce (E2EE-encrypted audio frames)
    MP->>NATS: publish voice.joined / voice.producer_added
    MP-->>C: other participants' producers → consume
    Note over MP,C: If server_muted/server_deafened was set,<br/>enforcement is applied before room-joined
```

ServerMove rechecks the user's exact source-channel membership while the
temporary-grant transaction holds the visibility and per-user lifecycle locks.
For a move that needs temporary destination access, the grant's confirmed
commit is the move decision: the move signal and its enforcement effects are
sent only after that commit is known to have succeeded. An ambiguous commit is
compensated by the exact grant fence, with the existing five-second cleanup
callback converging any orphaned grant after its grace period.

Audio is forwarded as-is (SFU, no transcoding) for low latency. Frames are E2EE (see [Media E2EE](#media-e2ee-frame-encryption)). Redis holds crash-safe room membership (`voice:room:{channelId}` SET, `voice:user:{userId}` HASH, both 120s TTL).

Voice join, leave, room-empty, and heartbeat publication uses
`NatsService.nextVoiceLifecycleTimestamp()`: wall-clock microseconds when they
advance, otherwise the previous published value plus one microsecond. The
guarantee is strictly per media-plane process and prevents same-process events
within one millisecond from collapsing to the same control-plane lifecycle
version. It is not a distributed clock. The control plane qualifies competing
replica/process events with exact 90-second sender/category lifecycle hashes,
PostgreSQL advisory locks and persisted microsecond watermarks, bounded
post-commit Server Voice result replay, and authoritative heartbeat repair.

Channel Server Voice admission is hard-capped at 1,000 unique participants. The
1,000th is admitted. A new 1,001st is rejected. An existing participant may
reconnect at capacity. The control plane independently bounds both the
media heartbeat set and each successfully read persisted participant set at
1,000. For bounded inputs it clears stale rows before replacements and
revalidates the post-clear union. Its own work cannot create an over-cap state.
Retries process missing rows first, then the oldest persisted lifecycle rows,
using five context-aware workers over one contiguous priority queue above 255.
Durable lifecycle work and deadline-aware WebSocket fanout precede the
best-effort mute/deafen sweep. A dropped committed delta forces conservative
Rich Presence reconnect. Permission batches coalesce by channel and drain in
keyed-FIFO order so requeued work cannot starve another channel. Private Call's
255-participant lifecycle bound and the 512-candidate Rich Presence reconnect
snapshot bound remain independent.

Voice enforcement is addressed to the exact admitted socket, not merely to a
user or room. Migration 000154 stores each A2-approved session's immutable
`session_generation`, media-process `node_boot_id`, room and user identity,
credential epoch, and Socket.IO ID. Registration uses the same credential and
DM membership/block locks as A2, so the registry row is evidence of admission,
not a parallel admission path. The control plane retains the existing durable
DM-block and credential-epoch parent obligations, then publishes a signed
command to the exact `node_boot_id`. The media plane proves the full immutable
identity, tears down the local participant before disconnecting its socket, and
returns a signed acknowledgement plus a body-bound release. A transient release
failure after terminal local teardown is retained by the media process in a
bounded exact-session retry queue and retried after verified health recovery. A
parent obligation is settled only after a rescan finds no matching registry
rows; a non-owner or stale reply is never treated as completion. Rows have no
TTL or lease-based auto-pruning: a crash or restart can still leave evidence
pending until the node/container recovery is human-verified.

The media process also has an expired-by-default authority lease. Every 10
seconds it sends a body-bound, HMAC-authenticated bootstrap to
`POST /api/v1/internal/voice/enforcement/health` (maximum body: 4 KiB). The
control plane publishes a challenge to the same exact
`voice.enforce.session.<node_boot_id>` NATS request subscriber; only a verified
challenge receipt renews the monotonic 30-second lease. Expiry closes local
rooms and disconnects sockets, but never releases registry rows or settles a
parent obligation on timer inference. `/readyz` reports protocol 3 only while
the lease and exact subscriber are healthy.

The registry is introduced in compatibility mode. Operators drain the old media
plane, start the new binary, and require its `GET /readyz` response to be
`200 {"ready":true,"voiceEnforcementProtocol":3}` before recording the
activation receipt. The local `voice-enforcement-rollout activate
--confirm-drained` command is the only activation mutation; deactivation is
required before an old media image is restored. Once active, media admission
also requires the signed node capability proof, preventing an old binary from
creating an unregistered session.

Queued Server Voice frames take final local-Hub admission atomically with
authorization invalidation. Any overlap with membership, authority,
temporary-grant, or account-erasure revocation suppresses ordinary frames.
Durable terminal leaves hold a recoverable outbox claim until delivery is
settled: the outbox drain or Hub can confirm that a successor or erased account
makes suppression safe, otherwise the Hub delivers the frame. A retryable
admission failure releases the claim for a later attempt.

### DM Voice Calls & Ringing

DM 1:1 / group calls have a distinct **ring lifecycle** from server-channel voice. The control-plane `dm` package (`voicering.go`, `call_events.go`) drives ring → accept / decline / cancel / timeout over WebSocket + routes under `/api/v1/dm/conversations` (`…/voice/ring`, `…/voice/decline`, `…/voice/cancel`). Call outcomes are persisted as `dm_messages` rows with `type = 'call_event'` and a `call_event_payload` JSONB (migrations 000064–000065), so the call history renders inline in the DM timeline.

For an accepted ring, the client supplies the current `ring_id` when it authorizes the DM voice join. The control-plane atomically promotes that ring into a shared Redis call lease and returns its authoritative `call_id`, which the client forwards to the media plane. A direct, non-ring `/voice/join` likewise reserves and returns a control-plane-generated call ID before room creation. Until the media boundary authorizes or presence promotes it, an explicit ring may supersede and tombstone that short reservation so an abandoned join cannot block calls. The media-plane `/voice/authorize` boundary can only resolve a pre-existing lease and cannot create or refresh one.

DM admission uses an A1 candidate followed by exact-call A2 promotion. A1 stores the socket-bound candidate only in `Room.pendingDMParticipants`. That candidate does none of the following:

- enter the admitted participant map
- start or identify the call
- write history
- advance the E2EE epoch
- emit lifecycle
- make the room active
- publish a heartbeat
- influence DM entitlement caps and codec floors

A2 must still allow the member, and it must return the same non-empty call ID as A1. The media plane applies its refreshed identity, entitlement, and moderation state before a final connected check. It then enters one synchronous promotion transaction for that exact socket and call candidate, with no intervening await.

After all admission checks, but before authoritative room mutation, the transaction invokes the default in-memory Socket.IO adapter's synchronous join. An adapter failure therefore leaves the candidate provisional and silent. Only after that join succeeds does promotion seed an empty DM's crypto version, lock call metadata, record history, advance the epoch once, and emit `voice.joined`.

During a same-user reconnect, the old admitted session stays authoritative until promotion. Promotion then replaces it, with no transient leave and no terminal event.

Denial, call-generation rotation, and disconnect remove only the exact pending socket. A fresh provisional-only room closes silently, and never publishes an empty heartbeat or a completed call. Cleanup can defer to another same-room admission. The keyed join fence then retains the first deferred exact A1 ID as a fallback, for when the last queued cleanup has no current call ID. The fence then clears it when the queue drains, without setting authoritative room state.

The media plane attaches a 30-second, domain-separated HMAC proof. It derives the proof from the shared JWT key of the services, and binds it to the HTTP method, conversation, call ID, and member token. An ordinary member therefore cannot mark or abort a phantom reservation by calling the route directly.

Successful POST proof verification marks that exact handoff as admitted, without extending its TTL. This atomically prevents a competing ring during the authorize-to-`voice.joined` window. Authorization and admission stay socket-bound:

- one socket may own only one in-flight or admitted voice room
- the proof-bearing POST and DELETE hops are deadline-bounded
- a disconnect before or during admission rolls back only a candidate that socket still owns

If an unadmitted room is empty, and no competing local admission remains, a DELETE-bound proof atomically tombstones only the exact short, ringless reservation. It never tombstones an accepted ring, a promoted call, or a successor ID. Once participant history exists, rollback follows the normal terminal lifecycle instead.

Removing another group-DM member, or self-leaving, commits membership revocation first, then unconditionally publishes `voice.enforce.disconnect`. The media-plane consumer resolves both the user's admitted socket and any exact provisional reconnect socket. It removes the exact provisional candidate, runs exact admitted teardown for the captured admitted socket, and then force-closes the captured sockets. That ordering stops an already-issued A2 response from promoting after committed revocation, while preserving synchronous admitted teardown and terminal telemetry for a history-bearing call.

A failed join's compensating disconnect carries the failed call ID, so delayed delivery cannot evict a later call. Membership removal omits that ID and still evicts any current session.

If the admitted socket already left, the enforcement-specific candidate removal closes the now-empty room silently when it was never admitted. It publishes normal terminal lifecycle when admitted history exists. Each successful DM heartbeat also retries disconnects for media-reported users who no longer remain members.

Current media builds present the exact ID. Omission remains a verify-existing-only compatibility path for already released clients, and it must match that member's short-lived `/voice/join` admission. Media `voice.joined` and non-empty 30-second `voice.heartbeat` events renew the exact conversation and call lease for 90 seconds. Reconnect authorization therefore stays correlated for long calls, while dropped terminal events expire instead of blocking a conversation forever.

The first promoted participant locks the room's call identity, ring, and caller metadata. The room retains participant history after individual leaves, and briefly tombstones a terminal call ID so a delayed join cannot recreate it. When the final admitted participant leaves, the media plane publishes a self-contained `voice.room_empty` terminal snapshot containing the call identity, participants, and timestamps. An exact empty heartbeat is the same terminal reconciliation signal. It never renews the lease, and a missing or stale call ID fails closed without clearing replacement state.

The control-plane atomically tombstones and clears only that exact lease. It holds a short Redis cleanup guard across a deadline-bounded, conversation-wide presence deletion, so another replica cannot admit a replacement midway. It persists history idempotently under the call ID. A presence-derived heartbeat fallback uses `ON CONFLICT DO NOTHING`, while the later authoritative snapshot upgrades that row.

A ring-backed room that never admitted a second participant is classified as `failed`. Completed, missed, declined, and canceled calls retain their discrete outcomes. The media path itself reuses the same mediasoup SFU and bounded `dm_voice_participants` presence as channel voice.

While a conversation already has a call row or lease, `…/voice/ring` answers `409` with that call's `existing_call_id` and sends no invite. The desktop treats that answer as "a call is already live here" and joins it through the direct `/voice/join` path instead of dropping the ring (#4179), but only while that ring still owns the local call state (no cancel, ownership timeout, reset or newer call), and without a `ring_id`, since a direct call has no ring lease to match; the "Join voice call" header button is shown for 1:1 and group DMs alike. This covers a peer left alone in a call and the caller's own pre-crash session that the media plane has not yet reaped (it notices a dead socket only at the Socket.IO ping timeout). The `left` and `room_empty` `dm_voice_state_update` events carry an optional `call_id` when the control plane knows it; while a client rings or joins in that conversation, an event tagged with a call other than its ring id is ignored for ring sounds, even though `isDMCall` is already set during the join. A ring whose id is still pending (the `/voice/ring` POST in flight) ignores every tagged event, a direct join with no ring id (the 409 recovery or the Join button) accepts any tag because it targets the conversation's live call, and an untagged event keeps the older conversation-wide behaviour.

After a network-change resume, the desktop re-produces the camera when it was on before the drop, because the old camera producer closed with the dropped socket. Screen share is not restored, since it needs a fresh source pick. The restore runs after the resume lock is released, so a second drop during camera capture can still start a new resume; it is best effort, and a capture failure or full video slots leave the camera off. A camera toggle by the user during the resume cancels the restore.

For Rich Presence production, the control plane narrows the lease-renewal rule.
It first locks and verifies each proposed sender's current `dm_participants`
membership. Only a non-empty accepted set may renew the exact lease. An
all-nonmember heartbeat can verify an already-existing exact lease and remove
watermark-qualified ghost rows, but cannot create or extend the lease. Every
accepted Private Call participant-set mutation also advances one atomic exact
lifecycle generation for all remaining affected senders, so a stale replica
cannot publish a mixed pre/post roster.

### Server Mute / Deafen

**Cross-replica Rich Presence clear on account erasure (#2447).** The control plane publishes the `presence.erasure.cleared.v2` NATS subject with the erased sender ID and bounded, numbered encrypted audience batches. `users.AccountService` captures the pre-erasure authorized Custom Status audience inside the erasure transaction, pads each batch to a 4 KiB bucket, and encrypts it as a standard compact JWE (`dir` with AES-256-GCM) under an HKDF-derived key from the control-plane-only MFA encryption secret. It publishes after commit. Padding hides the exact audience count from other services on the shared bus. Every replica's `voice.NATSSubscriber` rejects accepted-envelope replays before decryption, authenticates each new batch before database lookup or fan-out, then emits a **targeted Custom Status clear for that one sender** only to locally connected viewers in that batch — not to every Rich Presence client and not as a disconnect. The batch bound keeps each message below NATS's default 1 MiB payload limit.

It rides the voice subscriber because that is the only component holding both a NATS connection and the WebSocket Hub — the Hub itself has no cross-replica transport, deliberately. The subject exists because `SuppressAllActivityAlreadyGated` clears only the active categories and its fallback disconnect closes _local_ clients only, so without this a viewer on another replica would keep the erased user's Custom Status indefinitely (Custom Status carries no TTL and is not republished on a heartbeat).

The versioned subject keeps old subscribers from interpreting a new envelope as an unrestricted clear. Old publishers use the v1 subject and new subscribers use v2, so this cutover requires the existing single-control-plane deployment sequence: drain and stop the old process before starting the new one. A reconnect after that handoff derives fresh presence without the deleted account. Concurrent old and new control planes would strand clears in both directions and are outside the supported deployment contract.

The authenticated envelope binds the sender, batch number, and authorized audience before a subscriber can clear any viewer's status. The subscriber also rejects a clear for an account whose `users` row still exists. A transient database read error does not suppress a legitimate clear, since Custom Status has no TTL; a replica without a database refuses the event. The action is a targeted, non-disconnecting clear. The bus still has no per-service credentials and is shared with the media plane, so authenticated envelopes and ingress controls remain necessary until that bus trust boundary is narrowed.

Delivery is **core NATS, at-most-once**. The named residual: a replica that misses the publish _and_ holds a viewer connected continuously never re-derives. Every other path self-heals, because after erasure there is nothing left to re-derive against. `internal/attestation` accepts the same semantics for `attestation.registry.revoked`.

**Entitlement violation telemetry (#1308).** The media plane publishes `voice.tier_violation` (`{userId, reason, timestamp}`) for each microphone its audio tier gate refused. The control plane takes it on its own queue-group subscription, `control-plane.tier-violation`, so exactly one replica counts each report, and drops the copy its `voice.*` wildcard also receives; it never reaches the lifecycle dispatcher. Admitted reports, together with the attachment tier-cap refusals on both upload paths, feed `entitlements.ViolationRecorder`, which counts per user in a fixed one-hour Redis window (`entviol:<uuid>`). On the fifth count it logs, emits one security event and resends the user's current entitlements over the existing `entitlements_changed` push. It never disconnects, and it never pushes a tier its resolver could not actually read. The subject is unsigned like every other on this bus, so the forge ceiling is that resend and event once per user per hour.

Moderation mute/deafen is enforced in the media plane and driven by the control plane over NATS. Finding-backed APIs enqueue complete, exact-session snapshots in their policy transaction, then the durable publisher sends `voice.commands.v1`. The consumer derives `voice.enforce.mute` / `voice.enforce.deafen` compatibility dispatch internally. Both legacy complete snapshots and durable versioned snapshots use the same retry-safe RoomManager enforcement: restrictive flags gate audio publish/resume immediately, required pauses must finish before their revision is marked complete, and equal unfinished revisions retry. State changes broadcast `server-mute-changed` / `server-deafen-changed` to the room. The [durable consumer and publisher](#durable-voice-command-consumption) retain delivery and exact-session targeting. Unrelated lifecycle and permission traffic keeps its existing publication rails.

### E2EE Key-Epoch Rotation

```mermaid
sequenceDiagram
    participant A as Member A
    participant S as Server (zero-knowledge)
    participant B as Member B

    Note over A,B: Channel creation
    A->>A: Generate AES-256-GCM channel key (CSK)
    A->>S: GET /api/v1/servers/{id}/member-public-keys
    A->>A: RSA-OAEP wrap CSK for self + at most 499 other members (≤500 submitted)
    A->>S: POST /api/v1/channels {wrapped_keys: initial batch, wrapped_key_versions}
    Note over S: Persist only currently eligible viewers
    S-->>A: channel ID (+ linked text channel ID for voice)
    loop Remaining ≤500-viewer batches
        A->>S: POST /api/v1/channels/{id}/keys {key_version: 1, wrapped_keys, wrapped_key_versions}
        opt Voice channel
            A->>S: POST /api/v1/channels/{linkedTextId}/keys {key_version: 1, wrapped_keys, wrapped_key_versions}
        end
    end
    Note over A,S: Creator alone completes epoch 1. Rotation waits for every eligible viewer

    Note over A,B: New member joins
    B->>S: Join (via invite)
    S->>S: Create pending_key_requests rows
    S-->>A: WS key_needed {server_id, user_id, channel_ids}
    A->>S: GET B's public key → re-wrap CSK with B's key
    A->>S: POST /api/v1/channels/{id}/keys {user_id: B, wrapped_key, wrapped_key_versions}
    S-->>B: WS key_delivered {channel_id}

    Note over A,B: Revocation / rotation
    alt Manual rotation
        A->>S: POST /api/v1/channels/{id}/rotate-key
        S->>S: Record key_revocations {revoked_epoch: N, successor_epoch: N+1}
    else Member removal or access revocation
        S->>S: Record mandatory key_revocations {revoked_epoch: N, successor_epoch: N+1}
    end
    S-->>A: WS key_revocation {new_epoch: N+1}
    A->>A: Generate CSK' at epoch N+1
    loop Remaining ≤500-member batches
        A->>S: Distribute wrapped CSK' {key_version: N+1, key_fingerprint, wrapped_key_versions}
        Note over S: First batch pins a client-asserted CSK fingerprint<br/>and queues eligible viewers missing N+1 for recovery.<br/>Later batches and rewraps must assert the same fingerprint
    end
    Note over S: New messages use epoch N+1<br/>removed member cannot derive CSK'
```

> The DM stack raises the same `key_needed` when a peer's first key fetch enrolls a `dm_pending_key_requests` row (`notifyDMKeyNeeded`); a DM has no server, so that push carries no `server_id` and the client schema marks the field optional.

Server channels (`channel_keys` / `key_revocations`) and DMs (`dm_channel_keys` / `dm_key_revocations`) use parallel epoch ledgers. `channel_initial_key_distributions` holds the creator-only distribution fence until every current eligible viewer has a durable key at its tracked epoch. A key reset deletes its creator-owned marker, so another eligible holder can drain the resulting pending-key queue.

Mandatory rotations advance that epoch and broadcast the successor immediately. If the sole creator was removed, compromised, or erased, the incomplete channel is deleted fail-closed, rather than leaving the revoked epoch usable. Channel-key distribution admission locks the stable channel row before it checks the revocation ledger. A concurrent revocation therefore serializes with admission, and the server rejects any already-revoked epoch. Every desktop pending-key and rotation batch includes the recipient public-key versions used for its wraps, so the server can reject stale wraps after a reset.

Media E2EE mirrors the same epoch discipline. The media plane includes the authoritative `e2eeEpoch` in `join-room` responses and `user-joined` broadcasts. The desktop client installs target-epoch decrypt keys on join, leave, and epoch-sync before worker catch-up, which reduces dropped encrypted video frames. Epoch gaps above the local ratchet limit fail closed and require a rejoin, instead of installing an epoch-0 fallback key.

The `CHECK(successor_epoch > revoked_epoch)` constraint is present on `dm_key_revocations` (migration 000041). On `key_revocations` the constraint arrived only in a re-declaration (000035), which is a no-op once the table exists from 000028. It may therefore be absent on already-migrated databases.

### Account Erasure Cascade

`POST /api/v1/privacy/erase-account` (the `privacy` package →
`users.DeleteAccount`) first enters the shared sender gate and resumes any
migration-000098 Rich Presence cleanup through suppression receipt and
finalization. It then exact-deletes both supported activity keys and disconnects
local Rich Presence clients so an already-delivered projection cannot survive
the participant cascade. Only after all privacy cleanup succeeds does it start
the account-erasure transaction and run `DELETE FROM users WHERE id = $1`. The
cleanup-marker FK is `ON DELETE RESTRICT`, so a raced or failed obligation
blocks deletion instead of being discarded.

If the presence commit outcome is unresolved, the operation returns
`presencecapture.ErrCommitUnresolved` even though the account cascade may have
committed. Post-commit privacy clears still run fail-closed and idempotently;
the destructive media handoff runs only after a durable query proves that the
user row is absent, and is skipped when that absence cannot be proven.
Other user-owned tables FK `users(id) ON DELETE CASCADE`, so refresh tokens,
keys, memberships, messages, and DM data are removed atomically — strictly
stronger than the soft-revoke in `ChangePassword` (no token residue). A
NULL-`user_id` audit row is written to `account_deletions`.

**Account erasure uses separate durable reclamation rails.** For live Tier-2
objects, `deleteAccountTx` captures the `BlobRef` set under the users-row lock
before the cascading deletes, then `reclaimErasedMedia` purges those objects
after commit on a context detached from the request. Tier-1 profile media has a
durable row handle in the current `media_files.profile_slot`: current generations
and pre-PUT intents are terminalized under the user lock before account deletion.
Exact `avatars/<userID>` and `banners/<userID>` keys are legacy compatibility evidence
from 000117–000119; migration 000120 transfers that evidence into
`tier1_erasure_delete_obligations`, and migration 000118 makes the ledger permanent.
A server worker retries legacy-store deletion, records
`last_delete_at` on success, retries after one minute on the first attempt and
after each later success daily; failures retry after one minute. Each retry pass
captures one database cutoff, drains every row due at that cutoff in bounded
100-row transactions, and defers rows that become due during the pass.

The Tier-1 rail is deliberately narrow. Shared objects such as server icons,
server banners, and DM icons are excluded; their keys cannot be inferred from
the erased user's ownership row. Tier-1 uploads serialize on the users row
with erasure, but an already-started remote PUT can still complete after its
transaction rolls back and erasure commits. The permanent tombstone makes that
late byte unservable, and repeated deletion eventually removes it. Profile and
friend-code avatar admission uses one fail-closed query immediately before
storage: it accepts only a live Tier-1 `media_files` row and always requires no
matching tombstone. Legacy profile objects are restored only by a drained,
attested newline manifest of exact `avatars/<uuid>` and `banners/<uuid>` keys
passed to `migrate-media --manifest <file>`; the tool stats storage, locks and
rechecks the exact canonical URL and no tombstone, then inserts real metadata.
A URL and object alone are not authority. Future user-profile migrations must
commit metadata and URL atomically. Profile
media stranded by an erasure predating 000117 remains operator-recovery
residue; it is not silently treated as a current durable obligation. See
[ADR-0038](adr/0038-attachment-storage-placement-and-delivery.md).

Migration 000119's transient profile-clear rail is historical. Migration 000120 transfers its
evidence into permanent deletion obligations, adds canonical `media_files.profile_slot`, and
creates durable pre-PUT intents. Profile writes use immutable UUID-suffixed physical keys under
the matching `avatars/<userID>/` or `banners/<userID>/` prefix; stable canonical URLs resolve
through the live slot row. Publication, replacement, clear, intent expiry, and account erasure
serialize under the users-row lock. Migrations 000121–000122 validate the forward key shape and
000123–000124 validate the reverse non-NULL owner/prefix/slot backlink, and 000125–000126 explicitly
reject NULL-slot profile-shaped writes, preventing mixed-version bypasses. Intent expiry and
ambiguous terminalization retain a permanent tombstone; confirmed deletion may retire only a
provably published generation, so
an ambiguous delete cannot remove a replacement and a late PUT cannot create a reusable-key
orphan. A per-user ambiguity-debt cap counts active intents and all generated-key deletion
obligations, including published tombstones retained during storage-delete outages, and fails
closed at capacity. Successful deletes may retire only provably published obligations.

### Runtime Client Configuration

The desktop client discovers its runtime config — it is **not** hardcoded. `clientConfigService.ts` polls the public (pre-auth) `GET /api/v1/client/config` (`internal/clientconfig`) every ~5 minutes for: `minVersion` (a client-gate enforced regardless of auth state), server-toggled `featureFlags` (currently `gifsEnabled` only — the inert `voice`/`video`/`e2ee` members were removed under #1649), the **media-plane URL**, **TURN** host/realm, the `spaUrl`, and `spaIpcContract`. This is how the media-plane and TURN endpoints reach the client. The `gifsEnabled` flag mirrors the server-side `KLIPY_API_KEY` gate.

## Deployment Models

### Nightwatch application integration

Concord Voice's control plane and media plane emit only closed
`security-event.v1` records to separate host streams. Generic stdout, request,
error, message-content, and activity logs do not cross this boundary. The
production Compose override mounts only each service's own pre-created stream;
the host provisioner owns the directories, modes, writer group, and collector
identity check. A compromised producer can still forge, truncate, or flood its
own stream, so this boundary is isolation and pathname protection rather than a
tamper-proof transport.

The host adapter consumes a reviewed, commit-pinned Nightwatch release through
a stable installed interface. The dedicated Nightwatch repository owns
normalization, Wazuh and provider configuration, recovery, response, and
commissioning; its production runbook is the operational source of truth. This
Alpha integration neither commissions Nightwatch nor changes live OVH,
Cloudflare, Infisical, R2, or Wazuh resources.

The closed event and action boundary is intentionally suitable for future SOAR
or AI consumers without changing application emitters. Any automated mutation
remains a Nightwatch-side decision and must preserve its independent approval
and exact-target controls. See [ADR-0041](adr/0041-nightwatch-security-operations.md).

### SaaS (Cloud-Hosted)

Production runs the Docker Compose stack on a VM behind the Cloudflare proxy (`api.concordvoice.chat`). Cloudflare Pages serves the SPA bundle separately (`spa.concordvoice.chat`).

Managed hosts use the reviewed policy source at
`infrastructure/docker/iptables/docker-user-rules.sh` for Docker-forwarded IPv4
traffic. It owns two child chains and one `DOCKER-USER` jump, preserves unrelated
host rules, and installs a systemd replay unit ordered after Docker. A root-owned
systemd pre-start drop-in runs a copy of that same reviewed asset to guard IPv4
forwarding before Docker starts; the post-start replay verifies the owned filter
policy before removing that temporary guard. An unresolved transaction or unsafe
replay state prevents Docker startup and requires operator recovery. This guard
does not filter host input or IPv6. UFW and provider firewalls remain separate
controls.

```text
Desktop client
   │
   ├── SPA bundle ───────────► Cloudflare Pages (spa.concordvoice.chat)
   │
   └── API / WebSocket ──────► Cloudflare proxy ──► VM
                                                     ├── control-plane :8080
                                                     ├── media-plane   :3000 (WebRTC UDP direct)
                                                     ├── PostgreSQL 16
                                                     ├── Redis 8
                                                     ├── NATS 2.x
                                                     ├── MinIO (object storage)
                                                     ├── ops-agent (aggregate host/container metrics)
                                                     └── coturn (STUN/TURN, TLS)
```

The Cloudflare proxy in front of `api.concordvoice.chat` is load-bearing for the updates cache and rate limiting. It must stay proxied, not DNS-only. The 4-Dockerfile production-active stack is postgres (`infrastructure/docker/postgres/Dockerfile`), control-plane, media-plane, and the isolated ops-agent. Build it via `docker compose -f docker-compose.yml -f docker-compose.production.yml --profile services build`.

Managed HSTS configuration follows one deploy-time path. The canonical managed-host environment file supplies `HSTS_HEADER_VALUE`. `concord-ctl.sh nginx-reload` decodes that value as data. It applies the same grammar and the same `max-age=63072000; includeSubDomains; preload` empty-value default as the control-plane. It then atomically writes the fixed deploy-tree `.rendered/concordvoice.conf` artifact.

Managed nginx hides the upstream Go STS field and emits that policy once at the public API edge. Three location-scoped emitters preserve it where local `add_header` directives suppress server inheritance. Fixed sudoers commands stage inactive main and admin candidates, preserve the exact prior inodes, and atomically swap them.

Syntax, reload or start, and an active one-field HTTPS probe must all pass. Otherwise the controller restores and reloads both prior files. A failed restore preserves every surviving backup artifact, and a later invocation refuses to mutate while either backup remains.

The sudoers policy itself updates through a root-validated, root-compared dotfile candidate and an atomic rename. The legacy direct overwrite exists only in already-installed old policies, for one transition. This public-edge ownership avoids HSTS divergence when a later Docker rebuild fails. The six other security headers remain Go-owned, and media and TURN retain independent policies.

### Control-plane blue-green deploys

The deploy controller (`infrastructure/deploy/concord-ctl.sh`) has an optional rail that rebuilds the control plane without 502s. It starts a second control-plane instance beside the running one, moves nginx to it, and then moves nginx back. The rail ships **default-off**. With it off, `rebuild`, `nginx-reload` and `wait-healthy` behave exactly as before. Design: `docs/superpowers/specs/2026-11-11-253-control-plane-blue-green-design.md`.

**Do not turn the rail on before Concord-Voice/Desktop#68 and Concord-Voice/Desktop#64 are released.** Each overlapped deploy drops connected clients twice, and they reconnect each time. Without the client's reconnect refetch (Concord-Voice/Desktop#68) and its session-drain handling (Concord-Voice/Desktop#64), users can see stale state after a deploy.

**A third gate is the overlap itself.** From green's boot until home is ready again, two control-plane processes run against the same database, Redis and NATS. `validateControlPlaneReplicaCount` cannot stop this: it reads configuration, and both colours read the same `CONTROL_PLANE_REPLICA_COUNT=1`. The backend assumes one process in at least three places:

- the voice lifecycle subscription has no queue group, so both colours apply every event, and the receipt-time clamp argument in `.claude/rules/domains/backend.md` assumes one;
- the presence-audience revocation fence is process-local, so neither colour sees the other's in-flight revocations;
- Activity History has a single writer.

The rail refuses to start when `ACTIVITY_HISTORY_CLUSTER_ENABLED=true` (`rail-refused-activity-history-cluster`, exit 2). The voice and revocation-fence windows remain. The overlap analysis ([`2026-11-14-253-control-plane-overlap-analysis.md`](superpowers/specs/2026-11-14-253-control-plane-overlap-analysis.md)) inventories every process-local assumption and gives a decision for each. One finding blocks activation until Self-Hosted#281 merges: every admitted Server Voice join during the overlap is force-disconnected. Three decisions are left to the repo admin. Record them on Self-Hosted#253 before turning the rail on.

**Before turning it on, verify on the target host.** The hermetic tests stub Docker, nginx and the nested reload, so these paths have not run end to end anywhere yet:

1. A full nested flip: `rebuild control-plane` with the rail on must reach the internal `nginx-reload --control-plane-upstream 8081`, pass identity admission, render, `nginx -t`, reload and the `/nginx-health` probe, see a new nginx worker generation (the master PID comes from systemd), and then do the same for 8080.
2. Green's start and removal in the host's egress mode, when that mode is not `direct`.
3. A deploy with a pending migration, to confirm it takes the stop-first path.
4. Background jobs and event subscribers during the overlap: two control planes run from green's boot until home is ready again, which is longer than the 45-second nginx split.

Every failure in step 1 fails safe (home keeps serving), but a rail that never completes a cutover would otherwise go unnoticed.

**Where it applies.** The switch is honoured only when the controller selects the managed production or staging Compose stack. Every other selection forces it off without a message. **It never applies to `concord-selfhost` installs**: self-host mode always runs the single control plane. It is also not reached under managed Redis, where an ordinary `rebuild` exits before the cutover step.

#### Colours

The two instances are called colours.

| Colour | What it is | Host port |
|---|---|---|
| Home (blue) | The Compose service `control-plane`, container `concordvoice-control-plane`. Always the steady-state server. | `127.0.0.1:8080` |
| Green | A transient `docker compose run` one-off container of the same `control-plane` service, named `concordvoice-control-plane-green`. It exists only during a cutover. | `127.0.0.1:8081` |

The colour model is a round trip. Home is never renamed, and green never becomes the long-lived server. Because green is a one-off of the same service, it inherits every Compose layer of `control-plane`, including hardening, volumes, environment, healthcheck and the 45-second stop grace, and any layer a deployment adds. Nothing has to be mirrored onto green. Green starts with `MIGRATIONS_MODE=verify` and `OPS_METRICS_ENABLED=false`. In verify mode the control plane also leaves the ops-metrics reader role alone: it does not reconcile it at boot, open it, or disable it on exit. That role is shared with home, and disabling its login ends home's reader sessions. Green's admin metrics routes answer unavailable. Home's configuration is never changed.

Green's restart policy is `no`. If green dies while it is the only serving colour, Docker does not restart it, and nginx returns errors until the next `rebuild control-plane`, which recovers.

#### Switch

Set `CONTROL_PLANE_DEPLOY_PROFILE` in the deploy env file (`deploy.env.local` in the deploy directory), as for `MEDIA_DEPLOY_PROFILE`. Like that switch, it can also come from the caller's environment: an exported `CONTROL_PLANE_DEPLOY_PROFILE` applies when the env files do not set it.

| Value | Effect |
|---|---|
| `control-plane-single` (default) | Rail off. Today's stop-first rebuild. |
| `control-plane-bluegreen` | Rail on, on a managed production or staging selection only. |

On a managed production or staging selection, the controller exits 2 before doing anything, for every verb, when the value is invalid. Every other selection, including West staging, forces the rail off and never reads the value. With `control-plane-bluegreen` it also exits 2 when combined with `MEDIA_DEPLOY_PROFILE=media-bluegreen` or with `ACTIVITY_HISTORY_CLUSTER_ENABLED=true` in either `deploy.env.local` or the root `.env`, on a host without `/usr/bin/flock`, or on a host without the `/var/lib/concord` deploy state directory.

#### The cutover

The cutover runs inside `rebuild` when the rail is on and the rebuild scope is exactly `control-plane`, after the image build. It holds the deploy transaction lock throughout.

1. **Migration gate.** The controller runs `migrations status` (see [development.md](development.md#database-migrations)) in a fresh container of the built image. It overlaps only on exit 0 with stdout `current <n>`. A pending migration (exit 3, logged as "reports the schema not current"), any other answer, or an image too old to have the subcommand ("could not report the migration status") takes the stop-first drained path instead, with the brief downtime that path has always had. Green also refuses to start unless the schema is current, so a colour started beside a serving colour never migrates.
2. **Marker.** It writes the cutover marker, an empty regular file at `.control-plane-cutover.local` in the deploy directory. The marker exists only while a cutover is in flight. It then removes any leftover green from an earlier run.
3. **Port check.** If something already listens on `127.0.0.1:8081` (for example the `tools` profile), the marker is cleared and the drained path runs instead.
4. **Start green** and wait for its `/readyz`. If green fails here, home is still serving and no user was moved. Before green is removed on a failure, its last 200 log lines and its container state are saved to a mode-0600 file `.control-plane-green-<UTC time>.log` in the deploy directory; the path is printed.
5. **Flip to green.** It re-renders the live vhost's `upstream control_plane` block to `127.0.0.1:8081`, runs `nginx -t` and reloads. It waits up to 15 seconds for nginx to run a new worker generation, which shows the master loaded the new config and told the old workers to stop accepting connections. Then it stops home at once. If the flip fails at any point, home is still running, so nginx is moved back to 8080 before green is removed.
6. **Start home** with the new image once the status check still reads current, and wait for its `/readyz` on 8080.
7. **Flip back** to 8080 the same way, stop and remove green at once, and clear the marker.

HUP, INT, TERM and PIPE are ignored by the controller between each reload and the stop that follows it. Child processes such as `docker` set their own signal handling, so this narrows the window rather than closing it; a SIGKILL is a documented limit (below).

Each flip overlaps the two colours from the successful reload until the old colour exits: at most the 45-second stop grace. With the rail on, an operator `nginx-reload` (for a certificate or HSTS change) renders whichever port is live, so it keeps the active colour. `wait-healthy` probes the live colour.

#### Telling which colour is active

1. Read the `server` line inside the `upstream control_plane` block of the live vhost, `/etc/nginx/sites-available/concordvoice`. `127.0.0.1:8080` is home; `127.0.0.1:8081` is green. A missing vhost counts as 8080.
2. Check for the marker file. Present means a cutover is in flight or was interrupted.
3. Check whether a `concordvoice-control-plane-green` container exists (`docker ps -a --filter name=concordvoice-control-plane-green`).

In the steady state the vhost reads 8080, there is no marker and there is no green container.

#### Recovery and forcing back

To force the control plane back to home, rerun `rebuild control-plane` with the rail still on. Before its first-activation guard, every `rebuild` with the rail on checks for a leftover green with no marker while the vhost reads 8080, and removes it (a failed listing is `recovery-ambiguous`). It then runs a recovery pre-step whenever the marker exists or the live vhost reads 8081:

| Live port | Recovery |
|---|---|
| 8080 | Remove green, clear the marker, continue. The rebuild may then run a fresh cutover. |
| 8081, green not running | Nothing is serving on 8081. Flip nginx to 8080, clear the marker, and continue with the rebuild as requested. When the scope does not include `control-plane` and home is not running, nothing would serve afterwards, so it refuses with `cutover-incomplete` and changes nothing. |
| 8081, green running, green not ready | Green answers nothing. If home answers `/readyz` on 8080, flip nginx to 8080, remove green, clear the marker and continue. Otherwise as below. |
| 8081, green running | Green is serving. Needs the scope to be exactly `control-plane`, else `cutover-incomplete` and nothing is changed. Write the marker if it is missing, stop home if it is running, and continue. At the cutover step, either finish the move back to home with the newly built image, or take the drained path and flip to 8080 at the end. |
| Unreadable (marker present), marker not a regular file, or `docker ps` failed | `recovery-ambiguous`. Nothing is changed. |

If a later step of that same `rebuild` fails while the recovered cutover is still in place (the image build, the NATS reconcile, the first-activation guard), the controller prints `cutover-incomplete` with what is serving before it exits.

The resume runs after the image build, so a bad image left by an interrupted run cannot block the rebuild that fixes it.

While a marker exists, the controller restricts the other locked verbs:

- **Rail on:** only `rebuild`, `nginx-reload`, `stop` and `sudoers-sync` run. Every other locked verb refuses with `cutover-incomplete`. `stop` removes green first and keeps the marker; if green cannot be removed it exits 1 before stopping anything else.
- **Rail off:** every locked verb except `sudoers-sync` refuses with `rail-off-with-cutover-marker`. Turn the rail back on and rerun `rebuild control-plane` to finish recovery before turning it off.

If a `rebuild control-plane` does not converge, stop everything and rebuild. This causes downtime.

1. Run `concord-ctl.sh stop`. This removes green and keeps the marker.
2. Run `concord-ctl.sh rebuild control-plane`. Recovery sees that green is gone, flips nginx to 8080 and clears the marker.

Manual reset, for `recovery-ambiguous` or `live-upstream-unparseable`. The controller cannot read the live vhost, so it will not guess which colour is serving. This also causes downtime.

1. Remove green: `docker rm -f concordvoice-control-plane-green`.
2. Delete the marker file `.control-plane-cutover.local` in the deploy directory.
3. Set `CONTROL_PLANE_DEPLOY_PROFILE=control-plane-single` in the deploy env file.
4. Run `concord-ctl.sh nginx-reload`. With the rail off it renders the shipped vhost, which points at 8080.
5. Run `concord-ctl.sh rebuild control-plane`. This is the stop-first path.
6. Set `CONTROL_PLANE_DEPLOY_PROFILE=control-plane-bluegreen` again when you are ready.

A SIGKILL that lands between a flip and the stop that follows it leaves both colours serving until the next `rebuild control-plane`. This is a documented limit, not a bug.

#### Named errors

Rail errors are prefixed `control-plane-bluegreen:` on stderr. The first ten exit 1; the mode refusals exit 2. For the three `standby-*` errors, if green cannot be removed the marker is kept and the message says so; rerun `rebuild control-plane`.

| Error | What is serving afterwards | What to do |
|---|---|---|
| `standby-image-mismatch` | Home. Green was removed and the marker cleared. | Green was not running the image just built. Check the build, then rerun `rebuild control-plane`. |
| `standby-inspect-failed` | Home. Green was removed and the marker cleared. | `docker compose ps` or `docker inspect` failed, so green's identity or image could not be checked. Check the Docker daemon, then rerun. |
| `standby-not-ready` | Home. Green was removed and the marker cleared. No flip happened. Also printed, after `invalid standby container identity`, when `compose run` did not return a container ID. | The new image did not start or did not pass `/readyz`. Read the saved green log, fix the image, then rerun. |
| `flip-failed` | On the first flip: the controller moved nginx back to 8080, so home serves, and green was removed and the marker cleared. If that move back also failed, nginx may be routing to green; green and the marker are kept. On the flip back, or on recovery's flip to 8080: green (or nothing, if recovery found green gone), with the marker kept. A nested flip that applied its config but could not restore the previous one exits 3. | Check `nginx -t` output, then rerun `rebuild control-plane`. |
| `old-colour-stop-failed` | The new colour, and possibly the old one too. The marker is kept. | Rerun `rebuild control-plane`. |
| `home-not-ready` | Green. Home did not pass `/readyz` on 8080, or the schema no longer read current. The marker is kept. | Fix the cause, then rerun `rebuild control-plane`. |
| `cutover-incomplete` | Unchanged. A marker exists, or the vhost reads 8081 while green runs, and this verb or scope cannot recover it. Also printed when the marker file cannot be written or removed, when out-of-scope recovery finds home down, and when a later step fails while a recovered cutover is in place. | Run `rebuild control-plane`. If the marker file is the cause, fix the deploy directory's permissions first. |
| `recovery-ambiguous` | Unchanged. A marker exists and the live vhost's upstream block cannot be read, the marker is not a regular file, or `docker ps` failed. | For a marker that is not a regular file, remove it and rerun. Otherwise follow the manual reset above. |
| `live-upstream-unparseable` | Unchanged. `nginx-reload` or `wait-healthy` could not read the live port. | Follow the manual reset above. |
| `rail-off-with-cutover-marker` | Unchanged. The rail is off but a cutover marker exists. | Turn the rail back on and run `rebuild control-plane`. |
| `rail-refused-media-bluegreen` (exit 2) | Unchanged. | Use only one of the two blue-green rails. |
| `rail-refused-activity-history-cluster` (exit 2) | Unchanged. | Activity History cluster mode cannot overlap two control planes. Turn the rail off. |
| `rail-refused-no-flock` (exit 2) | Unchanged. | Install `flock`, or turn the rail off. |
| `rail-refused-no-state-dir` (exit 2) | Unchanged. | Provision the `/var/lib/concord` deploy state directory, or turn the rail off. |
| `invalid control-plane deployment profile` (exit 2) | Unchanged. Only on a managed production or staging selection, and for every verb. | Set `CONTROL_PLANE_DEPLOY_PROFILE` (in the env file or the caller's environment) to one of the two values above. |

#### Known limits

- Every overlapped deploy causes two reconnect waves.
- A deploy that carries a pending migration takes the stop-first drained path, with the same brief downtime as before.
- A SIGKILL between a flip and its stop leaves both colours serving until the next `rebuild`.
- During an overlap, the media plane's calls to `control-plane:8080` can reach either colour. Green joins the `control-plane` network alias when it starts, so internal callers can reach it before its `/readyz` gate passes, not only after the flip. Calls that reach a colour that is starting or stopping are refused, and voice authorization fails closed.
- Two control planes run at once for the whole overlap; see the third gate above.

The environment variables are listed in [development.md](development.md#environment-variables-reference): `MIGRATIONS_MODE` under Control Plane, `CONTROL_PLANE_DEPLOY_PROFILE` under Deploy Controller (managed hosts).

### Self-Hosted (Docker Compose)

The self-hosted CLI runs the selected stack on a single server using repo-root `.env` and its persisted `SELFHOST_STORAGE_MODE=bundled|byo-s3`. The ordered files are `docker-compose.yml` → `docker-compose.production.yml` → `docker-compose.selfhost.yml`; BYO appends `docker-compose.byo-s3.yml` fourth, after the port overlay, and leaves bundled MinIO inactive. The installer supports fresh bundled or BYO installations only, with no existing-object migration or automatic bundled fallback. See the quickstart's [storage selection](runbooks/selfhost-quickstart.md#object-storage-bundled-or-byo-s3) and [updating procedure](runbooks/selfhost-quickstart.md#updating) for the persisted-mode and lifecycle contract. Production-required variables use fail-loud `${VAR:?msg}` interpolation; when `TRUSTED_PROXIES` is unset, Compose inherits `TRUSTED_PROXY_CIDRS`. The self-host lifecycle persists both exact values, and both services reject broad proxy trust at startup.

For proxy provenance, the installer writes only placeholders for `TRUSTED_PROXY_CIDRS` and `TRUSTED_PROXIES`. Under the deploy lock, `concord-selfhost up` measures the selected services-bridge gateway, persists its exact canonical IPv4 `/32` or IPv6 `/128` route for both services, and refuses an ambiguous or changed topology. IPv4-mapped IPv6 trust entries are rejected. Both application services set `gw_priority: 1` for that bridge, which requires Compose 2.33.1 or newer. `restart` proceeds only when the existing running topology matches the measured trust. See the quickstart's [trusted proxy gateway provenance](runbooks/selfhost-quickstart.md#trusted-proxy-gateway-provenance) for the operator procedure.

For Cloudflare-proxied API/apex and managed admin traffic, nginx restores `CF-Connecting-IP` only
in explicit `cloudflare-aop` mode after it verifies a deployment-specific
Authenticated Origin Pull client certificate against a fixed root-owned public
CA bundle. The admin vhost also binds TLS SNI to its configured server name. The self-host `direct` default and the direct media vhost do not
restore that header. The managed nginx renderer requires the same provenance
fragment and fails closed when its CA prerequisite is absent or unsafe. Source
merge does not configure Cloudflare or prove that the custom certificate,
Worker/Transform-Rule inventory, direct-origin TLS rejection, or separate
client limiter buckets are live.

The direct self-host nginx installer domain-renders the committed strong HSTS default for nginx-generated/scoped responses. A self-host `HSTS_HEADER_VALUE` override affects Go-proxied responses. To change the scoped nginx responses, customize nginx explicitly rather than using the managed renderer.

**Requirements:** basic single-host build-from-source installation needs at least 2 vCPU, 2 GiB RAM and 10 GiB free disk, plus capacity for cold builds and the intended workload. Use the quickstart's [current software and network requirements](runbooks/selfhost-quickstart.md#requirements) and [external exposure checks](runbooks/selfhost-quickstart.md#verify-your-exposure). The `coturn` service runs STUN and TURN with TLS. The selected certificate provisioning mode delivers its certificate; Let's Encrypt uses the renewal copy hook.

The `tools` compose profile gates the dev and test services (`pgadmin`, `redis-commander`).

## Security Architecture

### Authentication & Authorization

Pre-auth source budgets normalize plain and mapped IPv4 to a `/32` identity and
native IPv6 to its `/64` prefix. This is downstream of the trusted-proxy
derivation: aggregation does not make a forwarded header trustworthy. Nginx
uses the same binary source key for request and connection limits; the control
plane and media plane use it for Redis and handshake counters. Missing or
malformed control-plane addresses share an `unattributed` bucket. Public auth
admission and failure recording fail closed with the fixed 503 plus
a jittered `Retry-After` of 2 to 4 seconds when Redis cannot count; production media configuration fails
startup if its trusted-proxy source is unusable.

- Email + password with **Argon2id** hashing (t=3, m=64MB, p=4). Username validation applies profanity and leetspeak filtering. Login authenticates by **email**.
- **JWT access tokens** (15-minute TTL) + **refresh tokens** (30-day rolling) in HttpOnly cookies (`internal/auth/`).
- **Refresh-token revocation ordering:** standalone bulk sweeps call `auth.RevokeAllRefreshTokens`, which locks the user row `FOR NO KEY UPDATE` in the revocation transaction. Destructive flows that already hold that lock retain their own atomic sweeps. Session mints take the same lock, so a sweep and mint have a total order. For “revoke all other sessions,” the helper locks an active bearer refresh row, falls back to the active refresh-cookie row, and fails without revoking if neither is active. When it preserves a bearer row, the sweep revokes a different refresh-cookie row.
- **Token-theft recovery:** theft detection records a pending PostgreSQL sweep and a Redis deny marker/fallback while holding the user-row lock. The fallback write waits for a local AOF fsync on the same Redis connection before it counts as durable. Cleanup removes a legacy fallback and waits for a local AOF fsync before retiring the SQL row. A sweep records the exact v2 Redis fallback it superseded, so cleanup retires an older fallback while preserving one published after the sweep began. Refresh rotation rechecks pending state under that lock; refresh, HTTP bearer, and control WebSocket admission deny a pending user. WebSocket admission reads a durable theft generation before authentication and compares it after hub registration, closing sockets if a sweep completed and cleared its temporary deny state during registration. The detecting process also denies admission in memory until a store accepts the event; that temporary hold is local to one replica, so simultaneous failure of both persistent stores still needs cluster-wide admission control during recovery. A failed sweep returns 503 without claiming termination. Startup and periodic recovery replay pending database rows and Redis fallbacks. The shared production Redis uses `noeviction` so memory pressure cannot silently discard a JWT blacklist entry or theft marker.
- **WebSocket auth:** single-use ticket (30s TTL, consumed on first use) is preferred. When `REQUIRE_CLIENT_ATTESTATION` is enabled, the JWT compatibility fallback validates the same attestation proof as authenticated HTTP after JWT verification, using the verified user context and the supplied session header. Missing or invalid proof returns 403 and an unavailable attestation registry returns 503. Ticket redemption does not repeat that check.
- **MFA (implemented):** TOTP, WebAuthn, backup codes, recovery key, trusted devices, and social recovery circles (`internal/mfa/`). Recovery Circle *recovery* is temporarily paused (#3676): the five public social-recovery operations (share retrieval, request creation, polling, invitation listing and response submission) return `503` `recovery_circle_paused` after their existing auth/version/attestation gates, while owner circle configuration (GET/PUT/DELETE) and stored circle data are retained. [Trusted-device recovery v2](#trusted-device-recovery-v2) requires explicit fingerprint comparison on both devices and retains the original RSA account identity; hosted rollout remains unverified.
- **Backup-code claims:** A claim atomically marks only the matched unused code, provided the factor remains enabled and confirmed and the matched hash set has not been replaced. A lost claim or persistence failure never authenticates; a caller-owned transaction rolls the claim back with its protected action.
- **Backup-code storage:** `user_mfa_totp.backup_codes_hash` holds one versioned string per code (`internal/backuphash`). New codes are written as `v2$argon2id$v=19$m=19456,t=2,p=1$<salt>$<digest>`, with a fresh 16-byte random salt per code and a 32-byte digest. Migration 000207 rewrote each legacy bare SHA-256 digest to `v1$` plus the same digest, keeping array order and used flags. The reader accepts exactly three forms: bare lowercase 64-hex SHA-256, `v1$` plus that digest, and the exact v2 tuple. Bare reads remain so a row written by an older replica during the rollout still verifies. Verification and both status readers validate every stored hash before reporting a code as usable, so a different parameter string is refused before any Argon2id runs and malformed storage fails closed. The writer derives with the same tuple the reader checks, so a wrong code costs one 19 MiB, two-pass Argon2id computation per unused v2 code, run one at a time, at most eight per attempt; the backup-code attempt budget bounds attempts per account. Every Argon2id derivation, writer and verifier alike, takes one of `backuphash.MaxConcurrentDerivations` (4) process-wide slots, so concurrent setup, regenerate and verify requests hold at most about 76 MiB of Argon2id memory together. A verification derives all of a row's unused v2 digests under one slot before it compares any (`backuphash.DeriveEachV2`), and only an 8-character code reaches it, which no 6-digit TOTP code matches. A caller waits for a slot until its request context ends, or for at most 5 seconds, then gets `backuphash.ErrBusy` without deriving, so a busy answer means no code was judged. Every route answers it with 503, `Retry-After: 1` and `"verification_busy": true` (`stepup.BusyError`), and refunds every attempt the request charged (`stepup.RefundIfBusy`): the shared step-up budget, a route's own budget, and sign-in's `mfa_verify_attempts` counter. The refund runs after the request's transaction has ended, never under its locks, and only to the window it was charged in: each charge carries the ID that `stepup.ChargeKey` stores in `<counter>:window` when the counter starts, and a refund whose ID no longer matches does nothing. A request that waits out its window therefore cannot take back a charge from the next one. A wrong code keeps its charge, and lockout and audit behave as before, so filling the slots cannot make a victim's correct codes spend their attempts. Rollout: deploy a release that reads bare, v1 and v2 to every serving replica and prove no older reader remains before 000207 runs and the v2 writer starts; Hosted blue-green pools must both satisfy that gate. A self-hosted one-shot upgrade must stop every older process first. Rolling the application back to that reading release needs no down migration. The 000207 down refuses once any element is neither bare nor v1, such as a generated v2 code.
- **Account recovery authority:** email proof is single-use. An actually enrolled recovery-reserved TOTP or WebAuthn factor must complete a separate challenge before final `recovery_v3` authority or wrapped recovery keys are returned. That authority names the credential epoch it was issued against and lives 15 minutes; every consumer compares the epoch under the users lock, so a credential change revokes it, and the device-request routes also refuse a token a reset already spent; backup codes prove the TOTP family. Final issuance rechecks the verified factor and reads wrapped keys under a user-row lock. Reset, device, and social consumers recheck signed factor provenance against current policy inside their protected SQL transaction, serialized with policy and enrollment writers on the same row. Unsupported policy fails closed; unavailable policy returns 503 without spending final authority or counting an authentication failure. The renderer retains the issuing auth/server lifecycle throughout the ceremony and discards stale recovery state.
- **SSO (implemented):** OAuth 2.0 / OIDC for Google and Apple (`internal/oauth/`; auth-side integration in `internal/auth/oauth_adapter.go`). Provider-assertion `Callback` and new-user `CompleteRegistration` session mints are unbound because they have no earlier password authorization. Their `IssueAccessAndRefresh` transaction holds the users row `FOR NO KEY UPDATE` while it reads the durable credential epoch and inserts the refresh row. Password-authorized account linking carries the verified epoch into `IssueAccessAndRefreshBound`, which checks it under the user lock and atomically inserts the identity and session; an enrolled MFA factor must also complete a signed `sso_link` challenge before that write. An intervening credential reset or factor change refuses the link. OAuth state is one-use and bound to the Desktop main process's 32-byte client value. The six public cookie-issuing routes enforce login CSRF checks; provider JWKS refresh is bounded and replaces withdrawn keys. Server enforcement waits for an observed shipped Desktop IPC contract 34 build.
- **RBAC:** `internal/rbac/` resolves effective permissions from `server_members` / `member_roles` joined to `roles` (a `permissions` BIGINT bitfield, `BIT_OR`-aggregated) plus channel/category overrides (`channel_permission_overrides` / `category_permission_overrides`), enforced by `RequireMembership` / `RequirePermission` middleware, cached in Redis, and audited to `audit_log`. The affected permission-resolution, hierarchy, and channel-key revocation paths canonicalize request UUIDs before cache keys, SQL, or map membership, so alternate spellings cannot change those decisions or reappear in emitted identities.
- **Rate limiting:** Redis-based, per-IP (an IPv4 address or a native IPv6 /64) and per-user (`internal/middleware/`).
- **Client attestation:** server- and client-side. The client (`src/main/attestationService.ts` + `attestationSignals.ts`) collects device/build signals, POSTs them to get a short-lived `attestation_token` (cached until expiry), and presents it to gated routes. Failures surface via `attestationFailureStore`. The server (`internal/attestation/`) verifies tokens and gates authenticated routes when enabled (fail-closed on Redis error). Release provenance is recorded in `release_spas` / `release_binaries` (migration 000066).

### Trusted-Device Recovery v2

The requester captures recovery-token account/JTI context and the selected API
origin. The responder uses its local signed-in account and origin. Both derive a
128-bit fingerprint from non-exportable P-384 ECDH using HKDF-SHA256, displayed as
eight groups of four uppercase hexadecimal characters. The canonical transcript
binds the account UUID hash, origin, request UUID, expiry, both role nonces,
recovery-JTI hash and explicitly labelled public keys. Separate HKDF labels derive
the AES-256-GCM transport key and fingerprint; transcript SHA-256 is both HKDF
salt and AES-GCM AAD. The envelope is `02 || 12-byte IV || ciphertext/tag` with a
128-bit tag and no legacy fallback. Exact bytes and labels are in the
[protocol guide](design/trusted-device-recovery.md).

| State transition                 | Required boundary                                                                                                                                    |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pending` → `offered`            | Responder Review publishes ephemeral material only; key, nonce and server-computed transcript digest become immutable                                |
| `offered` → `approved`           | Explicit responder match for the current digest before account-key access/export; approval cannot replace offered context                            |
| `approved` → `complete`          | Explicit requester match before decrypt/import, then recovery-Bearer POST `/api/v1/auth/recovery/device-request/{id}/complete` with the exact digest |
| `pending`/`offered` → `rejected` | Authenticated owner rejection; clear ciphertext                                                                                                      |
| Active state → `expired`         | Deadline reached, including approved requests; clear/withhold ciphertext                                                                             |

```mermaid
stateDiagram-v2
    [*] --> pending
    pending --> offered: ephemeral offer
    offered --> approved: responder confirms match
    approved --> complete: requester confirms and imports
    pending --> rejected
    offered --> rejected
    pending --> expired
    offered --> expired
    approved --> expired
```

Server transactions lock the user before the request, guard responder credential
epochs, check database time after locks and require exactly one CAS row matching
owner, version and immutable context. Completion validates the recovery-purpose
token and user/JTI hash without an access-token epoch guard; it does not consume
the password-reset token. Lifetime is at most 15 minutes and never renewed.
Terminal polls expose metadata only. Polling is non-overlapping every three
seconds with a 60/minute/IP budget and `Retry-After` handling.

Expiry, cancellation, unmount and account/server/E2EE changes clear confirmation
and ephemeral/plaintext state. A responder that loses its local private offer
cannot resume or reoffer; it must reject/restart. Approval acknowledgement means
submission, not confirmed receipt. A lost approval response cannot be positively
reconciled from the responder's pending/offered-only list; absence is not proof
of approval, so show restart guidance without claiming success. Recovery-key,
Recovery Circle and explicitly consented destructive-reset behavior remain
unchanged.

Migration 000163 drains only ephemeral `recovery_requests`; accounts, trusted
devices, social-recovery records and account keys remain intact. Down refuses
live `pending`/`offered`/`approved` v2 rows and restores the empty prior schema.
Rollback must retain v1 refusal and never restore the vulnerable approval binary.
The server accepts v2 only unconditionally. Stage schema/control plane before the
desktop rollout; older clients must update/restart and begin fresh requests.
Hosted build/schema identity, successful v2 recovery and deployed legacy refusal
remain **UNVERIFIED** in the [release evidence record](security/reviews/2026-10-04-trusted-device-recovery-v2-rci.md).

### Transport & Media Security

- **Signaling:** TLS 1.2+/1.3 (HTTP/WebSocket) — the nginx/Cloudflare termination layer permits TLS 1.2 minimum, TLS 1.3 preferred.
- **Media (two layers):** DTLS-SRTP at the WebRTC transport layer, which is structurally mandatory in the media plane with no plaintext RTP path. A second layer adds application-layer **E2EE frame encryption** above the SFU (see [Media E2EE](#media-e2ee-frame-encryption)). The SFU sees neither plaintext media nor frame keys.
- **TURN:** coturn with a TLS listener on port 5349. Credentials are HMAC ephemeral.

### E2EE Key Flow

```mermaid
sequenceDiagram
    participant A as User A (creator)
    participant S as Server (zero-knowledge)
    participant B as User B (new member)

    Note over A,B: Registration — key-pair generation
    A->>A: Generate RSA-4096 key pair
    A->>A: Argon2id(password, salt) → wrapping key (AES-GCM 256)
    A->>A: AES-GCM wrap private key (12-byte random IV)
    A->>S: POST /api/v1/auth/register {..., wrapped_private_key, key_derivation_salt, public_key}

    Note over A,B: Encrypted channel creation
    A->>A: Generate AES-256-GCM channel key (CSK)
    A->>A: RSA-OAEP wrap CSK with own public key
    A->>S: POST /api/v1/channels {wrapped_keys}

    Note over A,B: New member joins
    B->>S: Join server (via invite)
    S->>S: Create pending_key_requests rows
    S-->>A: WS key_needed {server_id, user_id, channel_ids}
    A->>S: GET /api/v1/users/{B}/public-key
    A->>A: Unwrap CSK with own private key, re-wrap with B's public key
    A->>S: POST /api/v1/channels/{id}/keys {user_id: B, wrapped_key}
    S-->>B: WS key_delivered {channel_id}

    Note over A,B: Sending an encrypted message
    A->>A: AES-256-GCM encrypt(CSK, plaintext) → ciphertext
    A->>S: WS message {content: ciphertext}
    S->>S: Persist ciphertext (cannot read it)
    S-->>B: WS message {content: ciphertext}
    B->>B: AES-256-GCM decrypt(CSK, ciphertext) → plaintext
```

> The DM stack raises the same `key_needed` when a peer's first key fetch enrolls a `dm_pending_key_requests` row (`notifyDMKeyNeeded`); a DM has no server, so that push carries no `server_id` and the client schema marks the field optional.

- RSA-OAEP 4096-bit key wrapping, AES-256-GCM message encryption, and Argon2id key derivation. The password-derived wrapping key is an AES-GCM 256 key. AES-GCM wraps the private key, not RFC 3394 AES-KW. `POST /api/v1/auth/register` uploads the registration-time key material (`public_key`, `wrapped_private_key`). `GET /api/v1/users/me/keys` serves only a fresh primary sign-in (`auth_time` within the access-token lifetime; refresh-renewed tokens get 403 `recent_auth_required`), `POST /api/v1/users/me/keys/reveal` serves mid-session password change against the current password (a wrong password is 403 `invalid_current_password`, never 401, feeds the per-IP auth-failure ban, and counts toward the `/auth/login` account lockout, which answers 423 `account_locked`; `POST /users/me/password`, `PATCH /users/me/security` and `PUT /users/me/keys` share the same lockout, as do the password step-ups at `DELETE /sessions/:id`, `POST /sessions/revoke-all`, `PUT /sessions/revocation-mode`, `POST /servers/:id/transfer-ownership`, `POST /ownership/reverse/:token`, `DELETE /dm/conversations/:id/messages`, the purge-fence change on `PATCH /users/me/privacy`, `POST /mfa/totp/disable`, `POST /mfa/backup-codes/regenerate`, `DELETE /mfa/webauthn/credentials/:id` and every MFA-settings route behind the shared settings step-up (answering 423 `account_locked` while locked, even for the correct password, and 500 when Redis cannot count the guess; the session, ownership and backup-code routes, which hold no transaction, use `auth.VerifyPasswordWithLockout`, while the routes that check the password under a users-row lock use `stepup.PasswordAttempt`, which counts the guess before `BeginTx`, and settles it after the transaction ends, recording a wrong one or clearing the count after a correct one, so no lockout round trip runs inside a transaction; like `/auth/login`, every route clears the count once the password matches, even if the MFA code that follows is wrong); each guess is counted in one atomic Redis step before its password is checked, so a burst of concurrent guesses cannot get more than five checks, and a correct guess finishing during a burst does not lift the lock it set), and `PUT /api/v1/users/me/keys` covers key recovery. <!-- pragma: allowlist secret -->
- PostgreSQL stores the public keys. The client wraps private keys locally, and they never leave the client unwrapped.
- Registration accepts one JSON object of at most 64 KiB. It limits decoded RSA public keys to 1 KiB, wrapped private keys to 32 KiB, and key-derivation salts to 64 bytes before hashing the password; existing email and username conflicts are checked before hashing and rechecked when the pending registration is written.
- Encryption is **structural** under E2EE-everywhere (#201): every channel and DM is encrypted by construction. There is no plaintext-or-encrypted toggle and no `is_encrypted` column. Voice/video frames are likewise E2EE (see [Media E2EE](#media-e2ee-frame-encryption)).

### Data Privacy

- **No third-party telemetry or tracing pipeline.** The narrow internal operations-metrics path stores only fixed aggregate scalars under ADR-0030 (see [Logging Discipline](#logging-discipline)).
- **Conditional Cloudflare R2 custody for new SaaS attachments** ([ADR-0038](adr/0038-attachment-storage-placement-and-delivery.md)). Production currently writes new attachments to `legacy`; R2 custody begins only after the explicit operator cutover. The selector, per-object routing, and version-aware client/server plumbing are deployed, but the cutover has not occurred. New attachments are encrypted client-side before upload, so their contents stay unreadable to the storage vendor; R2 will store the encrypted attachment bytes and expose only object count, size, upload timing, and a bucket key whose server-identifying segment is a keyed one-way transform (`HMAC-SHA256` over a secret pepper, truncated) — it hides the underlying server or conversation identifier from the vendor while still preserving grouping, because the transform is deterministic. Downloads stay proxied through the control plane, never a direct vendor URL. This does not newly expose fetches to observation: Cloudflare already observes client IP, `file_id` in cleartext, size, and timing on every attachment download **today**, because `api.concordvoice.chat` is Cloudflare-proxied — the change hides content from the storage vendor, not from Cloudflare.
- No voice-content retention (the SFU forwards and never records, and frames are E2EE end-to-end).
- E2EE-everywhere: the server stores only ciphertext for messages, DMs, and synced user-state blobs (preferences, saved GIFs).
- **GDPR Article 17 erasure** is implemented (`POST /api/v1/privacy/erase-account`, atomic cascade).
- Privacy-first architecture from day one. See [`docs/policies/`](policies/).

## Logging Discipline

Concord has **no third-party telemetry, tracing, or general-purpose metrics stack**. There is no Prometheus, Loki, Grafana, Jaeger, or Sentry. Concord removed Sentry entirely on 2026-04-22, and migration 000060 dropped the `account_deletions.sentry_delete_attempted` column. ADR-0030 adds a narrow internal operations-metrics path limited to fixed aggregate scalars, with no identity or arbitrary-label dimensions. Separately, services emit structured logs to stdout under the logging-discipline rule.

Core logging rules (enforced by lint + AST regression tests, not convention):

- **No key material** — channel/DM/session keys, RSA private keys, JWT/refresh tokens, password hashes never reach any log sink, in any form. Locked in `services/control-plane/internal/auth/` by an AST-walking test (`log_emissions_test.go`).
- **No PII** — error paths redact emails, real-name fields, and IP addresses where avoidable.
- **No `Error.cause` propagation** (Electron main) — never pass a raw `err` object to `console.error` or `console.warn`, because ES2022 `Error.cause` can carry secrets upward. An ESLint `no-restricted-syntax` rule scoped to `client/desktop/src/main/**` enforces this.
- **No raw wire-violation payloads** — WebSocket schema-rejection logs emit only a bounded, deduplicated `issue_codes` list from `scrubZodIssues`, never the envelope `type`, Zod paths or messages, received field values, or rejected envelopes.
- **No unsanitized control characters (CWE-117)** — route user-derived strings through `sanitizeLogValue` (`internal/websocket/logsanitize.go`) before interpolating them into stdlib `log.Printf`.

## Key Directories

```text
Concord/
├── client/desktop/           # Electron + React + TypeScript (the shipping client)
│   ├── src/main/             # Electron main process (IPC, updater trust chain, app:// scheme, tokens)
│   ├── src/preload/          # Secure contextBridge IPC bridge
│   ├── src/renderer/         # React app (stores/, services/, components/, hooks/)
│   ├── src/shared/           # Cross-process types (clientBehavior, spaIpcTypes, spaUrlPattern)
│   └── src/constants/        # Typed constants + build-time generators
├── client/mobile/            # React Native iOS/Android client (pre-alpha; native/ConcordCrypto crypto pod)
├── services/
│   ├── control-plane/        # Go backend (generated internal-package count; migrations/)
│   │   ├── internal/erasureclear/  # Authenticated account-erasure audience batches
│   │   └── internal/roomplacement/ # Redis-backed, opt-in media room ownership
│   └── media-plane/          # Node.js mediasoup WebRTC SFU (src/lib/ RoomManager, mediasoup)
├── infrastructure/
│   ├── deploy/               # deploy-spa.sh, copy-certs.sh, provisioning
│   └── docker/               # postgres, coturn, buildtools base images
├── scripts/                  # Dev scripts, git hooks, count generator, drift lints
└── docs/                     # architecture.md (this file), adr/, api/, policies/, runbooks/
```

## Technology Decisions Summary

| Component      | Technology                                                            | Rationale                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| -------------- | --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Desktop client | Electron 43 + React 19 + TS native 7 / TS 6 API bridge (`tsc6` 6.0.3) | Mature WebRTC, fast iteration, OS keychain access                                                                                                                                                                                                                                                                                                                                                                                             |
| Control plane  | Go + Gin (toolchain in `services/control-plane/go.mod`)               | Fast, concurrent, single-binary deploy                                                                                                                                                                                                                                                                                                                                                                                                        |
| Media plane    | Node.js 26 + mediasoup 3.22                                           | Mature, widely-used WebRTC SFU                                                                                                                                                                                                                                                                                                                                                                                                                |
| Database       | PostgreSQL 16                                                         | Relational + JSONB, mature, declarative partitioning available                                                                                                                                                                                                                                                                                                                                                                                |
| Cache          | Redis 8 (server, node-redis 6.x client)                               | Sessions, presence, RBAC cache, rate limiting, voice room state                                                                                                                                                                                                                                                                                                                                                                               |
| Messaging      | NATS 2.x                                                              | Lightweight inter-service voice events                                                                                                                                                                                                                                                                                                                                                                                                        |
| Object storage | MinIO / S3                                                            | Avatars, banners, attachments (tiered: server-readable vs E2EE; image metadata stripped on both tiers — see Image metadata handling). Backend selected per-process by `STORAGE_BACKEND` (`minio` default) — [ADR-0024](adr/0024-object-storage-minio-s3-seam.md). MinIO's role as the SaaS attachment default is planned to narrow — see Planned / Not Yet Implemented and [ADR-0038](adr/0038-attachment-storage-placement-and-delivery.md). |
| SPA serving    | Cloudflare Pages                                                      | Atomic deploys, decoupled from the control plane (ADR-0015)                                                                                                                                                                                                                                                                                                                                                                                   |
| Auth           | JWT + HttpOnly refresh                                                | Stateless access, revocable refresh                                                                                                                                                                                                                                                                                                                                                                                                           |
| GIF search     | Klipy (privacy proxy)                                                 | Tenant key + SSRF-guarded server-side proxy. No direct client calls                                                                                                                                                                                                                                                                                                                                                                           |

## Planned / Not Yet Implemented

These describe intended future work, **not** current architecture. This section keeps them visible so contributors can tell shipped reality from roadmap.

- **Web client (PWA)** — a browser client sharing renderer code with the desktop app. Not built. The desktop client is the only shipping client. A production SPA build opened in a plain browser (no preload bridge) renders a "get the desktop app" page instead of the app (`DesktopAppRequired.tsx`), since it can neither declare a client version nor attest.
- **Kubernetes / multi-region** — Helm charts, horizontal pod autoscaling, geographic DNS routing, and read-replica fan-out for a multi-region SaaS. Current production is a single-VM Docker Compose deployment.
- **`messages`-table partitioning** — declarative hash-partitioning by `channel_id` is specified but deliberately **not** implemented. Concrete trigger criteria gate it: query p99 > 100ms, any channel > 100k messages, or > 10M rows with observed bloat. Earliest candidate: v1.2.0.
- **Performance SLOs** — Concord publishes no formal latency or capacity targets yet. Measure figures before documenting them. The previous version of this section carried aspirational numbers that nobody ever instrumented.
- **Enterprise SSO** (LDAP, SAML 2.0) and additional disaster-recovery automation are later-release work.
- **Vendor write-default flip for attachments** ([ADR-0038](adr/0038-attachment-storage-placement-and-delivery.md)) — the _mechanism_ shipped; the _cutover_ has not. Per-object placement is live: `media_files.storage_backend` exists (migrations `000114`–`000115`), `reap_attempts` lands in `000116`, `internal/media/backend_store.go` resolves the store per row on the read, delete, and write rails, and the boot-time backend registry is wired. The selector stays `legacy` through a zero-downtime split: PR2A deploys 000116 alone, confirms schema version 116, then creates `idx_media_files_unreaped_retry_rank` concurrently on `((COALESCE(storage_backend, 'legacy')), reap_attempts, deleted_at)` with the existing partial predicate plus `reap_attempts > 0`, verifies it valid, and retains the existing fresh-row index. PR2B then deploys the corrected backend-fair reaper and flat selector-blind required R2 provisioning. The protected registry-backed production R2 probe passed as run 33350980852 on 2026-08-30; a fresh probe remains a final-cutover gate. Retry scheduling partitions by normalized backend, reserves up to 10% of each stride for retries fairly across backend groups ordered by backend rank then `(reap_attempts, deleted_at)`, fills the remainder with fresh rows, and uses retry rows to backfill unused capacity; eligible distinct normalized backend groups must stay below 100. Before cutover, query and monitor that count and stop/investigate before it reaches 100. After deployment and a 2h30m session drain, an authorized operator may flip the selector. R2 credentials remain required on rollback. Profile media (`avatars/`, `banners/`, `server-icons/`, `server-banners/`, `dm-icons/`) remains in the **legacy storage role** regardless of the managed attachment write-default flip, because the server decodes and re-encodes it and therefore holds it as plaintext wherever it lands. Historical per-object `minio`/`legacy` placement names identify that role, not a restriction on its S3-compatible provider. Managed, dev, bundled self-hosted and the #210 air-gapped bundle retain MinIO; a fresh self-hosted installation can instead choose an external S3-compatible whole-instance legacy store through the persisted mode described in the [quickstart](runbooks/selfhost-quickstart.md#object-storage-bundled-or-byo-s3). That provider choice does not change per-object placement or select the managed R2 registry. Delivery stays proxied through the control plane either way — this ADR does not ship presigned-direct.

## Next Steps

- [API Documentation](./api/README.md) — OpenAPI 3.0 spec. Coverage is partial, and full regeneration is tracked separately
- [Development Guide](./development.md) — local setup, running tests
