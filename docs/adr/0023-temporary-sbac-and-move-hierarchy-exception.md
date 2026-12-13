# ADR-0023: Temporary move-granted SBAC permissions & the MOVE_MEMBERS hierarchy exception

**Status:** Accepted
**Date:** 2026-06-15
**Deciders:** @markdrogersjr (security owner)
**Issue:** #487
**Reviewers who should read this:** `rbac-reviewer`, `e2ee-reviewer`, `security-reviewer`

> Number note: originally drafted as ADR-0019; renumbered to 0023 after the #1282 + #1561 ADR-collision renumbers landed on `main` (0019→0022 churn; 0019-0022 became occupied).

---

## Decision 1 — Model temporary grants as columns on `channel_permission_overrides`

### Context
A `MOVE_MEMBERS` holder can drag a user into a voice channel the target cannot see (#487 Scope B). The target needs *just enough* permission to participate (`PermViewVoiceChannels | PermJoinVoice | PermSpeak`) and nothing more, with the grant auto-cleaned on departure including E2EE key rotation. The resolver already applies **user-specific** channel overrides with final authority (`applyChannelOverrides` in `internal/rbac/resolver.go`), so the grant itself needs no resolver change — only a way to mark a row as ephemeral.

### Decision
Add 3 columns to the existing `channel_permission_overrides` table (migration `000067`): `is_temporary BOOLEAN NOT NULL DEFAULT FALSE`, `temporary_reason VARCHAR(32)`, `granted_at TIMESTAMPTZ`. Grant lifetime is **bound to voice presence**, not a wall-clock timer; a nightly sweep over orphaned `is_temporary` rows (`internal/voice/temp_grant_sweep.go`) is the backstop.

### Options Considered
| Option | Complexity | Resolver change | Cleanup | Verdict |
|---|---|---|---|---|
| **A: columns on existing table** | Low | None (user override already final-authority) | reuse cache invalidation; `WHERE is_temporary` partial index | **Chosen** |
| B: new `temporary_grants` table | Med | New join in resolver + visibility CTE | separate invalidation path | Rejected — duplicates a working mechanism |
| C: in-memory grant registry | Med | New runtime layer | lost on restart → ghost access | Rejected — not server-authoritative across restarts |
| D: `expires_at` timer | Low-Med | none | timer + sweep | Partially adopted — presence-bound primary, sweep backstop; no per-grant timer |

### Consequences
- **Easier:** the temp grant is a normal user override → the resolver, cache, and visibility query already handle it; the only new logic is cleanup triggers.
- **Harder:** graceful leave, heartbeat-timeout, moderator revoke, and orphan sweep MUST converge on the shared cleanup helpers in `internal/voice/temp_grants.go`. For Server Voice terminal cleanup, `PrepareCapture` precedes one visibility→lifecycle→channel transaction that deletes the participant and only an eligible `is_temporary=true` override together, computes the successor epoch before purging key material, records the durable `key_revocations` row, and purges the departing user's wrapped channel key and pending key request. A permanent user override serializes on the same lifecycle lock and reuses the Tx-only keyrotation helper: loss of effective `VIEW` commits the permanent row, revocation, and key purges atomically; retained `VIEW` clears temporary metadata without rotation. Ambiguous grant compensation is fenced to the returned tuple `xmin`, not `granted_at`, so a newer refresh or permanent override wins. Failed immediate compensation force-disconnects and the existing five-second reconciliation callback retries past-grace orphan grants. Generic deletion/category-sync operations that would remove a `move_granted` row fail atomically under the visibility lock; category parent/sync-flag and child writes remain one transaction. Only the dedicated revoke or permanent-upsert supersession paths remove those rows. A rollback or other proven no-commit outcome runs neither effect class. A confirmed commit may trigger commit-derived effects; the completion and roster-left call chain shares one detached bounded 10-second context, while presence execution is queued to its independently bounded executor. An ambiguous commit may run only fail-closed invalidation, revalidation, disconnect, and presence-abandon effects, never an unconfirmed epoch or leave announcement. These effects are not durable authorization state.
- **Revisit when:** a second temporary-grant use case appears (e.g. timed mod overrides) — then `expires_at` may be promoted to first-class.
- **Reviewer note:** `rbac-reviewer` — the new override is `allow`-only (`VIEW | CONNECT | SPEAK` per the developer course-correction granting full voice participation), never `deny`, never `SEND_MESSAGES` or management bits; the `is_temporary` guard on DELETE is the integrity-critical line. `e2ee-reviewer` — departure MUST record the per-channel CSK rotation inside the same transaction as participant/override cleanup so the departed user can't decrypt post-visit traffic. Voice join/key access/participant reads and WebSocket subscribe/prune authorization bypass stale permission-cache reads; `key_revocations` is the durable authorization fence and missed push delivery is recovered by a pull. Future at-least-once JetStream delivery belongs to #2635, not a second rail here.

---

## Decision 2 — `POST /move` intentionally bypasses role hierarchy

### Context
All existing voice-mod actions (`ServerMute/Deafen/Kick`) call `authorizeVoiceMod(..., requireHierarchy=true)` → `CheckHierarchy`, blocking a lower-ranked actor from acting on an equal/higher-ranked target or the owner. Issue #487 states the move permission must let a designated organizer (e.g. an events host with `MOVE_MEMBERS` but a low role) move *anyone*, including higher roles and the owner.

### Decision
The move path (`ServerMove` in `internal/voice/handlers.go`) calls the authorization with `requireHierarchy=false`, plus a self-move short-circuit (actor == target ⇒ no Move Members bit and no hierarchy step). This is an explicit, documented break of the hierarchy invariant, scoped to the move action only, with an inline comment at the call site citing #487 + this ADR.

**Amended (an internal security issue (internal development reference omitted)):** the self-move short-circuit no longer skips authorization entirely. A self-move still requires server membership (pool preamble and again in the decision transaction) and the actor's own `VIEW_VOICE_CHANNELS` and `JOIN_VOICE` on the destination (`authorizeMoveDestinationTx` with `selfMove=true`). It never writes a temporary grant and never writes an audit row. See Decision 3.

### Options Considered
| Option | Pros | Cons | Verdict |
|---|---|---|---|
| **A: no hierarchy for move (issue-specified)** | Matches the organizer use case; move is low-harm (can't kick/ban, only relocate within server) | Breaks the "hierarchy protects higher roles" mental model; could be used to annoy the owner | **Chosen** (issue-mandated) |
| B: hierarchy applies to move too | Consistent invariant | Defeats the feature's purpose (organizer can't move admins) | Rejected |
| C: new `MOVE_ANYONE` super-perm distinct from `MOVE_MEMBERS` | Granular | Scope creep; not requested | Deferred |

### Consequences
- **Threat model:** worst case is a `MOVE_MEMBERS` holder relocating the owner between voice channels in the same server — annoyance, not privilege escalation (no data access, no kick/ban, server-scoped). Cannot move across servers, cannot move users not already in voice.
- **Mitigations:** the deviation carries an inline comment at the `requireHierarchy=false` call site citing #487 + this ADR; a non-self move writes one `voice_member_moved` audit-log row when it crosses hierarchy **or** writes a temporary grant (amended by an internal security issue (internal development reference omitted); see Decision 3). The row's metadata always carries both `hierarchy_crossed` and `temporary_grant` booleans.
- **Reviewer note:** `rbac-reviewer` — `ServerMove` is the single sanctioned place where hierarchy is skipped; treat any *other* `requireHierarchy=false` as a finding. `security-reviewer` — the move endpoint cannot grant durable access (the temp grant is `VIEW|CONNECT|SPEAK` only and presence-bound, cleaned up with CSK rotation on departure).

---

## Decision 3 — The mover holds what the move confers, at channel scope

**Date:** 2026-11-18 · **Issue:** an internal security issue (internal development reference omitted) (folds in the channel-scope and route-deletion parts of an internal security issue (internal development reference omitted))

### Context
Decisions 1 and 2 decided move authority at server scope only, after the handler had already read voice state. A Move Members holder could therefore write a temporary `VIEW | CONNECT | SPEAK` override on a channel they could not access themselves, the write left no audit row when the target was lower-ranked, and a channel DENY of Move Members (or of Mute/Deafen Members on the other session actions) had no effect.

### Decision
Voice moderation is a narrow-only gate: the server-scope bit stays necessary, and channel overrides can only refuse. Code lives in `services/control-plane/internal/voice/mod_authority.go`.

- **Authorize before reveal.** `authorizeVoiceModWith` runs on the pool before the body is parsed, before any voice-state read, and before any transaction or lock: path IDs (400) → membership (403 `Not a member of this server`) → server-scope bit (403 `Insufficient permissions`) → hierarchy (403, all routes except move).
- **Move (`ServerMove`)** is decided again inside the decision transaction, under the server visibility lock, with `ResolveChannelPermissionsTx`:
  - destination: a voice channel of this server on which the actor holds `VIEW_VOICE_CHANNELS`, `JOIN_VOICE` and, unless self, Move Members. A missing, non-voice, foreign or inaccessible destination answers the same 403 (`authorizeMoveDestinationTx`);
  - source: every voice channel the target occupies, sorted (`findVoiceChannelsTx`). Channels the actor cannot see are dropped; none left answers the existing 409 not-in-voice. Every visible source requires Move Members, else 403 (`authorizeMoveSourcesTx`);
  - grant: when the target needs a temporary grant, the actor's destination permissions must hold all of `tempGrantAllow` (`VIEW | CONNECT | SPEAK`), so a mover cannot confer a bit they lack.
- **In-transaction re-check.** `revalidateVoiceMoveAuthorityTx` recomposes membership, server-scope Move (no hierarchy), the destination stage, `tempGrantAllow`, and the source stage, and is the only authority closure a moderated move passes to the grant transaction. A source no longer visible answers 409; a destination deleted since the decision answers 403. `grantTemporaryChannelAccessWithCredential` refuses a nil closure with `errTemporaryGrantAuthorityRequired` before `BeginTx` and runs the closure whether or not the credential guard is on. **"No hierarchy" is superseded by Decision 5: the closure ranks the target again.**
- **Session actions** (user-mute, user-deafen, disconnect) filter their captured command specs per channel (`filterAuthorizedSessionSpecsTx`): a channel the actor cannot see is dropped, a visible channel without the bit refuses the whole request with 403, and no remaining spec answers the existing not-in-voice response.
- **Temp-access revoke** requires the named channel to be a voice channel of this server on which the actor holds `VIEW_VOICE_CHANNELS` and Move Members (`requireActorVoiceChannelPermTx`, inside the revoke transaction). The old pool-side channel check, which answered 400, is gone. A foreign or non-voice channel now answers 403. A refuse-only pool preflight (`preflightRevokeChannelScope`) gives the same 403 before the presence capture, so a refused revoke does no work in a channel the actor cannot see. It never grants: a lookup error falls through to the transaction, which decides.
- **Persistent server mute/deafen** (`ServerMute`, `ServerUnmute`, `ServerDeafen`, `ServerUndeafen`) stay at server scope by decision: a channel DENY of the bit does not affect them, and a test pins that. **Superseded by Decision 5.**
- **Audit.** `auditVoiceMove` writes one `voice_member_moved` row for every non-self move that crosses hierarchy or writes a temporary grant (best-effort, after commit).
- **Route removal.** The unused channel-scoped voice authorization-preview route is deleted; no client or service called it.

### Consequences
- **Upgrade behaviour:** latent channel DENY rows for Mute, Deafen or Move Members start to take effect on session actions and moves. Organizer roles that moved people into channels they cannot enter need access to those channels. Several 400 answers on move and temp-access revoke become 403.
- **Accepted (R12):** a channel override carrying the Administrator bit satisfies the new channel checks, because they use the resolver's own semantics (the same ones `AuthorizeJoin` uses). No new authority arises, because the server-scope bit stays necessary. The class closes at the resolver under an internal security issue (internal development reference omitted), which also carries the "channel ALLOW confers the bit" half of an internal security issue (internal development reference omitted).
- **Reviewer note:** `rbac-reviewer` — multi-bit checks use `hasAllPerms`, never `Permission.Has(A|B)` (any-of); channel resolves test `rbac.ErrChannelNotInServer` before `rbac.ErrNotMember`; move remains the only `requireHierarchy=false` call. **The last clause is superseded by Decision 5.**

### Amendment (2026-11-29, #452 PR 2) — Move Members is decided per channel

This amendment supersedes the "narrow-only gate" sentence of Decision 3 (its first Decision paragraph) and revises its "Authorize before reveal" ordering for three routes. The original text above is left as written.

- **Superseded: narrow-only gate.** For `ServerMove`, `ServerDisconnect` and `RevokeTempAccess` the server-scope Move Members step is gone (`voiceModPreamble.skipServerScopePerm`, set on all three). Move Members is decided at each channel the action touches, so a channel ALLOW grants it and a channel DENY still refuses. Mute and Deafen keep the narrow-only gate: the server-scope bit stays necessary for them.
- **Revised: ordering.** Pool order on those three routes is path IDs (400) → membership (403 `Not a member of this server`) → `mayHoldMoveSomewhere` in the permission slot (403 `Insufficient permissions`) → hierarchy (Disconnect and Revoke only) → body parse. `mayHoldMoveSomewhere` is a refuse-only over-approximation: it passes for the owner, for a role carrying Move Members or raw Administrator, or for a channel override of this server allowing Move Members to the actor or one of their server-qualified roles. A member who can hold Move Members on no channel gets the same byte-identical 403 whatever else is wrong with the request; a lookup error falls through to the transaction. A self-move returns before that step and needs no Move Members. On `ServerMove` the refuse-only `preflightMoveDestination` then runs after the body parse and before `BeginTx`. **Superseded by Decision 5 for Move and Revoke. The voice any-rank amendment below covers Disconnect.**
- **In the transaction**, the move, disconnect and revoke authority closures check membership (and hierarchy for disconnect and revoke) without the server-scope bit. The destination, source, session-filter and temp-access channel checks stay authoritative. **Superseded by Decision 5 for Move and Revoke. The voice any-rank amendment below covers Disconnect.**
- **R12 narrowed.** Those channel checks read through `resolveActorVoiceModChannelTx`, which drops a channel-override Administrator bit unless the actor's raw role base holds it. A legacy channel allow of bit 62 therefore never stands in for Move Members; the owner and a role-granted Administrator keep their bypass.

### Amendment (2026-12-04, voice any-rank) — voice moderation is rank-aware

This amendment supersedes "Mute and Deafen keep the narrow-only gate", the "Persistent server mute/deafen" bullet, and the Disconnect hierarchy step of the amendments above. The text above is left as written.

- **Session mute, session deafen and Disconnect follow a rank rule.** An actor reaches a target at or below their own rank with the parent bit (Mute 18, Deafen 19, Move 20) and every target with the parent and its any-rank bit (33, 34, 35). There is no server-scope step on these routes, so a channel override alone grants them in that channel. Disconnect refuses an actor acting on themselves unless they own the server or hold Administrator.
- **The pool only refuses; the transaction decides.** The transaction ranks the target again under the visibility lock, and each channel check refuses with `Insufficient permissions` without the parent and with the hierarchy body with the parent but without the rank's need.
- **Persistent server mute and deafen follow the rank rule at server scope, and a visible channel deny refuses them (L11).** These routes and their undo keep the server-scope parent bit, so a channel allow never grants them. A target that ranks above the actor, or the owner, also needs the any-rank bit at server scope. When the target is in voice, a deny of the parent bit in any voice channel the actor can see and the target is in, is joining or holds a voice session in refuses the request. A channel the actor cannot see is skipped. A target not in voice is decided at server scope alone. An undeafen also clears the server mute, so on a server-muted target it needs the Mute rule as well: Mute Members at server scope, Mute any rank where the rank rule asks for it, and no visible channel deny of Mute Members.
- **`ServerMove` stays the only route with no hierarchy or rank step.** **Superseded by Decision 5.**

---

## Decision 5 — Move is rank-checked like every other voice action

**Date:** 2026-12-04 · **Design:** voice any-rank permissions

### Context
Decision 2 let a Move Members holder move anyone, the owner included. The voice any-rank design gives each voice action an "any rank" bit (Mute any rank 33, Deafen any rank 34, Move any rank 35), so a server can choose who reaches a higher member. Move no longer needs to be an exception. The migration gives "Move any rank" to every role that holds Move Members, so a Move holder still moves anyone after the upgrade.

### Decision
This decision supersedes Decision 2 and the last bullet of the voice any-rank amendment above. It also supersedes three parts of Decision 3: the "stay at server scope" bullet, "no hierarchy" in the in-transaction re-check bullet, and the last clause of the reviewer note, which names move as the only `requireHierarchy=false` call. For Move and Revoke it supersedes the #452 amendment's "Revised: ordering" and "In the transaction" bullets. `mayHoldMoveSomewhere` is gone, and Revoke no longer runs the strict hierarchy step. Move is no longer the hierarchy exception.

- **The rank rule (D-P8, D-P9).** `VoiceRankTx` (`internal/rbac/voice_rank.go`) places the target against the actor. The owner reaches everyone. An Administrator reaches everyone but the owner. A member reaches every member whose highest role position is at or below their own. A target who is the actor is `Self`, which is refused unless the actor owns the server or holds Administrator; a self-move is not ranked at all. An action whose permission is P and whose any-rank bit is S needs P on a target the actor reaches (`AtOrAbove`) and P and S on one they do not (`Below`). Without P the answer is 403 `Insufficient permissions`. With P but without what the rank needs, it is the hierarchy 403. A bit 62 in a channel value never satisfies a voice check.
- **Routes.** "Pool" runs before `BeginTx` and reads no voice state; it only refuses. "Transaction" runs after the visibility lock and the credential guard, uncached, and decides. `need` is P for `AtOrAbove` and P and S for `Below`.

  | Route | Pool | Transaction |
  |---|---|---|
  | `user-mute`, `user-deafen` | Membership. Rank. P on some voice channel, else 403 insufficient; for `Below`, P and S on some voice channel, else 403 hierarchy. | Membership and rank again. Each visible channel the target has a session in needs `need`. |
  | `mute`, `deafen` and their undo | Membership. P at server scope, else 403 insufficient. Rank: `Self`, or `Below` without S at server scope, is 403 hierarchy. | Membership, P and `need` at server scope, rank again. Each visible voice channel the target is in needs `need`: a deny there refuses (L11). |
  | `move` | Membership. A self-move stops here. Rank and the same two checks as `user-mute`, with Move. After the body: the destination needs View Voice Channels, Join Voice and Move Members, else 403 insufficient, then `need`, else 403 hierarchy. | Membership and rank again. The destination and every visible source need `need`. The grant transaction ranks the target again (`revalidateVoiceMoveAuthorityTx`). |
  | `disconnect` | As `user-mute`, with Move. | As `user-mute`, with Move. |
  | `temp-access` revoke | As `user-mute`, with Move. After the body: the named channel needs View Voice Channels and Move Members, else 403 insufficient, then `need`, else 403 hierarchy. | Membership and rank again. The named channel needs View Voice Channels, Move Members and `need`. |

- **Move audit.** The `voice_member_moved` row keeps `hierarchy_crossed`, the strict `CheckHierarchyTx` answer. A move that needed "Move any rank" is a move with the rank `Below`.
- **Server mute channel step (L11).** The persistent server mute and deafen and their undo now consult channels: a deny of the action's permission in a voice channel the actor can see and the target is in refuses the request.
- **Temporary grants confer no moderation bit (I7, D-P19).** The grant writer stores exactly `tempGrantAllow` (View Voice Channels, Join Voice, Speak), and its refresh of a temporary row also clears `inactive_any_rank`.

### Consequences
Accepted:
- **D-P12: hidden channels do not block.** A deny on a channel the actor cannot see is skipped, as the session actions already skip it. Honouring it would tell the actor that the target is in that channel.
- **D-P14: Administrators reach the owner** for mute, deafen, move, disconnect and revoke. The owner can undo each action and can remove the Administrator's role.
- **D-P15: on upgrade, Move holders gain any-rank Disconnect and Revoke Temporary Access,** because the migration gives them "Move any rank". A Move holder could already move the owner into an empty channel, which has the same effect as a disconnect.
- **D-P16: strict becomes equal.** Members at the same position can now mute, deafen, move, disconnect and revoke each other. Acting on yourself stays refused.

To make Move rank-checked on a server again, turn off "Move any rank" on the role.

**Reviewer note:** `rbac-reviewer` — multi-bit checks use `hasAllPerms` on a server-scope value and `voiceChannelHasAll` on a channel-scope value (D-P9). `checkHierarchy` stays strict for kick, ban, timeout and roles. A voice moderation route without a rank step, other than a self-move, is a finding.

---

## Implementation references
- Migration: `services/control-plane/migrations/000067_temp_sbac_overrides.{up,down}.sql`
- Grant/revoke convergence: `services/control-plane/internal/voice/temp_grants.go`
- Per-channel CSK rotation (shared with member-removal): `services/control-plane/internal/keyrotation/rotator.go`
- Move endpoint: `services/control-plane/internal/voice/handlers.go` (`ServerMove`)
- Channel-scoped moderation authority (Decision 3): `services/control-plane/internal/voice/mod_authority.go`
- Voice rank (Decision 5): `services/control-plane/internal/rbac/voice_rank.go`
- Force-disconnect: NATS `voice.enforce.disconnect` → `services/media-plane/src/lib/forceDisconnect.ts`
- Client purge signal: WS `channel_access_revoked` → `client/desktop/src/renderer/hooks/useWebSocketMessages.ts`
- Orphan sweep: `services/control-plane/internal/voice/temp_grant_sweep.go`
