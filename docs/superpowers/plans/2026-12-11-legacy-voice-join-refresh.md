# Legacy Server Voice Join Metadata Refresh Implementation Plan

**Goal** Keep Desktop rosters compatible with older server join events and make Self-Hosted join broadcasts reflect the committed participant row.

**Spec** [Legacy Server Voice Join Metadata Refresh](../specs/2026-12-11-legacy-voice-join-refresh-design.md)

## Task 1. Desktop join compatibility

- [ ] When a server `joined` event passes the existing ordering checks and omits `connection_state`, invoke the existing single-channel REST participant refresh for the affected channel, even if the event includes a username. Apply the response through the existing snapshot fences.
- [ ] Exercise both a new participant and an existing soft-disconnected participant with a legacy event that includes a username and omits avatar, mute fields and `connection_state`. Verify that Desktop requests the affected channel and that an accepted snapshot supplies the stored avatar, mute values and connection state.
- [ ] Verify that explicit connection states retain their existing handling, a rejected older join does not trigger the refresh, and a stale REST response cannot overwrite newer roster state.

## Task 2. Self-Hosted participant mutation and replay

- [ ] In `services/control-plane/internal/voice/nats.go`, distinguish a full join from a heartbeat at the caller. Request metadata for every accepted full join, including a legacy join that updates an existing row without admission data.
- [ ] Call `loadServerVoiceParticipantMetaTx` inside the lifecycle transaction for full joins and heartbeat additions or reclaims. Propagate read errors to roll back. Keep routine heartbeat refreshes quiet.
- [ ] Carry the metadata through duplicate-result recovery, preserving the saved mutation flags and effective event time. Publish the joined payload only after a successful commit.

## Task 3. Verify through the server handlers

- [ ] In `services/control-plane/internal/voice/nats_rich_presence_test.go`, exercise a full join, fresh heartbeat addition and soft-seat reclaim. Inspect the WebSocket payload for stored profile values, media and moderation flags, connection state and timestamps.
- [ ] Seed a connected row at T1. Deliver a legacy full join at T2 > T1, then replay T2. Assert a populated refresh with `joined_at` at T1 and `event_ts_us` at T2, one occupied seat and consistent metadata on replay.
- [ ] Inject a metadata query error after the row mutation. Verify the prior row state (or absence), no joined broadcast, and successful recovery on retry. Run the focused voice integration tests with isolated PostgreSQL and Redis.
- [ ] Deliver the server work through the Self-Hosted to Hosted mirror.
