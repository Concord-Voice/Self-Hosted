# Legacy Server Voice Join Metadata Refresh

**Date** 2026-12-11  
**Slug** `legacy-voice-join-refresh`  
**Repositories** Desktop and Self-Hosted. Hosted receives the server work by mirror.

## Compatibility contract

A legacy server `voice_state_update` with action `joined` can include a username while omitting avatar, mute fields and `connection_state`. When the event passes Desktop’s existing ordering checks and omits `connection_state`, Desktop must invoke its existing single-channel REST participant refresh for the affected channel. This applies both to a new roster entry and to a participant previously shown as soft-disconnected. The existing snapshot fences govern whether Desktop applies the returned participant data. Events with an explicit `connection_state` retain their existing handling.

On Self-Hosted, read broadcast metadata in the SQL transaction that applies the participant mutation. After commit, publish the stored profile, mute/deafen, video and screen-sharing flags, server mute/deafen flags, connection state, original `joined_at` and lifecycle `event_ts_us` to eligible viewers.

| Server input | Observable result |
|---|---|
| Full join creating a seat | Broadcast a populated `joined` update from the committed result, even when the event supplies different profile data. |
| Legacy full join at a newer timestamp for an already-connected row, without admission metadata | Refresh the same seat and emit its populated `joined` update. Preserve `joined_at`, advance `event_ts_us` and keep occupancy at one. |
| Heartbeat adding a missing participant | Insert the seat and broadcast its stored metadata. |
| Heartbeat reclaiming a soft-disconnected seat | Clear disconnect state and broadcast the connected participant with the reclaim semantics. A routine heartbeat for a connected seat needs no join broadcast. |
| Duplicate delivery | Preserve the original mutation outcome and lifecycle time on replay. Any replayed join carries authoritative metadata and leaves occupancy unchanged. |
| Required metadata read fails | Return an error, roll back the participant mutation and emit no joined update. Redelivery can retry. |
