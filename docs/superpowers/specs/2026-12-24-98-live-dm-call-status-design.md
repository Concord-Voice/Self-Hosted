# Live call status in DM history

Desktop issue: [Concord-Voice/Desktop#98](https://github.com/Concord-Voice/Desktop/issues/98). This spec covers the server contract and the desktop behavior that uses it.

Today a DM call appears in the conversation only after it ends, and an open conversation does not show the row until it is reloaded. This change shows the call as Started, then Answered, then its final result, in one row.

## One identity

The ring ID is the call ID. The voice call lease already enforces this for an accepted ring (`voicelease.go`), and a completed row already uses the call ID as its message ID. Missed, declined and canceled rows used a random ID. They now use the ring ID too, with `ON CONFLICT (id) DO NOTHING`, so a repeated terminal write cannot add a second row.

## States and times

| State | Who confirms it | `started_at` | Other times | Stored |
|---|---|---|---|---|
| `started` | The control plane, after the ring is claimed and the invitations are queued | Ring start | None | No |
| `answered` | The control plane, after the accept commits and the call lease is active | Ring start | `answered_at`: when the accept was confirmed | No |
| `completed`, `failed` | The media room summary (`voice.room_empty`), or the empty heartbeat | Room start | `ended_at`, `duration_seconds` | Yes |
| `missed`, `declined`, `canceled` | The control plane ring owner | Ring start | `ended_at` | Yes |

`started` and `answered` are never written to `dm_messages`. A stored live row would go stale when the server restarts mid-call, would count against message storage, and would show as a decryption failure in every released client, because those clients accept only the five terminal states.

## Contract (additive)

**WebSocket event `dm_call_event`**, sent to every current participant of the conversation:

- `conversation_id`
- `message_id`: the call ID, and the ID of the stored row for a terminal state
- `created_at`: the position in the timeline
- `call_event_payload`: the same object that the message list returns, with the two live states and the optional `answered_at`
- `expires_at`: when the stored row expires, to compare with `expires_before` in `dm_purged`. It is `null` for a live state, or when the conversation has no message expiration. A later policy change can alter the stored value

A terminal event is sent only after its row commits, and only to participants who can see that row, so a repeated event cannot bring back cleared history. The visibility check runs in the background, so the existing `dm_voice_call_timed_out`, `dm_voice_call_canceled` or `room_empty` event can arrive first. If the row could not be stored (for example, message storage is full), no terminal `dm_call_event` is sent, and the existing event still ends the live row. `dm_voice_call_canceled` with `canceled_by: someone_accepted` is not an end.

**`GET /dm/conversations/{id}/voice/participants`** gains `call_event`, for a client that opens the conversation or reconnects in the middle of a call:

- an object with the live state: the event's `message_id`, `created_at` and `call_event_payload`, without `conversation_id` and `expires_at`
- `null`: the server confirms that no rung call is live. Participant rows older than the lease window count as left over
- absent: the server cannot say (the lookup of the lease, the pending-ring marker or the marked row failed, or an accepted call has no participant yet, or recent participants have no lease, or a ring is ending, or the shared pending-ring marker names a ring that has no stored row). An older server also omits it. A client must keep what it has.

For an answered call, the snapshot uses the time the first current participant joined for both `started_at` and `answered_at`, because the lease holds no times.

## Client rules

- Keep at most one live call for each conversation, and remember the IDs of the calls that ended, so that a late event cannot reopen one.
- For the same call, a state only moves forward: started, answered, ended. For a different call, only a later `started_at` replaces the current one.
- When a call with a later `started_at` ends, drop an older call that still looks live: the client missed its end.
- An end that arrives before its start is remembered too. The `started` broadcast runs after the ring is published, so a fast cancel can overtake it.
- Apply a `null` snapshot only if the live call is unchanged since the request started, so an old response cannot remove a newer call. If two requests overlap, ignore the older one's response when it arrives last.
- Show the live row only while the timeline has no stored row for that call (by message ID, or by `ring_id` for rows written by an older server).
- Insert or replace the stored row by `message_id` when a terminal event arrives, even while the first history request is on its way.
- Show the live row in every view of the conversation's history, including the chat panel inside the call.
- Only show what the server sent. Clicking Call does not add a row; the call controls already show that progress.

## Compatibility and rollout

1. The server ships first. Released clients drop an unknown event type at the dispatch boundary and ignore an extra response field. They never receive `started` or `answered` through the message list or the conversation list.
2. The desktop app ships second. With an older server it receives no `dm_call_event`, so it behaves as it does today.

Either side can be rolled back alone. There is no migration.

## Privacy

The event carries only what the stored row already gives the same participants: who called, when, and the outcome. It does not list who was rung, because that would reveal which group members appear online. Message content is not involved, and end-to-end encryption does not change.

## Limits

- A call that starts without a ring (joining a room directly) has no live row. Its completed row still appears when it ends.
- Pending rings live in one control plane process. During a deploy, the other process sees only the shared pending-ring marker, so it leaves `call_event` out. The marker is set only when there is someone to ring. It lasts two minutes and names one ring: if both processes ring the same conversation, only the later ring is protected. If a ring ends and its row could not be stored, the row was deleted, or a ring request failed after it set the marker, the field stays out until the marker expires.
- If a call is accepted but nobody reaches the media room, no terminal event exists. After the accepted call's 60-second lease and the ring's two-minute marker expire, opening the conversation again or reconnecting clears the live row.
