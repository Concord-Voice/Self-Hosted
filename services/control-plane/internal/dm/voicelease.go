package dm

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	dmVoiceCallLeaseKeyPrefix     = "dm_voice_call_lease:"
	dmVoicePendingCallKeyPrefix   = "dm_voice_pending_call:"
	dmVoiceCallClosedKeyPrefix    = "dm_voice_call_closed:"
	dmVoiceCallCleanupKeyPrefix   = "dm_voice_call_cleanup:"
	dmVoiceJoinAdmissionKeyPrefix = "dm_voice_join_admission:"
	dmVoiceCallCleanupTTL         = 15 * time.Second
	// DMVoiceCallReservationTTL bounds a direct renderer-join handoff. A successful
	// voice.joined event promotes it to DMVoiceCallLeaseTTL immediately; 45
	// seconds also leaves one 30-second heartbeat interval to recover a dropped
	// join event without retaining a phantom room for the full active-call TTL.
	DMVoiceCallReservationTTL = 45 * time.Second
	// DMVoiceCallLeaseTTL allows three missed 30-second media-room heartbeats to
	// bound stale state without expiring a live call during a brief reconnect.
	DMVoiceCallLeaseTTL = 90 * time.Second
	// DMPendingVoiceCallTTL bounds the shared retirement fence, and how long a
	// marker without a stored row keeps call_event unknown. A process
	// paused for two minutes can lose this marker; RingStartedAt then prevents
	// ordinary stale publication, but closing the remaining scheduling window
	// would require a durable ring protocol.
	DMPendingVoiceCallTTL = 2 * time.Minute
)

var (
	// ErrDMVoiceCallLeaseConflict means another call owns the conversation lease.
	ErrDMVoiceCallLeaseConflict = errors.New("different DM voice call already owns conversation")
	// ErrDMVoiceCallLeaseClosed means the exact call ID is terminal and tombstoned.
	ErrDMVoiceCallLeaseClosed = errors.New("DM voice call is already terminal")
)

// VoiceCallLease is the shared, expiring identity of one active media-room
// lifecycle. Once a lease exists, Redis makes its exact identity and later
// reconnects consistent across control-plane replicas without turning live
// presence into durable database state. Pending rings remain replica-local;
// this lease does not make the pre-accept ring transition horizontally safe.
type VoiceCallLease struct {
	ConversationID  uuid.UUID
	CallID          uuid.UUID
	RingID          uuid.UUID
	CallerUserID    uuid.UUID
	MediaAuthorized bool
	Promoted        bool
}

func dmVoiceCallLeaseKey(conversationID uuid.UUID) string {
	return dmVoiceCallLeaseKeyPrefix + conversationID.String()
}

func dmVoicePendingCallKey(conversationID uuid.UUID) string {
	return dmVoicePendingCallKeyPrefix + conversationID.String()
}

func dmVoiceCallClosedKey(callID uuid.UUID) string {
	return dmVoiceCallClosedKeyPrefix + callID.String()
}

// Keep terminal eligibility separate from the closed-call fence. Cleanup also
// closes unpromoted reservations, which must never authorize call history.
func dmVoiceCallHistoryKey(conversationID, callID uuid.UUID) string {
	return "dm_voice_call_history:" + conversationID.String() + ":" + callID.String()
}

func dmVoiceCallCleanupKey(conversationID uuid.UUID) string {
	return dmVoiceCallCleanupKeyPrefix + conversationID.String()
}

func dmVoiceJoinAdmissionKey(conversationID, userID uuid.UUID) string {
	return dmVoiceJoinAdmissionKeyPrefix + conversationID.String() + ":" + userID.String()
}

var refreshDMVoiceCallLeaseScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[2]) == 1 then
  return -1
end
if redis.call('EXISTS', KEYS[3]) == 1 then
  return 0
end

local current = redis.call('HGET', KEYS[1], 'call_id')
if current and current ~= ARGV[1] then
  return 0
end

if not current then
  redis.call('HSET', KEYS[1],
    'call_id', ARGV[1],
    'ring_id', ARGV[2],
    'caller_user_id', ARGV[3],
    'media_authorized', '0',
    'promoted', ARGV[6])
else
  if ARGV[5] == '1' then
    redis.call('HSET', KEYS[1],
      'ring_id', ARGV[2],
      'caller_user_id', ARGV[3])
  end
  if ARGV[6] == '1' then
    redis.call('HSET', KEYS[1], 'promoted', '1')
  end
end

redis.call('PEXPIRE', KEYS[1], ARGV[4])
return 1
`)

var markDMVoiceCallMediaAuthorizedScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'call_id') ~= ARGV[1] then
  return 0
end
redis.call('HSET', KEYS[1], 'media_authorized', '1')
redis.call('HSETNX', KEYS[1], 'history_identity',
  redis.call('HGET', KEYS[1], 'caller_user_id') .. ':' .. redis.call('HGET', KEYS[1], 'ring_id'))
return 1
`)

var activateAcceptedDMVoiceCallLeaseScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'call_id') ~= ARGV[1] or redis.call('HGET', KEYS[1], 'ring_id') ~= ARGV[1] then
  return 0
end
redis.call('HSET', KEYS[1], 'promoted', '1')
redis.call('PEXPIRE', KEYS[1], ARGV[2])
return 1
`)

var beginDMVoiceCallCleanupScript = redis.NewScript(`
local current = redis.call('HGET', KEYS[1], 'call_id')
-- A verified summary can lose its lease between verification and this
-- claim, even if the other replica has already released its guard.
if ARGV[4] == '1' and current ~= ARGV[1] then
  return 0
end
redis.call('SET', KEYS[2], '1', 'PX', ARGV[2])
if current and current ~= ARGV[1] then
  return 0
end
if redis.call('EXISTS', KEYS[3]) == 1 then
  return 0
end
redis.call('SET', KEYS[3], ARGV[1], 'PX', ARGV[3])
if current == ARGV[1] then
  local identity = redis.call('HGET', KEYS[1], 'history_identity')
  if identity and redis.call('HGET', KEYS[1], 'promoted') == '1' then
    -- Move the exact lease, including its committed participants, once.
    -- A duplicate cleanup must not renew the previous call's lifetime.
    if redis.call('RENAMENX', KEYS[1], KEYS[4]) == 1 then
      redis.call('PEXPIRE', KEYS[4], ARGV[2])
      return 1
    end
  end
  redis.call('DEL', KEYS[1])
end
return 1
`)

var rememberDMVoiceJoinAdmissionScript = redis.NewScript(`
local current = redis.call('HGET', KEYS[1], 'call_id')
if not current or current ~= ARGV[1] then
  return 0
end
redis.call('SET', KEYS[2], ARGV[1], 'PX', ARGV[2])
return 1
`)

var retractDMVoiceJoinAuthorizationScript = redis.NewScript(`
if ARGV[3] == '1' and redis.call('HGET', KEYS[1], 'call_id') == ARGV[1] and redis.call('HGET', KEYS[1], 'ring_id') == ARGV[2] and redis.call('HGET', KEYS[1], 'promoted') ~= '1' then
  redis.call('DEL', KEYS[1])
end
if redis.call('GET', KEYS[2]) == ARGV[1] then
  redis.call('DEL', KEYS[2])
end
return 1
`)

var endDMVoiceCallCleanupScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`)

var clearUnpromotedDMVoiceCallReservationScript = redis.NewScript(`
local current = redis.call('HGET', KEYS[1], 'call_id')
if not current or current ~= ARGV[1] then
  return 0
end
local ring_id = redis.call('HGET', KEYS[1], 'ring_id')
local media_authorized = redis.call('HGET', KEYS[1], 'media_authorized')
local promoted = redis.call('HGET', KEYS[1], 'promoted')
local ttl = redis.call('PTTL', KEYS[1])
if ring_id ~= '' or media_authorized == '1' or promoted == '1' or ttl <= 0 or ttl > tonumber(ARGV[2]) then
  return 0
end
redis.call('SET', KEYS[2], '1', 'PX', ARGV[3])
return redis.call('DEL', KEYS[1])
`)

var abortAuthorizedDMVoiceCallReservationScript = redis.NewScript(`
local current = redis.call('HGET', KEYS[1], 'call_id')
if not current or current ~= ARGV[1] then
  return 0
end
local ring_id = redis.call('HGET', KEYS[1], 'ring_id')
local media_authorized = redis.call('HGET', KEYS[1], 'media_authorized')
local promoted = redis.call('HGET', KEYS[1], 'promoted')
local ttl = redis.call('PTTL', KEYS[1])
if ring_id ~= '' or media_authorized ~= '1' or promoted == '1' or ttl <= 0 or ttl > tonumber(ARGV[2]) then
  return 0
end
redis.call('SET', KEYS[2], '1', 'PX', ARGV[3])
return redis.call('DEL', KEYS[1])
`)

var restoreAbortedDMVoiceCallReservationScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 1 or redis.call('EXISTS', KEYS[2]) == 0 then
  return 0
end
redis.call('DEL', KEYS[2])
redis.call('HSET', KEYS[1], 'call_id', ARGV[1], 'ring_id', '', 'caller_user_id', ARGV[2], 'media_authorized', '1', 'promoted', '0', 'history_identity', ARGV[2] .. ':')
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return 1
`)

// RefreshDMVoiceCallLease claims or renews one exact conversation/call pair.
// A different unexpired call ID fails closed instead of replacing the owner.
func RefreshDMVoiceCallLease(
	ctx context.Context,
	client *redis.Client,
	lease VoiceCallLease,
	ttl time.Duration,
	authoritativeMetadata bool,
) error {
	if client == nil {
		return errors.New("DM voice call lease store unavailable")
	}
	if lease.ConversationID == uuid.Nil || lease.CallID == uuid.Nil ||
		lease.CallerUserID == uuid.Nil || ttl <= 0 {
		return errors.New("invalid DM voice call lease")
	}

	ringID := ""
	if lease.RingID != uuid.Nil {
		ringID = lease.RingID.String()
	}
	result, err := refreshDMVoiceCallLeaseScript.Run(
		ctx,
		client,
		[]string{
			dmVoiceCallLeaseKey(lease.ConversationID),
			dmVoiceCallClosedKey(lease.CallID),
			dmVoiceCallCleanupKey(lease.ConversationID),
		},
		lease.CallID.String(),
		ringID,
		lease.CallerUserID.String(),
		ttl.Milliseconds(),
		boolToRedisFlag(authoritativeMetadata),
		boolToRedisFlag(ttl > DMVoiceCallReservationTTL),
	).Int()
	if err != nil {
		return fmt.Errorf("refresh DM voice call lease: %w", err)
	}
	if result == -1 {
		return ErrDMVoiceCallLeaseClosed
	}
	if result != 1 {
		return ErrDMVoiceCallLeaseConflict
	}
	return nil
}

// MarkDMVoiceCallMediaAuthorized atomically records that the SFU authorization
// boundary accepted this exact lease. It deliberately does not extend the
// reservation TTL; its only purpose is to prevent an overlapping ring from
// tombstoning the authorized handoff before voice.joined promotes the lease.
func MarkDMVoiceCallMediaAuthorized(
	ctx context.Context,
	client *redis.Client,
	conversationID, callID uuid.UUID,
) error {
	if client == nil {
		return errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil || callID == uuid.Nil {
		return errors.New("invalid DM voice call lease identity")
	}
	result, err := markDMVoiceCallMediaAuthorizedScript.Run(
		ctx,
		client,
		[]string{dmVoiceCallLeaseKey(conversationID)},
		callID.String(),
	).Int()
	if err != nil {
		return fmt.Errorf("mark DM voice call media authorized: %w", err)
	}
	if result != 1 {
		return ErrDMVoiceCallLeaseConflict
	}
	return nil
}

// ActivateAcceptedDMVoiceCallLease makes an exact accepted-ring lease
// media-authorizable after its surrounding topology fence commits.
func ActivateAcceptedDMVoiceCallLease(
	ctx context.Context,
	client *redis.Client,
	conversationID, callID uuid.UUID,
	ttl time.Duration,
) error {
	if client == nil {
		return errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil || callID == uuid.Nil || ttl <= 0 {
		return errors.New("invalid accepted DM voice call lease")
	}
	result, err := activateAcceptedDMVoiceCallLeaseScript.Run(
		ctx, client, []string{dmVoiceCallLeaseKey(conversationID)}, callID.String(), ttl.Milliseconds(),
	).Int()
	if err != nil {
		return fmt.Errorf("activate accepted DM voice call lease: %w", err)
	}
	if result != 1 {
		return ErrDMVoiceCallLeaseConflict
	}
	return nil
}

// RememberDMVoiceJoinAdmission binds a member's renderer-facing /voice/join
// to one exact current lease for the short media handoff. The compare-and-set
// prevents a delayed join from overwriting a newer admission. Legacy media
// clients that omit call_id may authorize only through this user-scoped key.
func RememberDMVoiceJoinAdmission(
	ctx context.Context,
	client *redis.Client,
	conversationID, userID, callID uuid.UUID,
	ttl time.Duration,
) error {
	if client == nil {
		return errors.New("DM voice join admission store unavailable")
	}
	if conversationID == uuid.Nil || userID == uuid.Nil || callID == uuid.Nil || ttl <= 0 {
		return errors.New("invalid DM voice join admission")
	}
	result, err := rememberDMVoiceJoinAdmissionScript.Run(
		ctx,
		client,
		[]string{
			dmVoiceCallLeaseKey(conversationID),
			dmVoiceJoinAdmissionKey(conversationID, userID),
		},
		callID.String(),
		ttl.Milliseconds(),
	).Int()
	if err != nil {
		return fmt.Errorf("remember DM voice join admission: %w", err)
	}
	if result != 1 {
		return ErrDMVoiceCallLeaseConflict
	}
	return nil
}

// RetractDMVoiceJoinAuthorization removes the admission created by one failed
// /voice/join fence and, when owned, its matching provisional lease. Exact
// value checks preserve successors and an activation whose acknowledgement was
// lost after Redis committed it.
func RetractDMVoiceJoinAuthorization(
	ctx context.Context,
	client *redis.Client,
	conversationID, userID, callID, ringID uuid.UUID,
	retractLease bool,
) error {
	if client == nil {
		return errors.New("DM voice join authorization store unavailable")
	}
	if conversationID == uuid.Nil || userID == uuid.Nil || callID == uuid.Nil {
		return errors.New("invalid DM voice join authorization")
	}
	expectedRingID := ""
	if ringID != uuid.Nil {
		expectedRingID = ringID.String()
	}
	if _, err := retractDMVoiceJoinAuthorizationScript.Run(ctx, client,
		[]string{dmVoiceCallLeaseKey(conversationID), dmVoiceJoinAdmissionKey(conversationID, userID)},
		callID.String(), expectedRingID, boolToRedisFlag(retractLease),
	).Result(); err != nil {
		return fmt.Errorf("retract DM voice join authorization: %w", err)
	}
	return nil
}

// LookupDMVoiceJoinAdmission returns the exact call most recently authorized
// for this conversation/member pair by /voice/join.
func LookupDMVoiceJoinAdmission(
	ctx context.Context,
	client *redis.Client,
	conversationID, userID uuid.UUID,
) (uuid.UUID, bool, error) {
	if client == nil {
		return uuid.Nil, false, errors.New("DM voice join admission store unavailable")
	}
	rawCallID, err := client.Get(ctx, dmVoiceJoinAdmissionKey(conversationID, userID)).Result()
	if errors.Is(err, redis.Nil) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("lookup DM voice join admission: %w", err)
	}
	callID, err := uuid.Parse(rawCallID)
	if err != nil || callID == uuid.Nil {
		return uuid.Nil, false, fmt.Errorf("invalid stored DM voice join admission")
	}
	return callID, true, nil
}

func boolToRedisFlag(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

// MarkDMPendingVoiceCall fences retirement while a ring is being published, and
// tells other processes that a ring may be pending (see markedDMRingEnded). The
// marker is intentionally allowed to expire: until then an abandoned marker
// defers retirement and keeps call_event out of the participants response, while
// a live ring must not lose its parent conversation.
func MarkDMPendingVoiceCall(
	ctx context.Context,
	client *redis.Client,
	conversationID, ringID uuid.UUID,
) error {
	if client == nil {
		return errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil || ringID == uuid.Nil {
		return errors.New("invalid DM pending voice call identity")
	}
	if err := client.Set(ctx, dmVoicePendingCallKey(conversationID), ringID.String(), DMPendingVoiceCallTTL).Err(); err != nil {
		return fmt.Errorf("mark DM pending voice call: %w", err)
	}
	return nil
}

// HasDMPendingVoiceCall reports whether a valid cross-process pending-ring
// marker is present. Corrupt marker data fails closed so it cannot be used to
// retire an active conversation.
func HasDMPendingVoiceCall(
	ctx context.Context,
	client *redis.Client,
	conversationID uuid.UUID,
) (bool, error) {
	ringID, err := lookupDMPendingVoiceCall(ctx, client, conversationID)
	return ringID != uuid.Nil, err
}

// lookupDMPendingVoiceCall returns the marked ring, or uuid.Nil if there is no
// marker. The marker outlives its ring until DMPendingVoiceCallTTL.
func lookupDMPendingVoiceCall(
	ctx context.Context,
	client *redis.Client,
	conversationID uuid.UUID,
) (uuid.UUID, error) {
	if client == nil {
		return uuid.Nil, errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil {
		return uuid.Nil, errors.New("invalid DM pending voice call identity")
	}
	rawRingID, err := client.Get(ctx, dmVoicePendingCallKey(conversationID)).Result()
	if errors.Is(err, redis.Nil) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("lookup DM pending voice call: %w", err)
	}
	ringID, err := uuid.Parse(rawRingID)
	if err != nil || ringID == uuid.Nil {
		return uuid.Nil, errors.New("invalid stored DM pending voice call ID")
	}
	return ringID, nil
}

// LookupDMVoiceCallLease returns the current unexpired shared call identity.
func LookupDMVoiceCallLease(
	ctx context.Context,
	client *redis.Client,
	conversationID uuid.UUID,
) (VoiceCallLease, bool, error) {
	if client == nil {
		return VoiceCallLease{}, false, errors.New("DM voice call lease store unavailable")
	}
	values, err := client.HGetAll(ctx, dmVoiceCallLeaseKey(conversationID)).Result()
	if err != nil {
		return VoiceCallLease{}, false, fmt.Errorf("lookup DM voice call lease: %w", err)
	}
	if len(values) == 0 {
		return VoiceCallLease{}, false, nil
	}

	callID, err := uuid.Parse(values["call_id"])
	if err != nil {
		return VoiceCallLease{}, false, fmt.Errorf("invalid stored DM voice call ID: %w", err)
	}
	callerUserID, err := uuid.Parse(values["caller_user_id"])
	if err != nil {
		return VoiceCallLease{}, false, fmt.Errorf("invalid stored DM voice caller ID: %w", err)
	}
	ringID := uuid.Nil
	if rawRingID := values["ring_id"]; rawRingID != "" {
		ringID, err = uuid.Parse(rawRingID)
		if err != nil {
			return VoiceCallLease{}, false, fmt.Errorf("invalid stored DM voice ring ID: %w", err)
		}
	}

	return VoiceCallLease{
		ConversationID:  conversationID,
		CallID:          callID,
		RingID:          ringID,
		CallerUserID:    callerUserID,
		MediaAuthorized: values["media_authorized"] == "1",
		Promoted:        values["promoted"] == "1",
	}, true, nil
}

// RecordCallParticipants runs only after the server has committed the
// participants' presence. A reservation, raw roster or delayed callback
// cannot create a lease, extend it or add members to its successor.
var recordCallParticipantsScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'call_id') ~= ARGV[1]
   or redis.call('HGET', KEYS[1], 'promoted') ~= '1'
   or not redis.call('HGET', KEYS[1], 'history_identity') then
  return 0
end
for i = 2, #ARGV do
  redis.call('HSET', KEYS[1], 'participant:' .. ARGV[i], '1')
end
return 1
`)

// RecordCallParticipants remembers the users whose join or heartbeat
// the control plane committed for this exact call.
func RecordCallParticipants(ctx context.Context, client *redis.Client, conversationID, callID uuid.UUID, users []uuid.UUID) error {
	if len(users) == 0 {
		return nil
	}
	if client == nil || conversationID == uuid.Nil || callID == uuid.Nil {
		return errors.New("missing DM call participation context")
	}
	args := make([]any, 1, len(users)+1)
	args[0] = callID.String()
	for _, id := range users {
		if id == uuid.Nil {
			return errors.New("missing DM call participant")
		}
		args = append(args, id.String())
	}
	return recordCallParticipantsScript.Run(ctx, client, []string{dmVoiceCallLeaseKey(conversationID)}, args...).Err()
}

// Select identity and proof together so that cleanup or a replacement
// between reads cannot mix participants from different calls.
var dmHistoryEligibilityScript = redis.NewScript(`
local function matches(key)
  return redis.call('HGET', key, 'call_id') == ARGV[1]
     and redis.call('HGET', key, 'promoted') == '1'
     and redis.call('HGET', key, 'history_identity') == ARGV[2]
end
local key, state = KEYS[1], 1
if not matches(key) then
  key, state = KEYS[2], 2
  if not matches(key) then return {0} end
end
local result = {state}
for i = 3, #ARGV do
  if redis.call('HGET', key, 'participant:' .. ARGV[i]) == '1' then
    table.insert(result, i - 2)
  end
end
return result
`)

// CallHistoryEligibility is scoped to writing one summary. Only an exact
// current call can also proceed to the separate live-state ownership check.
type CallHistoryEligibility int

// History eligibility distinguishes a current admission, a recently ended call and absent evidence.
const (
	HistoryUnavailable CallHistoryEligibility = iota
	HistoryCurrent
	HistoryPrevious
)

// CheckCallHistoryEligibility binds the conversation, call, caller, and ring
// to a promoted media admission. Terminal evidence expires after 90 seconds.
func CheckCallHistoryEligibility(ctx context.Context, client *redis.Client,
	conversationID, callID, callerID, ringID uuid.UUID,
) (CallHistoryEligibility, error) {
	summary := CompletedCallSummary{CallID: callID, CallerUserID: callerID, RingID: ringID}
	return summary.VerifyHistory(ctx, client, conversationID)
}

// VerifyHistory binds the server's participant evidence to this summary.
// The terminal payload itself can never populate the proof.
func (s *CompletedCallSummary) VerifyHistory(ctx context.Context, client *redis.Client, conversationID uuid.UUID) (CallHistoryEligibility, error) {
	s.proof = callParticipation{}
	if client == nil {
		return HistoryUnavailable, errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil || s.CallID == uuid.Nil || s.CallerUserID == uuid.Nil {
		return HistoryUnavailable, nil
	}
	identity := s.CallerUserID.String() + ":"
	if s.RingID != uuid.Nil {
		identity += s.RingID.String()
	}
	users := append([]uuid.UUID{s.CallerUserID}, s.ParticipantUserIDs...)
	args := []any{s.CallID.String(), identity}
	for _, id := range users {
		args = append(args, id.String())
	}
	result, err := dmHistoryEligibilityScript.Run(ctx, client,
		[]string{dmVoiceCallLeaseKey(conversationID), dmVoiceCallHistoryKey(conversationID, s.CallID)},
		args...).Int64Slice()
	if err != nil {
		return HistoryUnavailable, fmt.Errorf("check DM call history eligibility: %w", err)
	}
	if len(result) == 0 || result[0] == 0 {
		return HistoryUnavailable, nil
	}
	proof := callParticipation{conversationID: conversationID, callID: s.CallID, users: make(map[uuid.UUID]bool, len(result)-1)}
	for _, i := range result[1:] {
		proof.users[users[i-1]] = true
	}
	s.proof = proof
	return CallHistoryEligibility(result[0]), nil
}

// BeginDMVoiceCallCleanup atomically tombstones the terminal call, deletes only
// its exact lease, and installs a short conversation guard. While the guard is
// held, a replacement call cannot claim the Redis lease before conversation-
// wide presence cleanup completes on another control-plane replica.
func BeginDMVoiceCallCleanup(
	ctx context.Context,
	client *redis.Client,
	conversationID, callID uuid.UUID,
) (bool, error) {
	return beginDMVoiceCallCleanup(ctx, client, conversationID, callID, false)
}

// BeginCurrentDMVoiceCallCleanup claims a verified terminal summary only while
// the same lease is still current. Heartbeat cleanup can also run without a lease.
func BeginCurrentDMVoiceCallCleanup(
	ctx context.Context, client *redis.Client, conversationID, callID uuid.UUID,
) (bool, error) {
	return beginDMVoiceCallCleanup(ctx, client, conversationID, callID, true)
}

func beginDMVoiceCallCleanup(
	ctx context.Context, client *redis.Client, conversationID, callID uuid.UUID, requireCurrent bool,
) (bool, error) {
	if client == nil {
		return false, errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil || callID == uuid.Nil {
		return false, errors.New("invalid DM voice call lease identity")
	}
	result, err := beginDMVoiceCallCleanupScript.Run(
		ctx,
		client,
		[]string{
			dmVoiceCallLeaseKey(conversationID),
			dmVoiceCallClosedKey(callID),
			dmVoiceCallCleanupKey(conversationID),
			dmVoiceCallHistoryKey(conversationID, callID),
		},
		callID.String(),
		DMVoiceCallLeaseTTL.Milliseconds(),
		dmVoiceCallCleanupTTL.Milliseconds(),
		requireCurrent,
	).Int()
	if err != nil {
		return false, fmt.Errorf("begin DM voice call cleanup: %w", err)
	}
	return result == 1, nil
}

// WaitForPeerCleanup waits only for the exact call that moved to history.
// Never renew its evidence, claim the guard, or wait on a replacement.
func (s *CompletedCallSummary) WaitForPeerCleanup(
	ctx context.Context, client *redis.Client, conversationID uuid.UUID,
) (CallHistoryEligibility, error) {
	s.proof = callParticipation{}
	if client == nil {
		return HistoryUnavailable, errors.New("DM voice call lease store unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, dmVoiceCallCleanupTTL)
	defer cancel()
	key := dmVoiceCallCleanupKey(conversationID)
	for {
		owner, err := client.Get(ctx, key).Result()
		if err != nil && !errors.Is(err, redis.Nil) {
			return HistoryUnavailable, fmt.Errorf("check DM voice cleanup owner: %w", err)
		}
		if owner != s.CallID.String() {
			return s.VerifyHistory(ctx, client, conversationID)
		}
		select {
		case <-ctx.Done():
			return HistoryUnavailable, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// EndDMVoiceCallCleanup releases only the guard owned by this exact terminal
// call. The TTL remains a crash-safe fallback if cleanup exits unexpectedly.
func EndDMVoiceCallCleanup(
	ctx context.Context,
	client *redis.Client,
	conversationID, callID uuid.UUID,
) error {
	if client == nil {
		return errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil || callID == uuid.Nil {
		return errors.New("invalid DM voice call lease identity")
	}
	if _, err := endDMVoiceCallCleanupScript.Run(
		ctx,
		client,
		[]string{dmVoiceCallCleanupKey(conversationID)},
		callID.String(),
	).Result(); err != nil {
		return fmt.Errorf("end DM voice call cleanup: %w", err)
	}
	return nil
}

// DeleteDMVoiceCallLease is the non-transactional compatibility helper used by
// callers that do not perform conversation-wide state cleanup. NATS terminal
// handlers must hold BeginDMVoiceCallCleanup through their DB mutation instead.
func DeleteDMVoiceCallLease(
	ctx context.Context,
	client *redis.Client,
	conversationID, callID uuid.UUID,
) error {
	acquired, err := BeginDMVoiceCallCleanup(ctx, client, conversationID, callID)
	if err != nil || !acquired {
		return err
	}
	return EndDMVoiceCallCleanup(ctx, client, conversationID, callID)
}

// ClearUnpromotedDMVoiceCallReservation removes and tombstones only the exact
// short direct-join reservation observed by its caller: it must have no ring
// correlation, no successful SFU authorization, and still be within the
// reservation TTL. A concurrent replacement or a lease authorized/promoted by
// the media lifecycle is preserved.
func ClearUnpromotedDMVoiceCallReservation(
	ctx context.Context,
	client *redis.Client,
	conversationID, expectedCallID uuid.UUID,
) (bool, error) {
	if client == nil {
		return false, errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil || expectedCallID == uuid.Nil {
		return false, errors.New("invalid DM voice call reservation identity")
	}
	result, err := clearUnpromotedDMVoiceCallReservationScript.Run(
		ctx,
		client,
		[]string{
			dmVoiceCallLeaseKey(conversationID),
			dmVoiceCallClosedKey(expectedCallID),
		},
		expectedCallID.String(),
		DMVoiceCallReservationTTL.Milliseconds(),
		DMVoiceCallLeaseTTL.Milliseconds(),
	).Int()
	if err != nil {
		return false, fmt.Errorf("clear unpromoted DM voice call reservation: %w", err)
	}
	return result == 1, nil
}

// AbortAuthorizedDMVoiceCallReservation tombstones only an exact, short,
// ringless reservation whose media handoff was authorized but never admitted.
// Promoted calls, accepted rings, and successor call IDs are preserved.
func AbortAuthorizedDMVoiceCallReservation(
	ctx context.Context,
	client *redis.Client,
	conversationID, expectedCallID uuid.UUID,
) (bool, error) {
	if client == nil {
		return false, errors.New("DM voice call lease store unavailable")
	}
	if conversationID == uuid.Nil || expectedCallID == uuid.Nil {
		return false, errors.New("invalid DM voice call reservation identity")
	}
	result, err := abortAuthorizedDMVoiceCallReservationScript.Run(
		ctx,
		client,
		[]string{
			dmVoiceCallLeaseKey(conversationID),
			dmVoiceCallClosedKey(expectedCallID),
		},
		expectedCallID.String(),
		DMVoiceCallReservationTTL.Milliseconds(),
		DMVoiceCallLeaseTTL.Milliseconds(),
	).Int()
	if err != nil {
		return false, fmt.Errorf("abort authorized DM voice call reservation: %w", err)
	}
	return result == 1, nil
}

// RestoreAbortedDMVoiceCallReservation compensates an exact abort whose
// surrounding durable fence failed to commit. It refuses a successor lease or
// a missing exact tombstone, so compensation cannot resurrect stale authority.
func RestoreAbortedDMVoiceCallReservation(
	ctx context.Context,
	client *redis.Client,
	lease VoiceCallLease,
) error {
	if client == nil {
		return errors.New("DM voice call lease store unavailable")
	}
	if lease.ConversationID == uuid.Nil || lease.CallID == uuid.Nil || lease.CallerUserID == uuid.Nil || lease.RingID != uuid.Nil || !lease.MediaAuthorized {
		return errors.New("invalid aborted DM voice call reservation")
	}
	result, err := restoreAbortedDMVoiceCallReservationScript.Run(ctx, client,
		[]string{dmVoiceCallLeaseKey(lease.ConversationID), dmVoiceCallClosedKey(lease.CallID)},
		lease.CallID.String(), lease.CallerUserID.String(), DMVoiceCallReservationTTL.Milliseconds(),
	).Int()
	if err != nil {
		return fmt.Errorf("restore aborted DM voice call reservation: %w", err)
	}
	if result != 1 {
		return ErrDMVoiceCallLeaseConflict
	}
	return nil
}
