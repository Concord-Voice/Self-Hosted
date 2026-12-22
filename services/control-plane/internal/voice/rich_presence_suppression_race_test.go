package voice_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hideablePresence permits every sender until set hides one.
type hideablePresence struct {
	mu     sync.Mutex
	hidden map[uuid.UUID]bool
}

func (p *hideablePresence) set(userID uuid.UUID, hidden bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hidden[userID] = hidden
}

func (p *hideablePresence) RichPresenceEmissionPermitted(_ context.Context, userID uuid.UUID) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.hidden[userID]
}

func (p *hideablePresence) RichPresenceEmissionState(ctx context.Context, userID uuid.UUID) (bool, error) {
	return p.RichPresenceEmissionPermitted(ctx, userID), nil
}

// recordingDelivery records who is told what, and never closes a socket.
type recordingDelivery struct {
	mu            sync.Mutex
	plans         []presence.DeliveryPlan
	disconnectAll int
}

func (d *recordingDelivery) DeliverRichPresence(_ context.Context, plan presence.DeliveryPlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.plans = append(d.plans, plan)
	return nil
}

func (d *recordingDelivery) DisconnectRichPresenceClients(context.Context, map[uuid.UUID]bool) error {
	return nil
}

func (d *recordingDelivery) DisconnectAllRichPresenceClients(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.disconnectAll++
	return nil
}

func (d *recordingDelivery) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.plans, d.disconnectAll = nil, 0
}

// clearedFor returns every viewer told to drop senderID's badge for category.
func (d *recordingDelivery) clearedFor(senderID uuid.UUID, category presence.Category) map[uuid.UUID]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	cleared := make(map[uuid.UUID]bool)
	for _, plan := range d.plans {
		if plan.SenderID != senderID || plan.Category != category {
			continue
		}
		for viewerID := range plan.ClearRecipients {
			cleared[viewerID] = true
		}
	}
	return cleared
}

type suppressionRaceFixture struct {
	sub                *voice.NATSSubscriber
	activity           *presence.ActivityService
	delivery           *recordingDelivery
	gate               *hideablePresence
	replicaDisconnects int
}

func newSuppressionRaceFixture(ts *testhelpers.TestServer) *suppressionRaceFixture {
	f := &suppressionRaceFixture{
		delivery: &recordingDelivery{},
		gate:     &hideablePresence{hidden: map[uuid.UUID]bool{}},
	}
	log := logger.New("test")
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), log)
	store := presence.NewActivityStore(ts.Redis)
	f.activity = presence.NewActivityService(
		ts.PresenceHistory,
		presence.NewActivityBuilder(ts.DB, testCallLeaseVerifier{redis: ts.Redis}, store),
		store, ts.DB, resolver, f.delivery, f.gate,
	)
	f.sub = voice.NewNATSSubscriber(ts.DB, log, ts.Hub, nil, ts.Redis, resolver, f.activity)
	f.sub.SetDisconnectAllRichPresenceClientsHookForTest(func() { f.replicaDisconnects++ })
	return f
}

// One participant's reconnect advances the lifecycle of everyone in the call
// before each peer is republished. A peer who goes offline or invisible in that
// window is suppressed while its stored generation is already superseded. That
// must clear the peer's own viewers, and must not disconnect the whole replica.
func TestHiddenPeerSuppressionDuringPrivateCallReconnectClearsOnlyItsViewers(t *testing.T) {
	for _, test := range []struct {
		name         string
		afterClaim   bool
		returnsFirst bool
	}{
		{name: "before the reconnect claims the call"},
		{name: "after the reconnect claims the call", afterClaim: true},
		{name: "before the claim, and the peer is visible again", returnsFirst: true},
		{name: "after the claim, and the peer is visible again", afterClaim: true, returnsFirst: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			f := newSuppressionRaceFixture(ts)
			sub, delivery, gate := f.sub, f.delivery, f.gate
			store := presence.NewActivityStore(ts.Redis)

			reconnecting := ts.CreateTestUser(t, "rp_race_reconnecting")
			peer := ts.CreateTestUser(t, "rp_race_peer")
			// A group member who is not in the call may still hold the badge from
			// before it left, so a superseded generation has to reach it too.
			watcher := ts.CreateTestUser(t, "rp_race_watcher")
			conversation := ts.CreateGroupDMConversation(t, reconnecting.ID, peer.ID, watcher.ID)
			callID := uuid.New()
			_, err := ts.DB.Exec(`
				INSERT INTO user_presence_settings
					(user_id, master_enabled, private_call_tier, private_call_show_details)
				VALUES ($1, TRUE, $3, TRUE), ($2, TRUE, $3, TRUE)
			`, reconnecting.ID, peer.ID, presence.TierOff)
			require.NoError(t, err)
			require.NoError(t, dm.RefreshDMVoiceCallLease(
				context.Background(), ts.Redis,
				dm.VoiceCallLease{
					ConversationID: uuid.MustParse(conversation), CallID: callID,
					CallerUserID: uuid.MustParse(reconnecting.ID),
				},
				dm.DMVoiceCallLeaseTTL, true,
			))
			joinedAt := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
			join := func(user testhelpers.TestUser, at time.Time) {
				sub.HandleJoined(mustJSON(t, map[string]interface{}{
					"channelId": conversation, "callId": callID.String(),
					"userId": user.ID, "username": user.Username,
					"timestamp": at.Format(time.RFC3339Nano),
				}))
			}
			join(reconnecting, joinedAt)
			join(peer, joinedAt.Add(time.Second))
			peerID := uuid.MustParse(peer.ID)
			_, found, err := store.Get(context.Background(), peerID, presence.CategoryPrivateCall)
			require.NoError(t, err)
			require.True(t, found, "the peer must have a published badge to suppress")
			delivery.reset()
			f.replicaDisconnects = 0

			var suppressErr error
			suppressed := false
			suppressPeer := func() {
				if suppressed {
					return
				}
				suppressed = true
				gate.set(peerID, true)
				// The gate stripes are hashed, so the peer can share the
				// reconnecting sender's stripe. Production then runs the two in
				// order; calling the gated body directly keeps the overlap that
				// every other pair of users can hit.
				suppressErr = f.activity.SuppressHiddenSenderActivityAlreadyGated(context.Background(), peerID)
				if test.returnsFirst {
					gate.set(peerID, false)
				}
			}
			if test.afterClaim {
				sub.SetVoiceLifecycleClaimedHookForTest(func(presence.Category, uuid.UUID, time.Time) {
					suppressPeer()
				})
			} else {
				sub.SetPrivateJoinHooksForTest(func(uuid.UUID, uuid.UUID) { suppressPeer() }, nil)
			}
			join(reconnecting, joinedAt.Add(2*time.Second))

			require.True(t, suppressed, "the suppression must run inside the reconnect")
			require.NoError(t, suppressErr)
			assert.Zero(t, delivery.disconnectAll, "suppressing one peer must not disconnect the replica")
			assert.Zero(t, f.replicaDisconnects, "the reconnect must not disconnect the replica")
			cleared := delivery.clearedFor(peerID, presence.CategoryPrivateCall)
			assert.True(t, cleared[uuid.MustParse(reconnecting.ID)], "the peer's viewer must drop the badge")
			if test.afterClaim {
				assert.True(t, cleared[uuid.MustParse(watcher.ID)],
					"a member who left the call may still hold the superseded badge")
			}
			_, found, err = store.Get(context.Background(), peerID, presence.CategoryPrivateCall)
			require.NoError(t, err)
			assert.Equal(t, test.returnsFirst, found, "only a visible peer is published again")
		})
	}
}

// A server voice sender who rejoins while hidden, before the queued suppression
// has run, still has the older badge stored. The rejoin must clear that badge's
// viewers, not disconnect the whole replica.
func TestHiddenServerVoiceRejoinClearsOnlyItsViewers(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newSuppressionRaceFixture(ts)
	sender := ts.CreateTestUser(t, "rp_race_sender")
	viewer := ts.CreateTestUser(t, "rp_race_viewer")
	serverID := ts.CreateTestServer(t, sender.ID, "Race")
	ts.AddMemberToServer(t, serverID, viewer.ID, "member")
	channelID := ts.CreateVoiceChannel(t, serverID, "voice")
	_, err := ts.DB.Exec(`
		INSERT INTO user_presence_settings (user_id, master_enabled, server_voice_tier)
		VALUES ($1, TRUE, $2)
	`, sender.ID, presence.TierServers)
	require.NoError(t, err)
	joinedAt := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	join := func(at time.Time) {
		f.sub.HandleJoined(mustJSON(t, map[string]interface{}{
			"channelId": channelID, "userId": sender.ID, "username": sender.Username,
			"timestamp": at.Format(time.RFC3339Nano),
		}))
	}
	join(joinedAt)
	require.Len(t, f.delivery.plans, 1, "the viewer must hold a badge first")
	f.delivery.reset()
	senderID := uuid.MustParse(sender.ID)
	f.gate.set(senderID, true)

	join(joinedAt.Add(time.Second))

	assert.Zero(t, f.delivery.disconnectAll)
	assert.Zero(t, f.replicaDisconnects)
	assert.Equal(t, map[uuid.UUID]bool{uuid.MustParse(viewer.ID): true},
		f.delivery.clearedFor(senderID, presence.CategoryServerVoice))
}
