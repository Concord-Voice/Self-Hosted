package voice_test

import (
	"context"
	"strings"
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
	gorillaWS "github.com/gorilla/websocket"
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

type heldBadge struct {
	viewerID, senderID uuid.UUID
	category           presence.Category
}

// recordingDelivery records who is told what and which badges each viewer still
// shows, and never closes a socket.
type recordingDelivery struct {
	mu            sync.Mutex
	plans         []presence.DeliveryPlan
	held          map[heldBadge]bool
	disconnectAll int
}

func (d *recordingDelivery) DeliverRichPresence(_ context.Context, plan presence.DeliveryPlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.plans = append(d.plans, plan)
	for viewerID := range plan.ClearRecipients {
		delete(d.held, heldBadge{viewerID, plan.SenderID, plan.Category})
	}
	for viewerID := range plan.UpdateRecipients {
		d.held[heldBadge{viewerID, plan.SenderID, plan.Category}] = true
	}
	return nil
}

// ClearHiddenSenderBadge mirrors the hub, which clears whoever holds the badge.
func (d *recordingDelivery) ClearHiddenSenderBadge(senderID uuid.UUID, category presence.Category) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for badge := range d.held {
		if badge.senderID == senderID && badge.category == category {
			delete(d.held, badge)
		}
	}
	return nil
}

func (d *recordingDelivery) shows(viewer, sender testhelpers.TestUser, category presence.Category) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.held[heldBadge{uuid.MustParse(viewer.ID), uuid.MustParse(sender.ID), category}]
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
	delivery := &recordingDelivery{held: map[heldBadge]bool{}}
	f := newSuppressionRaceFixtureOn(ts, delivery)
	f.delivery = delivery
	f.sub.SetDisconnectAllRichPresenceClientsHookForTest(func() { f.replicaDisconnects++ })
	return f
}

func newSuppressionRaceFixtureOn(ts *testhelpers.TestServer, delivery presence.Delivery) *suppressionRaceFixture {
	f := &suppressionRaceFixture{
		gate: &hideablePresence{hidden: map[uuid.UUID]bool{}},
	}
	log := logger.New("test")
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), log)
	store := presence.NewActivityStore(ts.Redis)
	f.activity = presence.NewActivityService(
		ts.PresenceHistory,
		presence.NewActivityBuilder(ts.DB, testCallLeaseVerifier{redis: ts.Redis}, store),
		store, ts.DB, resolver, delivery, f.gate,
	)
	f.sub = voice.NewNATSSubscriber(ts.DB, log, ts.Hub, nil, ts.Redis, resolver, f.activity)
	return f
}

func (f *suppressionRaceFixture) suppress(t *testing.T, user testhelpers.TestUser) {
	t.Helper()
	require.NoError(t, f.activity.SuppressHiddenSenderActivityAlreadyGated(
		context.Background(), uuid.MustParse(user.ID)))
}

// startRaceCall starts a group call for members, who share their calls with
// friends, and returns a function that joins one of them.
func startRaceCall(
	t *testing.T, ts *testhelpers.TestServer, sub *voice.NATSSubscriber, members ...testhelpers.TestUser,
) func(user testhelpers.TestUser, second int) {
	t.Helper()
	ids := make([]string, 0, len(members))
	for _, member := range members {
		ids = append(ids, member.ID)
		_, err := ts.DB.Exec(`
			INSERT INTO user_presence_settings
				(user_id, master_enabled, private_call_tier, private_call_show_details)
			VALUES ($1, TRUE, $2, TRUE)
		`, member.ID, presence.TierFriends)
		require.NoError(t, err)
	}
	conversation, callID := ts.CreateGroupDMConversation(t, ids...), uuid.New()
	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: uuid.MustParse(conversation), CallID: callID,
			CallerUserID: uuid.MustParse(members[0].ID),
		},
		dm.DMVoiceCallLeaseTTL, true,
	))
	start := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	return func(user testhelpers.TestUser, second int) {
		sub.HandleJoined(mustJSON(t, map[string]interface{}{
			"channelId": conversation, "callId": callID.String(),
			"userId": user.ID, "username": user.Username,
			"timestamp": start.Add(time.Duration(second) * time.Second).Format(time.RFC3339Nano),
		}))
	}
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

// A reconnect deletes a hidden peer's captured badge before that peer's queued
// suppression runs, which then finds nothing stored. Everyone who holds the
// badge must still lose it, including a friend outside the call.
func TestQueuedSuppressionAfterReconnectClearsEveryBadgeHolder(t *testing.T) {
	for _, bothHide := range []bool{false, true} {
		name := "one peer hides"
		if bothHide {
			name = "two peers hide and one is suppressed inside the reconnect"
		}
		t.Run(name, func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			f := newSuppressionRaceFixture(ts)
			reconnecting := ts.CreateTestUser(t, "rp_queued_reconnecting")
			other := ts.CreateTestUser(t, "rp_queued_other")
			hidden := ts.CreateTestUser(t, "rp_queued_hidden")
			friend := ts.CreateTestUser(t, "rp_queued_friend")
			testhelpers.AddFriendship(t, ts.DB, uuid.MustParse(hidden.ID), uuid.MustParse(friend.ID))
			join := startRaceCall(t, ts, f.sub, reconnecting, other, hidden)
			join(reconnecting, 0)
			join(other, 1)
			join(hidden, 2)
			require.True(t, f.delivery.shows(friend, hidden, presence.CategoryPrivateCall))
			require.True(t, f.delivery.shows(reconnecting, hidden, presence.CategoryPrivateCall))
			f.sub.SetPrivateJoinHooksForTest(func(uuid.UUID, uuid.UUID) {
				f.gate.set(uuid.MustParse(hidden.ID), true)
				if bothHide {
					f.gate.set(uuid.MustParse(other.ID), true)
					f.suppress(t, other)
				}
			}, nil)

			join(reconnecting, 3)
			f.suppress(t, hidden)

			assert.Zero(t, f.delivery.disconnectAll)
			assert.Zero(t, f.replicaDisconnects)
			assert.False(t, f.delivery.shows(friend, hidden, presence.CategoryPrivateCall))
			assert.False(t, f.delivery.shows(reconnecting, hidden, presence.CategoryPrivateCall))
		})
	}
}

// The same case through the real hub: the friend's socket gets a clear and stays open.
func TestQueuedSuppressionAfterReconnectClearsTheFriendsSocket(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	f := newSuppressionRaceFixtureOn(ts, ts.Hub)
	reconnecting := ts.CreateTestUser(t, "rp_wire_reconnecting")
	hidden := ts.CreateTestUser(t, "rp_wire_hidden")
	friend := ts.CreateTestUser(t, "rp_wire_friend")
	testhelpers.AddFriendship(t, ts.DB, uuid.MustParse(hidden.ID), uuid.MustParse(friend.ID))
	conn := connectVoiceWireClient(t, ts, friend)
	synchronizeVoiceWireClient(t, conn)
	join := startRaceCall(t, ts, f.sub, reconnecting, hidden)
	join(reconnecting, 0)
	join(hidden, 1)
	waitForPrivateVoiceWireSender(t, conn, "rich_presence_update", hidden.ID)
	f.sub.SetPrivateJoinHooksForTest(func(uuid.UUID, uuid.UUID) {
		f.gate.set(uuid.MustParse(hidden.ID), true)
	}, nil)

	join(reconnecting, 2)
	f.suppress(t, hidden)

	waitForPrivateVoiceWireSender(t, conn, "rich_presence_clear", hidden.ID)
	synchronizeVoiceWireClient(t, conn)
}

// A viewer who lost access after receiving the badge is no longer in the
// audience the database names, but still shows the badge.
func TestHiddenSenderSuppressionClearsViewersWhoLostAccess(t *testing.T) {
	t.Run("friend of a friend, overtaken private call", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		f := newSuppressionRaceFixture(ts)
		reconnecting := ts.CreateTestUser(t, "rp_lost_reconnecting")
		sender := ts.CreateTestUser(t, "rp_lost_sender")
		link := ts.CreateTestUser(t, "rp_lost_link")
		viewer := ts.CreateTestUser(t, "rp_lost_viewer")
		senderID := uuid.MustParse(sender.ID)
		testhelpers.AddFriendship(t, ts.DB, senderID, uuid.MustParse(link.ID))
		testhelpers.AddFriendship(t, ts.DB, uuid.MustParse(link.ID), uuid.MustParse(viewer.ID))
		join := startRaceCall(t, ts, f.sub, reconnecting, sender)
		join(reconnecting, 0)
		join(sender, 1)
		require.True(t, f.delivery.shows(viewer, sender, presence.CategoryPrivateCall))
		testhelpers.SetFriendsOfFriends(t, ts.DB, senderID, false)
		var once sync.Once
		f.sub.SetVoiceLifecycleClaimedHookForTest(func(presence.Category, uuid.UUID, time.Time) {
			once.Do(func() {
				f.gate.set(senderID, true)
				f.suppress(t, sender)
			})
		})

		join(reconnecting, 2)

		assert.Zero(t, f.delivery.disconnectAll)
		assert.False(t, f.delivery.shows(viewer, sender, presence.CategoryPrivateCall))
	})
	t.Run("member of a channel that became NSFW, server voice", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		f := newSuppressionRaceFixture(ts)
		sender := ts.CreateTestUser(t, "rp_nsfw_sender")
		viewer := ts.CreateTestUser(t, "rp_nsfw_viewer")
		serverID := ts.CreateTestServer(t, sender.ID, "Race")
		ts.AddMemberToServer(t, serverID, viewer.ID, "member")
		channelID := ts.CreateVoiceChannel(t, serverID, "voice")
		_, err := ts.DB.Exec(`
			INSERT INTO user_presence_settings (user_id, master_enabled, server_voice_tier)
			VALUES ($1, TRUE, $2)
		`, sender.ID, presence.TierServers)
		require.NoError(t, err)
		start := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
		join := func(second int) {
			f.sub.HandleJoined(mustJSON(t, map[string]interface{}{
				"channelId": channelID, "userId": sender.ID, "username": sender.Username,
				"timestamp": start.Add(time.Duration(second) * time.Second).Format(time.RFC3339Nano),
			}))
		}
		join(0)
		require.True(t, f.delivery.shows(viewer, sender, presence.CategoryServerVoice))
		_, err = ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, channelID)
		require.NoError(t, err)
		f.gate.set(uuid.MustParse(sender.ID), true)

		join(1)

		assert.Zero(t, f.delivery.disconnectAll)
		assert.False(t, f.delivery.shows(viewer, sender, presence.CategoryServerVoice))
	})
}

// The audience for a hidden sender's clear is wider than the audience for the
// badge. A viewer who never had the badge must not learn from the clear that the
// sender was in a private call.
func TestHiddenSenderSuppressionTellsNobodyNew(t *testing.T) {
	for _, name := range []string{"current badge", "overtaken badge", "leaves before the suppression"} {
		t.Run(name, func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			f := newSuppressionRaceFixtureOn(ts, ts.Hub)
			reconnecting := ts.CreateTestUser(t, "rp_new_reconnecting")
			sender := ts.CreateTestUser(t, "rp_new_sender")
			member := ts.CreateTestUser(t, "rp_new_member")
			serverPeer := ts.CreateTestUser(t, "rp_new_server_peer")
			serverID := ts.CreateTestServer(t, serverPeer.ID, "Race")
			ts.AddMemberToServer(t, serverID, sender.ID, "member")
			viewer := connectVoiceWireClient(t, ts, reconnecting)
			synchronizeVoiceWireClient(t, viewer)
			strangers := []*gorillaWS.Conn{
				connectVoiceWireClient(t, ts, member), connectVoiceWireClient(t, ts, serverPeer),
			}
			for _, conn := range strangers {
				synchronizeVoiceWireClient(t, conn)
			}
			remaining := ts.CreateTestUser(t, "rp_new_remaining")
			join := startRaceCall(t, ts, f.sub, reconnecting, sender, member, remaining)
			join(reconnecting, 0)
			join(sender, 1)
			waitForPrivateVoiceWireSender(t, viewer, "rich_presence_update", sender.ID)
			var once sync.Once
			hide := func() {
				once.Do(func() {
					f.gate.set(uuid.MustParse(sender.ID), true)
					f.suppress(t, sender)
				})
			}
			switch name {
			case "overtaken badge":
				f.sub.SetVoiceLifecycleClaimedHookForTest(func(presence.Category, uuid.UUID, time.Time) { hide() })
				join(reconnecting, 2)
			case "leaves before the suppression":
				// A one-person call has no badge to refresh, which is a different path.
				join(remaining, 2)
				waitForPrivateVoiceWireSender(t, viewer, "rich_presence_update", sender.ID)
				f.gate.set(uuid.MustParse(sender.ID), true)
				leaveRaceCall(t, ts, f.sub, sender)
			default:
				hide()
			}

			waitForPrivateVoiceWireSender(t, viewer, "rich_presence_clear", sender.ID)
			for _, conn := range strangers {
				assertNoRichPresenceAbout(t, conn, sender.ID)
			}
		})
	}
}

func leaveRaceCall(
	t *testing.T, ts *testhelpers.TestServer, sub *voice.NATSSubscriber, user testhelpers.TestUser,
) {
	t.Helper()
	var conversation string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT conversation_id FROM dm_voice_participants WHERE user_id = $1`, user.ID,
	).Scan(&conversation))
	badge, found, err := presence.NewActivityStore(ts.Redis).Get(
		context.Background(), uuid.MustParse(user.ID), presence.CategoryPrivateCall)
	require.NoError(t, err)
	require.True(t, found)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId": conversation, "callId": badge.SourceToken.String(), "userId": user.ID,
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
	}))
}

// assertNoRichPresenceAbout reads conn up to the reply to a fresh probe, which
// the hub queues behind everything it sent earlier.
func assertNoRichPresenceAbout(t *testing.T, conn *gorillaWS.Conn, senderID string) {
	t.Helper()
	require.NoError(t, conn.WriteJSON(map[string]interface{}{
		"type": "connection_ready_probe", "data": map[string]interface{}{"protocol_version": 2},
	}))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(voiceWireWait)))
	for {
		var frame voiceWireEnvelope
		require.NoError(t, conn.ReadJSON(&frame))
		if frame.Type == "connection_ready" {
			return
		}
		if strings.HasPrefix(frame.Type, "rich_presence_") {
			assert.NotEqual(t, senderID, frame.Data["user_id"], frame.Type)
		}
	}
}
