package websocket

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type typingTestChecker struct {
	canSend bool
	sendErr error
	readers []string
	readErr error
}

func (c *typingTestChecker) HasChannelPermission(context.Context, string, string, string, int64) (bool, error) {
	return false, c.sendErr
}

func (c *typingTestChecker) HasChannelPermissionsUncached(context.Context, string, string, string, ...int64) (bool, error) {
	return c.canSend, c.sendErr
}

func (c *typingTestChecker) FilterReadableUserIDsForChannelFresh(_ context.Context, _, _ string, candidates []string) ([]string, error) {
	if c.readErr != nil {
		return nil, c.readErr
	}
	allowed := make(map[string]struct{}, len(c.readers))
	for _, id := range c.readers {
		allowed[id] = struct{}{}
	}
	out := make([]string, 0, len(candidates))
	for _, cand := range candidates {
		if _, ok := allowed[cand]; ok {
			out = append(out, cand)
		}
	}
	return out, nil
}

func TestTypingSenderGate_TimedOutAndUnauthorizedDenied(t *testing.T) {
	serverID, channelID, senderID, readerID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	future := time.Now().UTC().Add(10 * time.Minute)
	past := time.Now().UTC().Add(-10 * time.Minute)

	t.Run("timed out sender produces no decisions", func(t *testing.T) {
		hub := NewHub(openScriptedRowsDB(t, []string{"timed_out_until", "joined_at"}, [][]driver.Value{{future, past}}, nil), nil, nil)
		checker := &typingTestChecker{canSend: true, readers: []string{readerID.String()}}
		decisions, hadFailure := hub.checkTypingDeliveryPermissions(t.Context(), channelDeliveryRequest{
			serverID:         serverID,
			channelID:        channelID,
			viewPerm:         channelperm.ViewTextChannels,
			senderGateUserID: senderID,
			recipients:       []channelDeliveryRecipient{{clientID: uuid.New(), userID: readerID}},
		}, checker)
		assert.False(t, hadFailure)
		assert.Empty(t, decisions)
	})

	t.Run("sender without SEND produces no decisions", func(t *testing.T) {
		hub := NewHub(openScriptedRowsDB(t, []string{"timed_out_until", "joined_at"}, [][]driver.Value{{nil, past}}, nil), nil, nil)
		checker := &typingTestChecker{canSend: false, readers: []string{readerID.String()}}
		decisions, hadFailure := hub.checkTypingDeliveryPermissions(t.Context(), channelDeliveryRequest{
			serverID:         serverID,
			channelID:        channelID,
			viewPerm:         channelperm.ViewTextChannels,
			senderGateUserID: senderID,
			recipients:       []channelDeliveryRecipient{{clientID: uuid.New(), userID: readerID}},
		}, checker)
		assert.False(t, hadFailure)
		assert.Empty(t, decisions)
	})

	t.Run("resolver error fails closed without definitive denial", func(t *testing.T) {
		hub := NewHub(openScriptedRowsDB(t, []string{"timed_out_until", "joined_at"}, [][]driver.Value{{nil, past}}, nil), nil, nil)
		checker := &typingTestChecker{sendErr: errors.New("db down")}
		decisions, hadFailure := hub.checkTypingDeliveryPermissions(t.Context(), channelDeliveryRequest{
			serverID:         serverID,
			channelID:        channelID,
			viewPerm:         channelperm.ViewTextChannels,
			senderGateUserID: senderID,
			recipients:       []channelDeliveryRecipient{{clientID: uuid.New(), userID: readerID}},
		}, checker)
		assert.False(t, hadFailure)
		assert.Empty(t, decisions)
	})
}

func TestTypingReadersGate_ViewOnlyRecipientStaysSubscribed(t *testing.T) {
	serverID, channelID := uuid.New(), uuid.New()
	senderID, readerID, viewOnlyID := uuid.New(), uuid.New(), uuid.New()
	past := time.Now().UTC().Add(-10 * time.Minute)
	hub := NewHub(openScriptedRowsDB(t, []string{"timed_out_until", "joined_at"}, [][]driver.Value{{nil, past}}, nil), nil, nil)
	readerClient := newTestClient(hub, readerID)
	viewOnlyClient := newTestClient(hub, viewOnlyID)
	hub.clients[readerClient.ID] = readerClient
	hub.clients[viewOnlyClient.ID] = viewOnlyClient
	hub.channelSubscriptions[channelID] = map[uuid.UUID]bool{readerClient.ID: true, viewOnlyClient.ID: true}
	readerClient.Channels[channelID] = true
	viewOnlyClient.Channels[channelID] = true

	checker := &typingTestChecker{canSend: true, readers: []string{readerID.String()}}
	decisions, _ := hub.checkTypingDeliveryPermissions(t.Context(), channelDeliveryRequest{
		kind:             channelDeliveryBroadcast,
		serverID:         serverID,
		channelID:        channelID,
		viewPerm:         channelperm.ViewTextChannels,
		senderGateUserID: senderID,
		recipients: []channelDeliveryRecipient{
			{clientID: readerClient.ID, userID: readerID},
			{clientID: viewOnlyClient.ID, userID: viewOnlyID},
		},
	}, checker)
	hub.applyBroadcastDeliveryResult(channelDeliveryResult{
		kind:      channelDeliveryBroadcast,
		channelID: channelID,
		data:      []byte(`{"type":"typing"}`),
		decisions: markDecisionsNonDefinitive(decisions),
	})

	require.Len(t, readerClient.Send, 1, "reader must receive typing frame")
	assert.Empty(t, viewOnlyClient.Send, "view-only recipient must not receive typing frame")
	assert.True(t, hub.channelSubscriptions[channelID][viewOnlyClient.ID], "view-only recipient must stay subscribed for live messages")
}
