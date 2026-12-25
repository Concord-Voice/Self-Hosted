package api

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
)

type recordingDMConversationBroadcaster struct {
	called         bool
	returnValue    bool
	conversationID uuid.UUID
	excludeUser    *uuid.UUID
	message        websocket.OutgoingMessage
}

func (r *recordingDMConversationBroadcaster) BroadcastToDMParticipantsExceptContext(
	_ context.Context,
	conversationID uuid.UUID,
	excludeUser *uuid.UUID,
	msg websocket.OutgoingMessage,
) bool {
	r.called = true
	r.conversationID = conversationID
	r.excludeUser = excludeUser
	r.message = msg
	return r.returnValue
}

func TestNewDMConversationNotifier(t *testing.T) {
	assert.Nil(t, newDMConversationNotifier(nil))

	rec := &recordingDMConversationBroadcaster{returnValue: true}
	notifier := newDMConversationNotifier(rec)
	require.NotNil(t, notifier)

	convID := uuid.New()
	name := "Squad"
	iconURL := "/api/v1/media/dm-icons/" + convID.String()
	notifier.BroadcastDMConversationUpdated(context.Background(), convID, &name, &iconURL)

	assert.True(t, rec.called)
	assert.Equal(t, convID, rec.conversationID)
	assert.Nil(t, rec.excludeUser, "all current participants must receive dm_conversation_updated")
	assert.Equal(t, "dm_conversation_updated", rec.message.Type)
	data := rec.message.Data
	require.NotNil(t, data)
	assert.Equal(t, convID.String(), data["conversation_id"])
	assert.Equal(t, &name, data["name"])
	assert.Equal(t, &iconURL, data["icon_url"])

	// When BroadcastToDMParticipantsExceptContext returns false, notifier logs
	// and returns without panicking.
	failedRec := &recordingDMConversationBroadcaster{returnValue: false}
	failedNotifier := newDMConversationNotifier(failedRec)
	failedNotifier.BroadcastDMConversationUpdated(context.Background(), convID, &name, &iconURL)
	assert.True(t, failedRec.called)
}
