package messages

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/stretchr/testify/assert"
)

func TestHistoryMessageAndReplyAuthorProjection(t *testing.T) {
	format := "message-v1"
	username := sql.NullString{String: "live", Valid: true}
	display := sql.NullString{String: "Live User", Valid: true}
	avatar := sql.NullString{String: "https://avatar.test/live", Valid: true}
	for _, tc := range []struct {
		name                    string
		departed                bool
		format                  *string
		wantID, wantUsername    string
		wantDisplay, wantAvatar *string
	}{
		{"existing profile", false, nil, "author", "live", &display.String, &avatar.String},
		{"departed legacy", true, nil, "", "Deleted account", nil, nil},
		{"departed formatted", true, &format, "author", "Deleted account", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := models.MessageWithUser{Message: models.Message{UserID: "author", E2EEFormat: tc.format}}
			applyMessageAuthorProjection(&message, username, display, avatar, tc.departed)
			assert.Equal(t, tc.wantID, message.UserID)
			assert.Equal(t, tc.departed, message.AuthorDeleted)
			assert.Equal(t, tc.wantUsername, message.Username)
			assert.Equal(t, tc.wantDisplay, message.DisplayName)
			assert.Equal(t, tc.wantAvatar, message.AvatarURL)

			pin := dmPinnedMessage{UserID: "author", E2EEFormat: tc.format}
			pin.setAuthor(username, display, avatar, tc.departed)
			assert.Equal(t, tc.wantID, pin.UserID)
			assert.Equal(t, tc.wantUsername, pin.Username)
			assert.Equal(t, tc.wantDisplay, pin.DisplayName)
			assert.Equal(t, tc.wantAvatar, pin.AvatarURL)
			assert.Equal(t, tc.departed, pin.AuthorDeleted)

			reply := models.RepliedToSummary{UserID: "author", E2EEFormat: tc.format}
			setReplyAuthor(&reply, username, display, tc.departed)
			assert.Equal(t, tc.wantID, reply.UserID)
			assert.Equal(t, tc.departed, reply.AuthorDeleted)
			assert.Equal(t, tc.wantUsername, reply.Username)
			assert.Equal(t, tc.wantDisplay, reply.DisplayName)
		})
	}
}
