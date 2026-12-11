package dm

import (
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyDMVoiceSoftPresenceMetadataUnit(t *testing.T) {
	userID := uuid.NewString()
	eventAt := time.Date(2026, 12, 10, 21, 5, 0, 123456000, time.UTC)
	discAt := eventAt.Add(10 * time.Second)
	expAt := discAt.Add(60 * time.Second)

	t.Run("active participant serializes connected and omits disconnect timestamps", func(t *testing.T) {
		p := dmVoiceParticipant{
			UserID:   userID,
			Username: "alice",
			JoinedAt: eventAt.Format(time.RFC3339Nano),
		}
		applyDMVoiceSoftPresenceMetadata(&p, sql.NullTime{}, sql.NullTime{}, eventAt)
		assert.Equal(t, "connected", p.ConnectionState)
		assert.Nil(t, p.DisconnectedAt)
		assert.Nil(t, p.DisconnectExpiresAt)
		assert.Equal(t, eventAt.UnixMicro(), p.EventTsUs)

		raw, err := json.Marshal(p)
		require.NoError(t, err)
		var decoded map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &decoded))
		assert.Equal(t, "connected", decoded["connection_state"])
		_, hasDisc := decoded["disconnected_at"]
		_, hasExp := decoded["disconnect_expires_at"]
		assert.False(t, hasDisc)
		assert.False(t, hasExp)
		tsVal, ok := decoded["event_ts_us"].(float64)
		require.True(t, ok)
		assert.Equal(t, float64(eventAt.UnixMicro()), tsVal)
	})

	t.Run("soft-disconnected participant serializes timestamps and event_ts_us", func(t *testing.T) {
		p := dmVoiceParticipant{
			UserID:   userID,
			Username: "bob",
			JoinedAt: eventAt.Format(time.RFC3339Nano),
		}
		applyDMVoiceSoftPresenceMetadata(
			&p,
			sql.NullTime{Time: discAt, Valid: true},
			sql.NullTime{Time: expAt, Valid: true},
			discAt,
		)
		assert.Equal(t, "soft_disconnected", p.ConnectionState)
		require.NotNil(t, p.DisconnectedAt)
		require.NotNil(t, p.DisconnectExpiresAt)
		assert.Equal(t, discAt, *p.DisconnectedAt)
		assert.Equal(t, expAt, *p.DisconnectExpiresAt)
		assert.Equal(t, discAt.UnixMicro(), p.EventTsUs)

		raw, err := json.Marshal(p)
		require.NoError(t, err)
		var decoded map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &decoded))
		assert.Equal(t, "soft_disconnected", decoded["connection_state"])
		discStr, ok := decoded["disconnected_at"].(string)
		require.True(t, ok)
		assert.Equal(t, discAt.Format(time.RFC3339Nano), discStr)
		expStr, ok := decoded["disconnect_expires_at"].(string)
		require.True(t, ok)
		assert.Equal(t, expAt.Format(time.RFC3339Nano), expStr)
	})
}
