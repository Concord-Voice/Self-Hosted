package presence_test

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type permitAllPresenceNSFW struct{}

func (permitAllPresenceNSFW) RichPresenceEmissionPermitted(context.Context, uuid.UUID) bool {
	return true
}
func (permitAllPresenceNSFW) RichPresenceEmissionState(context.Context, uuid.UUID) (bool, error) {
	return true, nil
}

func TestAuthorizeAndMinimize_NSFWServerVoiceAudience(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	require.NoError(t, testhelpers.TruncateAllTables(testhelpers.AdminDB(t)))
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "pres_nsfw_owner")
	sender := ts.CreateTestUser(t, "pres_nsfw_sender")
	ineligible := ts.CreateTestUser(t, "pres_nsfw_inelig")
	eligible := ts.CreateTestUser(t, "pres_nsfw_elig")

	serverID := ts.CreateTestServer(t, owner.ID, "Presence NSFW Server")
	for _, uid := range []string{sender.ID, ineligible.ID, eligible.ID} {
		ts.AddMemberToServer(t, serverID, uid, "member")
	}
	_, err := ts.DB.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, TRUE, TRUE, 1, 'test-sig', '0.2.0', 1, 1, NOW())`,
		eligible.ID,
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, TRUE)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = TRUE`,
		eligible.ID,
	)
	require.NoError(t, err)

	_, err = ts.DB.Exec(
		`INSERT INTO user_presence_settings (user_id, server_voice_tier, server_voice_show_details)
		 VALUES ($1, 2, TRUE)`,
		sender.ID,
	)
	require.NoError(t, err)

	nsfwChannelID := ts.CreateVoiceChannel(t, serverID, "NSFW Presence Voice")
	_, err = ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfwChannelID)
	require.NoError(t, err)

	sfwChannelID := ts.CreateVoiceChannel(t, serverID, "SFW Presence Voice")

	resolver := rbac.NewResolver(ts.DB, nil, nil)
	serverUUID := uuid.MustParse(serverID)
	senderUUID := uuid.MustParse(sender.ID)
	startedAt := int64(123)

	// Join NSFW voice channel: only eligible 18+ opted-in member is in audience.
	_, err = ts.DB.Exec(
		`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`,
		nsfwChannelID, sender.ID,
	)
	require.NoError(t, err)

	nsfwChanUUID := uuid.MustParse(nsfwChannelID)
	nsfwInput := presence.PolicyInput{
		SenderID: senderUUID,
		Category: presence.CategoryServerVoice,
		ServerVoice: &presence.ServerVoicePolicyInput{
			Context: presence.ServerVoiceContext{ServerID: serverUUID, ChannelID: nsfwChanUUID},
			Payload: presence.ServerVoicePayload{
				ServerID: serverUUID, ChannelID: nsfwChanUUID,
				ServerName: "Presence NSFW Server", ChannelName: "NSFW Presence Voice", StartedAt: &startedAt,
			},
		},
	}
	nsfwDecision, err := presence.AuthorizeAndMinimize(ctx, ts.DB, resolver, permitAllPresenceNSFW{}, nsfwInput)
	require.NoError(t, err)
	assert.True(t, nsfwDecision.Audience[uuid.MustParse(eligible.ID)])
	assert.False(t, nsfwDecision.Audience[uuid.MustParse(ineligible.ID)], "ineligible member must be excluded from NSFW voice rich presence")

	// Move to SFW voice channel: both members are in audience.
	_, err = ts.DB.Exec(`DELETE FROM voice_participants WHERE channel_id = $1 AND user_id = $2`, nsfwChannelID, sender.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`, sfwChannelID, sender.ID)
	require.NoError(t, err)

	sfwChanUUID := uuid.MustParse(sfwChannelID)
	sfwInput := presence.PolicyInput{
		SenderID: senderUUID,
		Category: presence.CategoryServerVoice,
		ServerVoice: &presence.ServerVoicePolicyInput{
			Context: presence.ServerVoiceContext{ServerID: serverUUID, ChannelID: sfwChanUUID},
			Payload: presence.ServerVoicePayload{
				ServerID: serverUUID, ChannelID: sfwChanUUID,
				ServerName: "Presence NSFW Server", ChannelName: "SFW Presence Voice", StartedAt: &startedAt,
			},
		},
	}
	sfwDecision, err := presence.AuthorizeAndMinimize(ctx, ts.DB, resolver, permitAllPresenceNSFW{}, sfwInput)
	require.NoError(t, err)
	assert.True(t, sfwDecision.Audience[uuid.MustParse(eligible.ID)])
	assert.True(t, sfwDecision.Audience[uuid.MustParse(ineligible.ID)])
}
