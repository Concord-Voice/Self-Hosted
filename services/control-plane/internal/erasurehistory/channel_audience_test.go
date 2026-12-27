package erasurehistory

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type channelAudienceFixture struct {
	operationFixture
	message uuid.UUID
	file    uuid.UUID
	owner   uuid.UUID
	later   uuid.UUID
}

func newChannelAudienceFixture(t *testing.T) channelAudienceFixture {
	t.Helper()
	f := newOperationFixture(t)
	owner := testdb.CreateUser(t, f.db)
	later := testdb.CreateUser(t, f.db)
	serverID := uuid.New()
	channel := uuid.New()
	_, err := f.db.Exec(`INSERT INTO servers(id,name,owner_id) VALUES($1,'peer-owned',$2)`, serverID, owner)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO server_members(server_id,user_id,role) VALUES($1,$2,'owner'),($1,$3,'member'),($1,$4,'member')`, serverID, owner, f.actor.UserID, later)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO channels(id,server_id,name,type) VALUES($1,$2,'history','text')`, channel, serverID)
	require.NoError(t, err)

	for _, user := range []uuid.UUID{owner, f.actor.UserID} {
		_, err := f.db.Exec(`INSERT INTO channel_keys(channel_id,user_id,wrapped_key,key_version) VALUES($1,$2,'fixture-key',1)`, channel, user)
		require.NoError(t, err)
	}
	message := uuid.New()
	_, err = f.db.Exec(`INSERT INTO messages(id,channel_id,user_id,content,key_version,e2ee_format) VALUES($1,$2,$3,'fixture',1,NULL)`, message, channel, f.actor.UserID)
	require.NoError(t, err)
	file := uuid.New()
	_, err = f.db.Exec(`INSERT INTO media_files(id,uploader_id,file_type,media_tier,mime_type,file_size,storage_key,key_version,channel_id,e2ee_format)
		VALUES($1,$2,'file',2,'application/octet-stream',1,$3,1,$4,NULL)`, file, f.actor.UserID, "channel-history/"+file.String(), channel)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO message_attachments(message_id,file_id) VALUES($1,$2)`, message, file)
	require.NoError(t, err)
	return channelAudienceFixture{f, message, file, owner, later}
}

func canReadChannelItem(t *testing.T, f channelAudienceFixture, kind string, item, viewer uuid.UUID) bool {
	t.Helper()
	var allowed bool
	require.NoError(t, f.db.QueryRow(`SELECT erasure_history_can_read($1,$2,$3)`, kind, item, viewer).Scan(&allowed))
	return allowed
}

func TestChannelAudienceKeepAndPurgeRespectOriginalKeyHolders(t *testing.T) {
	for _, action := range []Action{KeepEligible, PurgeAuthored} {
		t.Run(string(action), func(t *testing.T) {
			f := newChannelAudienceFixture(t)
			review := prepareForAction(t, f.operationFixture, action)
			confirmReady(t, f.operationFixture, review)

			if action == KeepEligible {
				assert.True(t, canReadChannelItem(t, f, "channel", f.message, f.owner))
				assert.True(t, canReadChannelItem(t, f, "file", f.file, f.owner))
				assert.False(t, canReadChannelItem(t, f, "channel", f.message, f.later))
				assert.False(t, canReadChannelItem(t, f, "file", f.file, f.later))
				return
			}
			assert.False(t, canReadChannelItem(t, f, "channel", f.message, f.owner))
			assert.False(t, canReadChannelItem(t, f, "file", f.file, f.owner))
			assert.False(t, canReadChannelItem(t, f, "channel", f.message, f.actor.UserID))
			assert.False(t, canReadChannelItem(t, f, "file", f.file, f.actor.UserID))
		})
	}
}
