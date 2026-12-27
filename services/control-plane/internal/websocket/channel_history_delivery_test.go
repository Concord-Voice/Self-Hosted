package websocket

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFilterHistoryDeliveryKeepsOnlyCurrentGrantedReaders(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	author := testdb.CreateUser(t, db)
	owner := testdb.CreateUser(t, db)
	ungranted := testdb.CreateUser(t, db)
	viewDenied := testdb.CreateUser(t, db)
	serverID, channelID, messageID := uuid.New(), uuid.New(), uuid.New()
	_, err := db.Exec(`INSERT INTO servers(id,name,owner_id) VALUES($1,'history delivery',$2)`, serverID, owner)
	require.NoError(t, err)
	roleID := uuid.New()
	_, err = db.Exec(`INSERT INTO roles(id,server_id,name,permissions,is_default) VALUES($1,$2,'member',$3,TRUE)`, roleID, serverID, channelperm.ViewTextChannels|channelperm.ReadMessageHistory)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members(server_id,user_id,role) VALUES($1,$2,'owner'),($1,$3,'member'),($1,$4,'member')`, serverID, owner, ungranted, viewDenied)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO member_roles(server_id,user_id,role_id) VALUES($1,$2,$3),($1,$4,$3)`, serverID, ungranted, roleID, viewDenied)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channels(id,server_id,name,type) VALUES($1,$2,'history','text')`, channelID, serverID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO messages(id,channel_id,user_id,content,key_version) VALUES($1,$2,$3,'ciphertext',1)`, messageID, channelID, author)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_permission_overrides(channel_id,target_type,target_id,allow,deny) VALUES($1,'user',$2,0,$3)`, channelID, viewDenied, channelperm.ViewTextChannels)
	require.NoError(t, err)

	operationID := uuid.New()
	digest := sha256.Sum256([]byte(operationID.String()))
	_, err = db.Exec(`INSERT INTO erasure_history_tracking(id) VALUES(true)`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO erasure_history_operations(operation_id,subject_id,family_id,binding,nonce,action,review_revision,scope_revision,capability_version,disclosure_version,manifest,receipt_digest,state,expires_at,receipt_expires_at,admitted_at) VALUES($1,$2,$3,$4,$5,'keep_eligible','review','scope','2','test','{}'::jsonb,$6,'erasure_in_progress',$7,$7,NOW())`, operationID, author, uuid.New(), make([]byte, 32), uuid.New(), digest[:], time.Now().Add(time.Hour))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO erasure_history_items(operation_id,kind,item_id,context_id,server_id,authored) VALUES($1,'channel',$2,$3,$4,TRUE)`, operationID, messageID, channelID, serverID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO erasure_history_reader_grants(operation_id,kind,item_id,viewer_id) VALUES($1,'channel',$2,$3),($1,'channel',$2,$4)`, operationID, messageID, owner, viewDenied)
	require.NoError(t, err)

	hub := &Hub{db: db}
	req := channelDeliveryRequest{
		serverID: serverID, channelID: channelID, historyMessageID: messageID,
		recipients: []channelDeliveryRecipient{{clientID: uuid.New(), userID: owner}, {clientID: uuid.New(), userID: ungranted}, {clientID: uuid.New(), userID: viewDenied}},
	}
	decisions := []channelDeliveryDecision{{clientID: req.recipients[0].clientID, userID: owner, allowed: true}, {clientID: req.recipients[1].clientID, userID: ungranted, allowed: true}, {clientID: req.recipients[2].clientID, userID: viewDenied, allowed: true}}
	ordinary := req
	ordinary.historyMessageID = uuid.New()
	unchanged, err := hub.filterHistoryDelivery(context.Background(), ordinary, decisions)
	require.NoError(t, err)
	require.Len(t, unchanged, 3)
	require.True(t, unchanged[1].allowed)

	out, err := hub.filterHistoryDelivery(context.Background(), req, decisions)
	require.NoError(t, err)
	require.Len(t, out, 3)
	assert.True(t, out[0].allowed, "an owner with a historical grant remains eligible")
	assert.False(t, out[1].allowed, "a current member cannot gain historical access without a grant")
	assert.False(t, out[2].allowed, "a grant cannot override the established channel-view denial")
	assert.False(t, out[1].definitive)
	assert.False(t, out[2].definitive)
}

func TestBroadcastChannelMessageMutationCarriesHistorySource(t *testing.T) {
	hub := &Hub{broadcast: make(chan BroadcastMessage, 1)}
	channelID, messageID := uuid.New(), uuid.New()
	payload := OutgoingMessage{Type: "MESSAGE_REACTION_ADD"}

	hub.BroadcastChannelMessageMutation(channelID, messageID.String(), payload)
	require.Len(t, hub.broadcast, 1)
	got := <-hub.broadcast
	assert.Equal(t, channelID, got.ChannelID)
	assert.Equal(t, messageID, got.historyMessageID)
	assert.True(t, got.RequireViewAuth)

	hub.BroadcastChannelMessageMutation(uuid.Nil, messageID.String(), payload)
	select {
	case unexpected := <-hub.broadcast:
		t.Fatalf("invalid history mutation was enqueued: %#v", unexpected)
	default:
	}
}

func TestFilterHistoryDeliveryRejectsMissingAuthority(t *testing.T) {
	hub := &Hub{}
	out, err := hub.filterHistoryDelivery(context.Background(), channelDeliveryRequest{
		historyMessageID: uuid.New(),
		recipients:       []channelDeliveryRecipient{{clientID: uuid.New(), userID: uuid.New()}},
	}, []channelDeliveryDecision{{allowed: true}})
	require.Error(t, err)
	assert.Nil(t, out)
}
