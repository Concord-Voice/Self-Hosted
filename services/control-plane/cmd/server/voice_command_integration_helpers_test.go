package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voicecommand"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
	"github.com/google/uuid"
	natssdk "github.com/nats-io/nats.go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mainVoiceCommandBroker(t *testing.T) (string, natssdk.JetStreamContext, context.Context) {
	t.Helper()
	url, fixture, connection := natstest.StartBrokerWithOperator(t)
	natstest.SetControlPlaneEnv(t, fixture)
	js, err := connection.JetStream(natssdk.MaxWait(time.Second))
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return url, js, ctx
}

func mainVoiceReceiptDatabase(t *testing.T) (*sql.DB, uuid.UUID) {
	t.Helper()
	db, _ := testdb.SetupTestDB(t)
	admin := testdb.AdminDB(t)
	_, err := admin.Exec(`DELETE FROM voice_command_transport`)
	require.NoError(t, err)
	generation := uuid.New()
	_, err = admin.Exec(`INSERT INTO voice_command_transport (id,generation) VALUES (TRUE,$1)`, generation)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, cleanupErr := admin.Exec(`TRUNCATE voice_command_admission, voice_command_retirement,
			voice_command_outbox, voice_command_sequence`)
		assert.NoError(t, cleanupErr)
		_, cleanupErr = admin.Exec(`INSERT INTO voice_command_sequence (id) VALUES (TRUE)`)
		assert.NoError(t, cleanupErr)
		_, cleanupErr = admin.Exec(`DELETE FROM voice_command_transport`)
		assert.NoError(t, cleanupErr)
	})
	return db, generation
}

type mainCommandOwner struct {
	Version          int               `json:"version"`
	StreamGeneration string            `json:"streamGeneration"`
	Phase            string            `json:"phase"`
	NodeBootID       *string           `json:"nodeBootId"`
	Proof            map[string]string `json:"proof,omitempty"`
	Birth            map[string]string `json:"birth,omitempty"`
}

func readMainCommandOwner(t *testing.T, js natssdk.JetStreamContext) (mainCommandOwner, uint64) {
	t.Helper()
	kv, err := js.KeyValue("VOICE_COMMAND_OWNER_V1")
	require.NoError(t, err)
	entry, err := kv.Get("authoritative")
	require.NoError(t, err)
	var owner mainCommandOwner
	require.NoError(t, json.Unmarshal(entry.Value(), &owner))
	return owner, entry.Revision()
}

func provisionMainHeldOwner(ctx context.Context, t *testing.T, db *sql.DB, url string, js natssdk.JetStreamContext) (voiceCommandOwnerRecoveryOptions, voicecommand.TransportReceipt) {
	t.Helper()
	client, err := natsclient.NewVoiceCommandClient(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	require.NoError(t, voicecommand.BootstrapTransport(ctx, db, client))
	receipt, err := voicecommand.LoadReceipt(ctx, db)
	require.NoError(t, err)
	owner, revision := readMainCommandOwner(t, js)
	require.Equal(t, "released", owner.Phase)
	require.NotEmpty(t, owner.Proof)
	boot := uuid.MustParse(ownerRecoveryTestBoot)
	bootString := boot.String()
	owner.Phase, owner.NodeBootID = "held", &bootString
	encoded, err := json.Marshal(owner)
	require.NoError(t, err)
	kv, err := js.KeyValue("VOICE_COMMAND_OWNER_V1")
	require.NoError(t, err)
	heldRevision, err := kv.Update("authoritative", encoded, revision)
	require.NoError(t, err)
	return voiceCommandOwnerRecoveryOptions{ExpectedRevision: heldRevision, ExpectedBootID: boot, ConfirmPredecessorStopped: true}, receipt
}

// ownerPool is the database owner's pool for fixtures that write owner-only
// tables.
func ownerPool(t *testing.T) *sql.DB {
	t.Helper()
	return testdb.AdminDB(t)
}
