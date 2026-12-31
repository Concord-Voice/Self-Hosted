package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voicecommand"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	natssdk "github.com/nats-io/nats.go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Regression for #2624: operator recovery remains bound to the committed SQL
// receipt across verification and the held-owner CAS.
func TestRecoverVoiceCommandOwnerPreservesCommittedReceiptAcrossVerification(t *testing.T) {
	for _, tc := range []struct {
		name          string
		replaceBucket bool
		replaceStream bool
	}{
		{name: "unchanged births release exact held owner"},
		{name: "replacement command stream with original proof refuses continuity loss", replaceStream: true},
		{name: "replacement owner bucket refuses receipt adoption", replaceBucket: true},
		{name: "replacement command stream and owner bucket refuse receipt adoption", replaceBucket: true, replaceStream: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := mainVoiceReceiptDatabase(t)
			url, js, ctx := mainVoiceCommandBroker(t)
			options, receipt := provisionMainHeldOwner(ctx, t, db, url, js)
			verifier, err := natsclient.NewVoiceCommandClient(ctx, url)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, verifier.Close()) })
			require.NoError(t, verifier.Verify(ctx, receipt), "the real SQL receipt must verify before recovery starts")
			before, revision := readMainCommandOwner(t, js)
			require.Equal(t, options.ExpectedRevision, revision)
			require.Equal(t, options.ExpectedBootID.String(), *before.NodeBootID)

			gate := &verifiedOwnerGate{VoiceCommandClient: verifier, verified: make(chan struct{}), resume: make(chan struct{})}
			recovered := make(chan error, 1)
			go func() { recovered <- verifyAndRecoverVoiceOwner(ctx, gate, receipt, options) }()
			select {
			case <-gate.verified:
			case err := <-recovered:
				t.Fatalf("recovery stopped before verification: %v", err)
			case <-ctx.Done():
				t.Fatal("recovery did not verify the receipt")
			}
			if tc.replaceBucket {
				before = replaceRecoveryResources(t, js, receipt, options, before, tc.replaceStream)
				_, revision = readMainCommandOwner(t, js)
				require.Equal(t, options.ExpectedRevision, revision, "replacement must preserve the exact expected held revision")
				require.Equal(t, options.ExpectedBootID.String(), *before.NodeBootID)
			} else if tc.replaceStream {
				_ = replaceRecoveryCommandStream(t, js, receipt)
			}
			close(gate.resume)
			var recoveryErr error
			select {
			case recoveryErr = <-recovered:
			case <-ctx.Done():
				t.Fatal("recovery did not finish after the broker request was released")
			}
			after, afterRevision := readMainCommandOwner(t, js)
			if tc.replaceBucket || tc.replaceStream {
				assert.ErrorIs(t, recoveryErr, natsclient.ErrVoiceCommandContinuity,
					"operator recovery must reject replacement resource births or broker proof that differ from the committed SQL TransportReceipt")
				assert.Equal(t, before, after, "receipt mismatch must preserve the held owner and its proof")
				assert.Equal(t, "held", after.Phase, "receipt mismatch must never release ownership")
				assert.Equal(t, revision, afterRevision, "receipt mismatch must not perform the owner CAS")
			} else {
				require.NoError(t, recoveryErr)
				assert.Equal(t, "released", after.Phase)
				assert.Greater(t, afterRevision, revision, "the control must observe the real successful owner CAS")
				assert.Equal(t, before.NodeBootID, after.NodeBootID)
				assert.Equal(t, before.Proof, after.Proof)
			}
			committed, err := voicecommand.LoadReceipt(ctx, db)
			require.NoError(t, err)
			assert.Equal(t, receipt, committed, "recovery must preserve the committed SQL receipt")
		})
	}
}

func replaceRecoveryResources(t *testing.T, js natssdk.JetStreamContext, receipt voicecommand.TransportReceipt, options voiceCommandOwnerRecoveryOptions, held mainCommandOwner, replaceStream bool) mainCommandOwner {
	t.Helper()
	if replaceStream {
		held.Proof["streamCreatedAt"] = replaceRecoveryCommandStream(t, js, receipt).UTC().Format(time.RFC3339Nano)
	}
	original, err := js.StreamInfo("KV_" + natsclient.VoiceCommandOwnerBucket)
	require.NoError(t, err)
	require.NoError(t, js.DeleteKeyValue(natsclient.VoiceCommandOwnerBucket))
	replacement, err := js.AddStream(&original.Config)
	require.NoError(t, err)
	require.False(t, receipt.Identity.OwnerStoreCreatedAt.Equal(replacement.Created), "the owner bucket must have a genuinely new broker birth")
	held.Proof["ownerStoreCreatedAt"] = replacement.Created.UTC().Format(time.RFC3339Nano)
	encoded, err := json.Marshal(held)
	require.NoError(t, err)
	kv, err := js.KeyValue(natsclient.VoiceCommandOwnerBucket)
	require.NoError(t, err)
	revision, err := kv.Create(natsclient.VoiceCommandOwnerKey, encoded)
	require.NoError(t, err)
	require.LessOrEqual(t, options.ExpectedRevision, uint64(5), "fixture recovery revision must be small and bounded")
	for revision < options.ExpectedRevision {
		revision, err = kv.Update(natsclient.VoiceCommandOwnerKey, encoded, revision)
		require.NoError(t, err)
	}
	require.Equal(t, options.ExpectedRevision, revision)
	return held
}

func replaceRecoveryCommandStream(t *testing.T, js natssdk.JetStreamContext, receipt voicecommand.TransportReceipt) time.Time {
	t.Helper()
	original, err := js.StreamInfo(natsclient.VoiceCommandStream)
	require.NoError(t, err)
	require.NoError(t, js.DeleteStream(natsclient.VoiceCommandStream))
	replacement, err := js.AddStream(&original.Config)
	require.NoError(t, err)
	require.False(t, receipt.Identity.StreamCreatedAt.Equal(replacement.Created), "the command stream must have a genuinely new broker birth")
	return replacement.Created
}

// Pause between the real verification and recovery calls. This keeps the
// operation ordered without inspecting encrypted broker traffic.
type verifiedOwnerGate struct {
	*natsclient.VoiceCommandClient
	verified, resume chan struct{}
}

func (g *verifiedOwnerGate) Verify(ctx context.Context, receipt voicecommand.TransportReceipt) error {
	if err := g.VoiceCommandClient.Verify(ctx, receipt); err != nil {
		return err
	}
	close(g.verified)
	select {
	case <-g.resume:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
