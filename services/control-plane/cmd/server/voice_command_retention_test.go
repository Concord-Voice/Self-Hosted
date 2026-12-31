package main

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voicecommand"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	natssdk "github.com/nats-io/nats.go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A finished command leaves the broker and then PostgreSQL. A pending one stays
// in both through lag and a restart between every step.
func TestFinishedVoiceCommandLeavesBothStoresAndPendingWorkSurvivesRestart(t *testing.T) {
	db := mainOutboxDatabase(t)
	url, js, parent := mainVoiceCommandBroker(t)
	client, err := natsclient.NewVoiceCommandClient(parent, url)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	require.NoError(t, voicecommand.BootstrapTransport(parent, db, client))

	// Each call is a fresh worker process that runs until the stores agree.
	workUntil := func(published, retired int64) {
		t.Helper()
		ctx, cancel := context.WithCancel(parent)
		wait := startVoiceCommandOutboxWorker(ctx, db, url, logger.NewWithWriter(io.Discard))
		assert.Eventually(t, func() bool {
			var p, r int64
			err := db.QueryRow(`SELECT last_published_sequence, retired_through_sequence FROM voice_command_sequence`).Scan(&p, &r)
			return err == nil && p == published && r == retired
		}, 8*time.Second, 10*time.Millisecond)
		waitMainOutboxWorker(t, cancel, wait)
	}
	requireStores := func(first, last uint64, firstRow, rows int) {
		t.Helper()
		info, err := js.StreamInfo(voicecommand.StreamName)
		require.NoError(t, err)
		assert.Equal(t, first, info.State.FirstSeq)
		assert.Equal(t, last, info.State.LastSeq)
		var stored, lowest int
		require.NoError(t, db.QueryRow(`SELECT count(*), min(sequence) FROM voice_command_outbox`).Scan(&stored, &lowest))
		assert.Equal(t, rows, stored)
		assert.Equal(t, firstRow, lowest)
	}
	sweep := func() {
		t.Helper()
		_, err := voicecommand.SweepRetired(t.Context(), db)
		require.NoError(t, err)
	}

	enqueueMainOutboxCommands(t, db, 3)
	workUntil(3, 0)
	_, err = js.AddConsumer(voicecommand.StreamName, &natssdk.ConsumerConfig{
		Durable: "voice-enforcement-v1", AckPolicy: natssdk.AckExplicitPolicy, DeliverPolicy: natssdk.DeliverAllPolicy,
		AckWait: 30 * time.Second, MaxAckPending: 1, MaxDeliver: -1, FilterSubject: "voice.commands.v1"})
	require.NoError(t, err)
	subscription, err := js.PullSubscribe("voice.commands.v1", "voice-enforcement-v1", natssdk.Bind(voicecommand.StreamName, "voice-enforcement-v1"))
	require.NoError(t, err)
	acknowledge := func(count int) {
		t.Helper()
		for range count {
			messages, err := subscription.Fetch(1, natssdk.MaxWait(time.Second))
			require.NoError(t, err)
			require.Len(t, messages, 1)
			require.NoError(t, messages[0].AckSync())
		}
	}

	sweep()
	requireStores(1, 3, 1, 3)
	acknowledge(2)
	sweep()
	requireStores(1, 3, 1, 3) // acknowledged, but no removal is recorded yet
	workUntil(3, 2)
	requireStores(3, 3, 1, 3) // gone from the broker; a crash here leaves the rows for the next pass
	sweep()
	requireStores(3, 3, 3, 1)

	// The kept command is still the predecessor that the next append needs.
	enqueueMainOutboxCommands(t, db, 1)
	workUntil(4, 2)
	requireStores(3, 4, 3, 2)
	acknowledge(2)
	workUntil(4, 3)
	sweep()
	requireStores(4, 4, 4, 1)
}
