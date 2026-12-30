package voice

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/busmac"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func ingressTestKeyring(t *testing.T) *busmac.Keyring {
	t.Helper()
	spec := "test:" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, busmac.MinKeyBytes))
	ring, err := busmac.ParseKeyring(spec)
	require.NoError(t, err)
	return ring
}

func signedLifecycleGate(t *testing.T, s *NATSSubscriber, next func(string, []byte)) func(string, []byte) {
	t.Helper()
	s.SetBusMAC(ingressTestKeyring(t))
	gate := s.gateVoiceLifecycle(next)
	return func(subject string, body []byte) {
		frame, err := s.busMAC.Sign(busmac.FamilyLifecycle, subject, body, time.Now())
		require.NoError(t, err)
		gate(subject, frame)
	}
}

func signedTierReport(t *testing.T, s *NATSSubscriber, body []byte) []byte {
	t.Helper()
	frame, err := s.busMAC.Sign(busmac.FamilyTelemetry, natsSubjectVoiceTierViolation, body, time.Now())
	require.NoError(t, err)
	return frame
}

func TestLifecycleProofBeforeDispatch(t *testing.T) {
	s := gatedVoiceSubscriber()
	body := roomPayload(uuid.NewString())
	var got [][]byte
	classes := map[string]int{}
	s.ingressShedObservedHook = func(class string) { classes[class]++ }
	gate := s.gateVoiceLifecycle(func(_ string, b []byte) { got = append(got, b) })
	ring := ingressTestKeyring(t)
	frame, err := ring.Sign(busmac.FamilyLifecycle, natsSubjectVoiceJoined, body, time.Now())
	require.NoError(t, err)
	gate(natsSubjectVoiceJoined, frame) // No verification keys installed.
	s.SetBusMAC(ring)
	gate(natsSubjectVoiceJoined, body)
	gate(natsSubjectVoiceLeft, frame)
	gate(natsSubjectVoiceJoined, signedTierReport(t, s, body))
	stale, err := ring.Sign(busmac.FamilyLifecycle, natsSubjectVoiceJoined, body, time.Now().Add(-busmac.MaxPastSkew-time.Second))
	require.NoError(t, err)
	gate(natsSubjectVoiceJoined, stale)
	require.Empty(t, got)
	require.Equal(t, map[string]int{"origin_proof": 5}, classes)
	gate(natsSubjectVoiceJoined, frame)
	require.Equal(t, [][]byte{body}, got)
}

func TestTierReportRequiresTelemetryProof(t *testing.T) {
	d := newTierViolationDoor(t)
	body := []byte(tierViolationPayload(uuid.NewString(), "audio_ptime_below_tier"))
	d.s.admitTierViolation(body)
	wrong, err := d.s.busMAC.Sign(busmac.FamilyLifecycle, natsSubjectVoiceTierViolation, body, time.Now())
	require.NoError(t, err)
	d.s.admitTierViolation(wrong)
	require.Equal(t, map[string]int{"origin_proof": 2}, d.classes)
	require.Zero(t, d.sink.count())
}

func TestJoinedBudgetIsIndependent(t *testing.T) {
	s := gatedVoiceSubscriber()
	var seen []string
	gate := signedLifecycleGate(t, s, func(subject string, _ []byte) { seen = append(seen, subject) })
	room := uuid.NewString()
	for range voiceJoinBudgetBurst {
		require.True(t, s.voiceJoinBudget.Allow(room))
	}
	gate(natsSubjectVoiceJoined, roomPayload(room))
	gate(natsSubjectVoiceHeartbeat, roomPayload(room))
	gate(natsSubjectVoiceRoomEmpty, roomPayload(room))
	gate(natsSubjectVoiceJoined, roomPayload(uuid.NewString()))
	require.Equal(t, []string{natsSubjectVoiceHeartbeat, natsSubjectVoiceRoomEmpty, natsSubjectVoiceJoined}, seen)
}

func TestLifecycleSubscribeRequiresKeyring(t *testing.T) {
	for _, keys := range []*busmac.Keyring{nil, {}} {
		subscriber := &NATSSubscriber{}
		subscriber.SetBusMAC(keys)
		require.ErrorContains(t, subscriber.Subscribe(), "signing keyring is required")
		require.Nil(t, subscriber.lifecycleDispatcher)
	}
}
