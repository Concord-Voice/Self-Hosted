package api

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/billing"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type recordingSeatNotifier struct {
	events []string
}

func (r *recordingSeatNotifier) NotifySeat(_ context.Context, _ uuid.UUID, event string, _ map[string]any) bool {
	r.events = append(r.events, event)
	return true
}

type noopTierChanger struct{}

func (noopTierChanger) OnTierChange(_ context.Context, _ uuid.UUID, _, _ string) error {
	return nil
}

func TestErasedSeatNotifier_ForwardsGraceFields(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	survivor := testdb.CreateUser(t, db)
	seats := &recordingSeatNotifier{}
	svc := billing.NewService(billing.Deps{DB: db, Log: logger.New("test"), Seats: seats, Changer: noopTierChanger{}})

	notify := erasedSeatNotifier(svc)
	require.NotNil(t, notify)
	notify(context.Background(), []users.ErasedSeat{
		{
			SeatID:     uuid.New(),
			Survivor:   survivor,
			Holder:     true,
			SourcePlan: billing.PlanSquadron4Mach1,
			GraceUntil: time.Now().UTC().Add(7 * 24 * time.Hour),
		},
	})
	assert.Contains(t, seats.events, billing.EventGraceStarted)
	assert.Contains(t, seats.events, billing.EventSeatUpdated)
}
