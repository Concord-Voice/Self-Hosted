package channels

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCollectionReviewGroupOrderRevision binds the optimistic-order token to
// both the group identities and their persisted positions.
func TestCollectionReviewGroupOrderRevision(t *testing.T) {
	base := groupOrder{
		{id: "11111111-1111-1111-1111-111111111111", position: 0},
		{id: "22222222-2222-2222-2222-222222222222", position: 1},
	}

	baseRevision := base.revision()
	assert.Len(t, baseRevision, 64)
	assert.NotEqual(t, baseRevision, groupOrder{
		{id: base[1].id, position: 0},
		{id: base[0].id, position: 1},
	}.revision(), "reordering the same groups invalidates the previous token")
	assert.NotEqual(t, baseRevision, groupOrder{
		{id: base[0].id, position: 1},
		{id: base[1].id, position: 0},
	}.revision(), "a rank change invalidates the previous token")
}

// TestCollectionReviewGroupOrderRevisionOverLimit exposes the sentinel used to
// keep oversized historical collections readable without making them movable.
func TestCollectionReviewGroupOrderRevisionOverLimit(t *testing.T) {
	order := make(groupOrder, maxChannelGroupsPerServer+1)
	for i := range order {
		order[i] = rankedGroup{id: "11111111-1111-1111-1111-111111111111", position: i}
	}

	assert.Equal(t, "over-limit", order.revision())
}

func TestCollectionReviewRequestedGroupRank(t *testing.T) {
	rank := 4
	revision := "current"

	tests := []struct {
		name    string
		ctx     context.Context
		req     UpdateChannelGroupRequest
		want    *int
		wantErr error
	}{
		{
			name: "legacy in range is accepted as no reorder before enforcement",
			ctx:  context.Background(),
			req:  UpdateChannelGroupRequest{Position: &rank},
		},
		{
			name:    "legacy negative rank is refused before enforcement",
			ctx:     context.Background(),
			req:     UpdateChannelGroupRequest{Position: ptr(-1)},
			wantErr: errGroupDestination,
		},
		{
			name:    "legacy rank outside the fixed range is refused",
			ctx:     context.Background(),
			req:     UpdateChannelGroupRequest{Position: ptr(maxChannelGroupsPerServer)},
			wantErr: errGroupDestination,
		},
		{
			name: "enforcement retains a legacy rank for normal validation",
			ctx:  collection.WithEnforcement(context.Background()),
			req:  UpdateChannelGroupRequest{Position: &rank},
			want: &rank,
		},
		{
			name:    "negotiated move needs both rank and revision",
			ctx:     context.Background(),
			req:     UpdateChannelGroupRequest{DestinationRank: &rank},
			wantErr: errGroupDestination,
		},
		{
			name:    "negotiated move rejects a mixed legacy rank",
			ctx:     context.Background(),
			req:     UpdateChannelGroupRequest{Position: &rank, DestinationRank: &rank, OrderRevision: &revision},
			wantErr: errGroupDestination,
		},
		{
			name: "negotiated move returns its requested rank",
			ctx:  context.Background(),
			req:  UpdateChannelGroupRequest{DestinationRank: &rank, OrderRevision: &revision},
			want: &rank,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := requestedGroupRank(tc.ctx, tc.req)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			if tc.want == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, *tc.want, *got)
		})
	}
}

func TestCollectionReviewValidateAndMoveGroupOrder(t *testing.T) {
	first := "11111111-1111-1111-1111-111111111111"
	second := "22222222-2222-2222-2222-222222222222"
	order := groupOrder{{id: first, position: 0}, {id: second, position: 1}}
	revision := order.revision()

	assert.NoError(t, validateGroupMove(order, 1, &revision))
	assert.ErrorIs(t, validateGroupMove(order, -1, &revision), errGroupDestination)
	assert.ErrorIs(t, validateGroupMove(order, len(order), &revision), errGroupDestination)
	assert.ErrorIs(t, validateGroupMove(order, 1, ptr("stale")), errGroupRevision)
	assert.ErrorIs(t, validateGroupMove(make(groupOrder, maxChannelGroupsPerServer+1), 1, &revision), errGroupCapacity)

	_, updates, err := order.move(context.Background(), nil, "server", "33333333-3333-3333-3333-333333333333", 0)
	assert.ErrorIs(t, err, sql.ErrNoRows)
	assert.Empty(t, updates)
}

func ptr[T any](value T) *T { return &value }
