package graphpresence

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
)

// The prior audience an earlier committed transaction of the same operation
// stored only adds viewers, and only to an active Principal's audience.
func TestAddPriorTopologyAudience(t *testing.T) {
	principal, current, prior := uuid.New(), uuid.New(), uuid.New()
	subject := presencecapture.Subject{
		Family:        presencecapture.FamilyMemberRemove,
		Principal:     principal,
		PriorAudience: []uuid.UUID{prior, current, principal, uuid.Nil},
	}

	t.Run("active principal gains the prior viewers", func(t *testing.T) {
		plan := &Plan{hasTopology: true, topologyBefore: map[uuid.UUID]map[uuid.UUID]bool{
			principal: {current: true},
		}}
		addPriorTopologyAudience(plan, subject)
		assert.Equal(t, map[uuid.UUID]bool{current: true, prior: true}, plan.topologyBefore[principal],
			"the Principal and uuid.Nil are never viewers")
	})
	t.Run("inactive principal stays nil", func(t *testing.T) {
		plan := &Plan{hasTopology: true, topologyBefore: map[uuid.UUID]map[uuid.UUID]bool{principal: nil}}
		addPriorTopologyAudience(plan, subject)
		assert.Nil(t, plan.topologyBefore[principal], "prepareTopologyPlan rejects an audience on an inactive operation")
	})
	t.Run("no topology batch", func(t *testing.T) {
		plan := &Plan{}
		addPriorTopologyAudience(plan, subject)
		assert.Nil(t, plan.topologyBefore)
	})
	t.Run("no prior audience leaves the read untouched", func(t *testing.T) {
		plan := &Plan{hasTopology: true, topologyBefore: map[uuid.UUID]map[uuid.UUID]bool{principal: {current: true}}}
		addPriorTopologyAudience(plan, presencecapture.Subject{Principal: principal})
		assert.Equal(t, map[uuid.UUID]bool{current: true}, plan.topologyBefore[principal])
	})
}
