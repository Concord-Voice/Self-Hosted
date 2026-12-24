package database

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRuntimeRoleNames_SelfHostDatabaseIsConstant(t *testing.T) {
	group, login := RuntimeRoleNames("concord")
	assert.Equal(t, "concord_rt_7a039460d488c46aab1a70265bf960d0", group)
	assert.Equal(t, "concord_app_7a039460d488c46aab1a70265bf960d0", login)
}

func TestRuntimeRoleNames_DifferPerDatabase(t *testing.T) {
	g1, l1 := RuntimeRoleNames("concord")
	g2, l2 := RuntimeRoleNames("concord_test")
	assert.NotEqual(t, g1, g2)
	assert.NotEqual(t, l1, l2)
	assert.LessOrEqual(t, len(l1), 63, "PostgreSQL truncates identifiers past 63 bytes")
}
