package rbac

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/stretchr/testify/assert"
)

func TestConstantsMatchChannelPerm(t *testing.T) {
	assert.Equal(t, channelperm.ViewVoiceChannels, int64(PermViewVoiceChannels))
	assert.Equal(t, channelperm.ViewTextChannels, int64(PermViewTextChannels))
	assert.Equal(t, channelperm.SendMessages, int64(PermSendMessages))
	assert.Equal(t, channelperm.ReadMessageHistory, int64(PermReadMessageHistory))
	assert.Equal(t, channelperm.Administrator, int64(PermAdministrator))
	assert.Equal(t, channelperm.ExpandedChannelDenySQL, expandedChannelDenySQL)
}
