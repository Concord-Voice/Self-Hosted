package rbac

import (
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func permBits(ps ...Permission) Permission {
	var out Permission
	for _, p := range ps {
		out |= p
	}
	return out
}

func permBit(n uint) Permission { return Permission(1) << n }

func TestVoiceOnlyChannelPermissions_Literal(t *testing.T) {
	assert.Equal(t, Permission(0xE103F0200), VoiceOnlyChannelPermissions)
	assert.Equal(t, ChannelOverridablePermissions, VoiceOnlyChannelPermissions|TextChannelOverridablePermissions)
	assert.Zero(t, VoiceOnlyChannelPermissions&TextChannelOverridablePermissions, "voice-only bits are not text bits")
}

// TestLinkedChatPermissions_Table pins mapping T (spec §6.1) with literal bit
// numbers, so a change to the permission constants cannot move both sides.
func TestLinkedChatPermissions_Table(t *testing.T) {
	const serverBit = Permission(1) << 6 // PermInvite: server-scope, never a channel bit
	const serverBit2 = Permission(1) << 7

	cases := []struct {
		name   string
		parent Permission
		want   Permission
	}{
		{"view voice, history and send map to view text", permBits(permBit(9), permBit(10), permBit(11), permBit(12)), permBits(permBit(10), permBit(11), permBit(12))},
		{"no view voice drops every channel bit", permBits(permBit(10), permBit(11), permBit(12)), 0},
		{"view voice without view text grants view text", permBits(permBit(9), permBit(11), permBit(12)), permBits(permBit(10), permBit(11), permBit(12))},
		{"voice-only bits are dropped, view text is added", permBits(permBit(9), permBit(16), permBit(17)), permBits(permBit(10))},
		{"administrator keeps bit 62 and gains view text", permBit(62), permBits(permBit(62), permBit(10))},
		{"no bits at all", 0, 0},
		{"server bits survive with view voice", permBits(serverBit, serverBit2, permBit(9), permBit(16)), permBits(serverBit, serverBit2, permBit(10))},
		{"server bits survive without view voice", permBits(serverBit, serverBit2, permBit(10), permBit(11), permBit(16)), permBits(serverBit, serverBit2)},
		{"view voice alone", permBit(9), permBit(10)},
		{"every channel bit but view voice leaves none", ChannelOverridablePermissions &^ PermViewVoiceChannels, 0},
		{"manage channels survives with view voice", permBits(permBit(9), permBit(3)), permBits(permBit(3), permBit(10))},
		{"any-rank sub-bits are dropped with their bases", permBits(permBit(9), permBit(11), permBit(18), permBit(19), permBit(20), permBit(33), permBit(34), permBit(35)), permBits(permBit(10), permBit(11))},
		{"a lone any-rank sub-bit is dropped", permBits(permBit(9), permBit(35)), permBit(10)},
		{"any-rank bits without view voice leave none", permBits(permBit(12), permBit(33), permBit(35)), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, LinkedChatPermissions(tc.parent), fmt.Sprintf("parent=%#x", int64(tc.parent)))
		})
	}

	t.Run("owner permissions", func(t *testing.T) {
		got := LinkedChatPermissions(OwnerPermissions)
		assert.True(t, got.Has(PermViewTextChannels))
		assert.Zero(t, got&VoiceOnlyChannelPermissions, "no voice-only bit reaches a chat")
		assert.Zero(t, got&Permission(0xE00000000), "no any-rank bit reaches a chat")
		assert.Equal(t, OwnerPermissions&^VoiceOnlyChannelPermissions, got)
	})

	t.Run("never adds a bit other than bit 10", func(t *testing.T) {
		for _, parent := range []Permission{0, permBit(9), permBit(10), ChannelOverridablePermissions, ConcretePermissions, OwnerPermissions} {
			added := LinkedChatPermissions(parent) &^ parent
			assert.Zero(t, added&^PermViewTextChannels, "parent=%#x", int64(parent))
		}
	})
}

func TestChannelLinkMemo_RoundTripAndMiss(t *testing.T) {
	m := newChannelLinkMemo(8)
	_, ok := m.get("c1", "s1")
	assert.False(t, ok, "a cold memo has nothing")

	m.put("chat", "s1", "voice")
	m.put("plain", "s1", "")
	parent, ok := m.get("chat", "s1")
	assert.True(t, ok)
	assert.Equal(t, "voice", parent)
	parent, ok = m.get("plain", "s1")
	assert.True(t, ok, "an unlinked channel is a hit with an empty parent")
	assert.Equal(t, "", parent)
}

func TestChannelLinkMemo_OtherServerIgnored(t *testing.T) {
	m := newChannelLinkMemo(8)
	m.put("chat", "serverA", "voice")
	_, ok := m.get("chat", "serverB")
	assert.False(t, ok, "an entry stored for server A is a miss for server B")
	parent, ok := m.get("chat", "serverA")
	assert.True(t, ok, "CONTROL: the owning server still hits")
	assert.Equal(t, "voice", parent)
}

func TestChannelLinkMemo_ResetsAtCap(t *testing.T) {
	m := newChannelLinkMemo(2)
	m.put("a", "s", "")
	m.put("b", "s", "")
	require.Len(t, m.entries, 2)
	m.put("c", "s", "")
	assert.Len(t, m.entries, 1, "a third put at cap 2 replaces the map, then stores")
	_, ok := m.get("c", "s")
	assert.True(t, ok)
	_, ok = m.get("a", "s")
	assert.False(t, ok)

	t.Run("rewriting an existing key at cap does not reset", func(t *testing.T) {
		m := newChannelLinkMemo(2)
		m.put("a", "s", "")
		m.put("b", "s", "")
		m.put("a", "s", "v")
		assert.Len(t, m.entries, 2)
		parent, _ := m.get("a", "s")
		assert.Equal(t, "v", parent)
	})

	t.Run("the memo stays bounded under many puts", func(t *testing.T) {
		m := newChannelLinkMemo(16)
		for i := 0; i < 1000; i++ {
			m.put(fmt.Sprintf("c%d", i), "s", "")
			require.LessOrEqual(t, len(m.entries), 16)
		}
	})

	t.Run("production cap", func(t *testing.T) {
		assert.Equal(t, 65536, channelLinkMemoMax)
		assert.Equal(t, channelLinkMemoMax, NewResolver(nil, nil, nil).links.limit)
	})
}

func TestChannelLinkMemo_NilSafe(t *testing.T) {
	var m *channelLinkMemo
	assert.NotPanics(t, func() { m.put("c", "s", "v") })
	_, ok := m.get("c", "s")
	assert.False(t, ok)
}

func TestChannelLinkMemo_ConcurrentUse(t *testing.T) {
	m := newChannelLinkMemo(32)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				id := fmt.Sprintf("c%d-%d", g, i)
				m.put(id, "s", "p")
				m.get(id, "s")
			}
		}(g)
	}
	wg.Wait()
	assert.LessOrEqual(t, len(m.entries), 32)
}
