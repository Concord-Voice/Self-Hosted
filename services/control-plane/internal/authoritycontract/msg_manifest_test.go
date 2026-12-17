package authoritycontract

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	gmRealm = "11111111-1111-4111-8111-000000000001"
	gmConv  = "22222222-2222-4222-8222-000000000002"
)

// gmIDs is n ascending canonical UUIDs starting at from.
func gmIDs(from, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", from+i)
	}
	return out
}

// gmRaw writes a `grant-manifest` without the codec, so a test can build
// bytes that Encode would refuse.
func gmRaw(epoch string, eligible, withheld, delivered []string) []byte {
	list := func(xs []string) string {
		if len(xs) == 0 {
			return "[]"
		}
		return `["` + strings.Join(xs, `","`) + `"]`
	}
	return []byte(encodedPrefix + `"grant-manifest","` + gmRealm + `","` + gmConv + `",` + epoch + `,` +
		list(eligible) + "," + list(withheld) + "," + list(delivered) + "]")
}

func TestGrantManifest(t *testing.T) {
	ids := gmIDs(1, 5)
	valid := GrantManifest{RealmID: gmRealm, ConversationID: gmConv, Epoch: 7, Eligible: ids,
		Withheld: []string{ids[1], ids[3]}, Delivered: []string{ids[0], ids[2], ids[4]}}
	b := roundTrip(t, valid)
	require.Equal(t, gmRaw("7", ids, valid.Withheld, valid.Delivered), b)
	allDelivered := GrantManifest{RealmID: gmRealm, ConversationID: gmConv, Epoch: 1, Eligible: ids, Delivered: ids}
	roundTrip(t, allDelivered)

	over := gmIDs(1, GrantManifestMembers+1)
	// want pins each set-rule case to the rule that refuses it; the layout
	// cases fail earlier, in the codec.
	const overlap, partition = "overlap", "do not partition"
	for _, c := range []struct {
		name, want string
		b          []byte
	}{
		{"eligible empty", "", gmRaw("1", nil, nil, nil)},
		{"eligible over the bound", "", gmRaw("1", over, nil, over)},
		{"withheld over the bound", "", gmRaw("1", ids, over, nil)},
		{"delivered over the bound", "", gmRaw("1", ids, nil, over)},
		{"epoch 0", "", gmRaw("0", ids, nil, ids)},
		{"eligible not ascending", "", gmRaw("1", []string{ids[1], ids[0]}, nil, []string{ids[0], ids[1]})},
		{"eligible duplicated", "", gmRaw("1", []string{ids[0], ids[0]}, nil, []string{ids[0]})},
		{"withheld not ascending", "", gmRaw("1", ids[:2], []string{ids[1], ids[0]}, nil)},
		{"delivered duplicated", "", gmRaw("1", ids[:1], nil, []string{ids[0], ids[0]})},
		{"delivered and withheld overlap", overlap, gmRaw("1", ids[:3], ids[:1], ids[:2])},
		{"an overlap that also oversizes the union", partition, gmRaw("1", ids[:2], ids[:1], ids[:2])},
		{"a member missing from both", partition, gmRaw("1", ids[:3], ids[:1], ids[1:2])},
		{"an extra member in delivered", partition, gmRaw("1", ids[:2], ids[:1], ids[1:3])},
		{"an extra member in withheld", partition, gmRaw("1", ids[:2], []string{ids[0], ids[4]}, ids[1:2])},
		{"sizes add up, an extra member replaces one", partition, gmRaw("1", ids[:2], ids[:1], ids[2:3])},
		{"withheld and delivered both empty", partition, gmRaw("1", ids[:1], nil, nil)},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := DecodeGrantManifest(c.b)
			require.ErrorIs(t, err, ErrMalformed)
			require.ErrorContains(t, err, c.want)
			_, err = Decode("grant-manifest", c.b)
			require.ErrorIs(t, err, ErrMalformed)
		})
	}

	for name, m := range map[string]GrantManifest{
		"overlap":       {RealmID: gmRealm, ConversationID: gmConv, Epoch: 1, Eligible: ids[:3], Withheld: ids[:1], Delivered: ids[:2]},
		"union missing": {RealmID: gmRealm, ConversationID: gmConv, Epoch: 1, Eligible: ids[:3], Withheld: ids[:1], Delivered: ids[1:2]},
		"union extra":   {RealmID: gmRealm, ConversationID: gmConv, Epoch: 1, Eligible: ids[:2], Withheld: ids[:1], Delivered: ids[1:3]},
	} {
		require.Nil(t, m.Encode(), "Encode refuses %s", name)
	}
}

func TestGrantManifestCap(t *testing.T) {
	ids := gmIDs(1, GrantManifestMembers)
	half := GrantManifestMembers / 2
	m := GrantManifest{RealmID: gmRealm, ConversationID: gmConv, Epoch: MaxSafeInt, Eligible: ids,
		Withheld: ids[:half], Delivered: ids[half:]}
	b := m.Encode()
	require.NotNil(t, b)
	require.LessOrEqual(t, len(b), CapGrantManifest)
	got, err := DecodeGrantManifest(b)
	require.NoError(t, err)
	require.Equal(t, b, got.Encode())

	// A body of exactly the cap passes EN5 step 1 and fails later, at parse;
	// one byte more is refused on length.
	_, err = DecodeGrantManifest(append(b, make([]byte, CapGrantManifest-len(b))...))
	require.ErrorIs(t, err, ErrMalformed)
	require.NotContains(t, err.Error(), "length", "a body at the cap is not refused on length")
	_, err = DecodeGrantManifest(append(b, make([]byte, CapGrantManifest+1-len(b))...))
	require.ErrorIs(t, err, ErrMalformed)
	require.ErrorContains(t, err, "length", "a body over the cap is refused on length, before it is parsed")
	_, err = DecodeGrantManifest([]byte(strings.Repeat("A", CapGrantManifest+1)))
	require.ErrorContains(t, err, "length")

	// Three full lists: valid layout, invalid sets, over the cap.
	full := gmRaw("1", ids, ids, ids)
	require.Greater(t, len(full), CapGrantManifest)
	_, err = DecodeGrantManifest(full)
	require.ErrorContains(t, err, "length", "refused at EN5 step 1, before parse")
}
