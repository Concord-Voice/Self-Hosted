package authoritycontract

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The ledger floor. A retained fix exists only while the chain
// head is raw pending, so the device head persists the as_of of the
// device-status each call verified against, and a later private entry issued
// more than ε before it is issued_bounds on every head state.

// floorCall runs the committed device-ledger vector called name from its
// persisted heads, with the device head's floor set to floor.
func floorCall(t *testing.T, name string, floor uint64) (DeviceHead, Reason) {
	t.Helper()
	v := vectorOf(t, name, "device-ledger")
	tr, r := trustOf(t, v)
	require.Equal(t, ReasonOK, r)
	from, err := ParseDeviceHead(mustB64(t, v.PrevDeviceHead), mustB64(t, v.PrevHead))
	require.NoError(t, err)
	from.StatusAsOfMs = floor
	use, ok := ParseUse(v.Use)
	require.True(t, ok)
	_, dh, _, _, got := VerifyDeviceLedger(tr, hwOf(v.HW), from, ledgerInputOf(t, v), memOf(t, v.Mem), nowOf(t, v.NowMs), use)
	return dh, got
}

// vectorFloor returns the vector's persisted floor, the as_of of the
// device-status it serves, and the issued_at of its first device entry.
func vectorFloor(t *testing.T, name string) (floor, asOf, firstIssued uint64) {
	t.Helper()
	v := vectorOf(t, name, "device-ledger")
	from, err := ParseDeviceHead(mustB64(t, v.PrevDeviceHead), mustB64(t, v.PrevHead))
	require.NoError(t, err)
	sg, err := DecodeSigned(mustB64(t, v.DeviceStatus))
	require.NoError(t, err)
	ds, err := DecodeDeviceStatus(sg.Msg)
	require.NoError(t, err)
	require.NotEmpty(t, v.DeviceBundles)
	p, r := parseDevice(mustB64(t, v.DeviceBundles[0]))
	require.Equal(t, ReasonOK, r)
	return from.StatusAsOfMs, ds.AsOfMs, p.dr.IssuedAtMs
}

func TestDeviceHeadStatusAsOf(t *testing.T) {
	tag, fs := (&deviceHeadWire{}).spec()
	require.Equal(t, "device-head", tag)
	require.Len(t, fs, 9, "11 elements")
	require.Equal(t, "status_as_of_ms", fs[8].name, "#11")

	// Set to the verified device-status's as_of after a successful call.
	const second = "ledger/floor-on-active-head-at-status-as-of"
	floor, asOf, _ := vectorFloor(t, second)
	require.NotZero(t, floor, "the first call persisted its as_of")
	require.Greater(t, asOf, floor)
	dh, r := floorCall(t, second, floor)
	require.Equal(t, ReasonOK, r)
	require.Equal(t, asOf, dh.StatusAsOfMs)

	// Never lowered: a persisted floor above the served as_of stays.
	const first = "ledger/genesis-device"
	_, asOf, _ = vectorFloor(t, first)
	dh, r = floorCall(t, first, asOf+1)
	require.Equal(t, ReasonOK, r, "the genesis call's only entry is attached")
	require.Equal(t, asOf+1, dh.StatusAsOfMs)
	dh, r = floorCall(t, first, 0)
	require.Equal(t, ReasonOK, r)
	require.Equal(t, asOf, dh.StatusAsOfMs)

	// The field round-trips through the persisted bytes.
	d, c := dh.Bytes()
	require.NotNil(t, d)
	parsed, err := ParseDeviceHead(d, c)
	require.NoError(t, err)
	require.Equal(t, asOf, parsed.StatusAsOfMs)
}

func TestPrivateEntryBelowPersistedAsOfRefused(t *testing.T) {
	for name, head := range map[string]string{
		"ledger/private-entry-at-status-as-of":        "raw pending",
		"ledger/floor-on-active-head-at-status-as-of": "active",
	} {
		t.Run(head, func(t *testing.T) {
			floor, _, issued := vectorFloor(t, name)
			require.Equal(t, floor, issued+EpsilonMs, "the vector's private add_device is issued at T − ε")
			_, r := floorCall(t, name, floor)
			require.Equal(t, ReasonOK, r, "issued_at + ε = status_as_of_ms is admitted")
			_, r = floorCall(t, name, floor+1)
			require.Equal(t, ReasonIssuedBounds, r, "issued_at + ε < status_as_of_ms")
		})
	}

	// An attached entry keeps R1 only: its issued_at is its result's.
	const attached = "ledger/genesis-device"
	_, _, issued := vectorFloor(t, attached)
	_, r := floorCall(t, attached, issued+EpsilonMs+1)
	require.Equal(t, ReasonOK, r)
}
