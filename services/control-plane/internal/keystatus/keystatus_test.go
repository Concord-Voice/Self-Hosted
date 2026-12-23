package keystatus_test

import (
	"crypto/sha512"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBoundSet(t *testing.T) {
	want := map[keystatus.Status]bool{
		keystatus.Missing:            false,
		keystatus.Unenrolled:         false,
		keystatus.Pending:            true,
		keystatus.Active:             true,
		keystatus.Blocked:            true,
		keystatus.Superseded:         false,
		keystatus.Suspended:          false,
		keystatus.Status(""):         false,
		keystatus.Status("enrolled"): false,
	}
	bound := 0
	for status, isBound := range want {
		assert.Equal(t, isBound, status.Bound(), "%q", status)
		if status.Bound() {
			bound++
		}
	}
	assert.Equal(t, 3, bound, "the bound set is pending, active and blocked")
}

func TestStatusValues(t *testing.T) {
	// The values are the wire vocabulary of key_status and the column values
	// of account_key_bindings.status.
	assert.Equal(t, []string{"missing", "unenrolled", "pending", "active", "blocked", "superseded", "suspended"},
		[]string{
			string(keystatus.Missing), string(keystatus.Unenrolled), string(keystatus.Pending),
			string(keystatus.Active), string(keystatus.Blocked), string(keystatus.Superseded),
			string(keystatus.Suspended),
		})
}

func TestEpochDigest(t *testing.T) {
	for name, epoch := range map[string]sql.NullString{
		"NULL":  {},
		"empty": {String: "", Valid: true},
	} {
		t.Run(name, func(t *testing.T) {
			got := keystatus.EpochDigest(epoch)
			require.NotNil(t, got, "a NULL epoch is the empty string, never NULL")
			assert.Empty(t, got)
		})
	}

	t.Run("set", func(t *testing.T) {
		want := sha512.Sum384([]byte("e1"))
		got := keystatus.EpochDigest(sql.NullString{String: "e1", Valid: true})
		assert.Len(t, got, 48)
		assert.Equal(t, want[:], got)
	})
}
