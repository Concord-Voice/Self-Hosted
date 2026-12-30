package main

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestEnsureServerIdentityUsesTheAuthorityRealm(t *testing.T) {
	const warning = "realm is not the credential realm"
	db, _ := testhelpers.SetupTestDB(t)
	start := func(authority *authorityclient.Config) string {
		t.Helper()
		var out bytes.Buffer
		_, err := ensureServerIdentity(db, authority, slog.New(slog.NewTextHandler(&out, nil)))
		require.NoError(t, err)
		return out.String()
	}
	stored := func() (realm string) {
		t.Helper()
		require.NoError(t, db.QueryRow(`SELECT credential_realm::text FROM server_identity`).Scan(&realm))
		return realm
	}

	realm := uuid.NewString()
	require.NotContains(t, start(&authorityclient.Config{RealmID: realm}), warning)
	require.Equal(t, realm, stored())
	require.NotContains(t, start(nil), warning)
	require.Contains(t, start(&authorityclient.Config{RealmID: uuid.NewString()}), warning)
	require.Equal(t, realm, stored(), "the identity never changes")
}
