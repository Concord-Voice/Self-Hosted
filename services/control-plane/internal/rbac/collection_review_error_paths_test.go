package rbac_test

import (
	"context"
	"database/sql"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectionReviewOverridePagesReturnNotFoundForAbsentParents(t *testing.T) {
	ts, owner, _, _ := setupOwnerAndMember(t)
	for name, path := range map[string]string{
		"channel":  channelOverridesPath(uuid.NewString()),
		"category": categoryOverridesPath(uuid.NewString()),
	} {
		t.Run(name, func(t *testing.T) {
			w := ts.DoRequest(http.MethodGet, path+"?page=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		})
	}
}

func TestCollectionReviewOverridePagesMapParentLookupFailuresTo500(t *testing.T) {
	for _, tc := range []struct {
		name, fragment string
		category       bool
	}{
		{name: "channel", fragment: `SELECT server_id FROM channels WHERE id = $1`},
		{name: "category", fragment: `SELECT server_id FROM channel_groups WHERE id = $1`, category: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook, db := stmthook.Open(t)
			ts := testhelpers.SetupTestServerWithRouterDB(t, db)
			owner := ts.CreateTestUser(t, "collection-review-owner-"+uuid.NewString()[:8])
			serverID := ts.CreateTestServer(t, owner.ID, "Collection review lookup failure")
			var path, parentID string
			if tc.category {
				parentID = createTestCategory(t, ts, serverID, "collection-review-category")
				path = categoryOverridesPath(parentID)
			} else {
				parentID = ts.CreateTestChannel(t, serverID, "collection-review-channel")
				path = channelOverridesPath(parentID)
			}
			hook.ArmArg([]string{tc.fragment}, parentID, nil, stmthook.ErrInjected)

			w := ts.DoRequest(http.MethodGet, path+"?page=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			assert.JSONEq(t, `{"error":"Failed to fetch overrides"}`, w.Body.String())
			seen, betweenErr := hook.Report()
			require.Equal(t, 1, seen)
			require.NoError(t, betweenErr)
		})
	}
}

func TestCollectionReviewNegotiatedReadsMapPageQueryFailuresTo500(t *testing.T) {
	for _, tc := range []struct {
		name, fragment, want string
		path                 func(string) string
		seed                 func(t *testing.T, ts *testhelpers.TestServer, serverID string) string
	}{
		{
			name:     "channel overrides",
			fragment: `FROM channel_permission_overrides WHERE channel_id=$1`,
			want:     `{"error":"Failed to fetch overrides"}`,
			path:     channelOverridesPath,
			seed: func(t *testing.T, ts *testhelpers.TestServer, serverID string) string {
				return ts.CreateTestChannel(t, serverID, "collection-review-read-fault")
			},
		},
		{
			name:     "audit page",
			fragment: `FROM audit_log`,
			want:     `{"error":"Failed to fetch audit log"}`,
			path:     auditLogPath,
			seed: func(_ *testing.T, _ *testhelpers.TestServer, serverID string) string {
				return serverID
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook, db := stmthook.Open(t)
			ts := testhelpers.SetupTestServerWithRouterDB(t, db)
			owner := ts.CreateTestUser(t, "collection-review-read-owner-"+uuid.NewString()[:8])
			serverID := ts.CreateTestServer(t, owner.ID, "Collection review read failure")
			parentID := tc.seed(t, ts, serverID)
			hook.ArmArg([]string{tc.fragment}, parentID, nil, stmthook.ErrInjected)

			w := ts.DoRequest(http.MethodGet, tc.path(parentID)+"?page=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			assert.JSONEq(t, tc.want, w.Body.String())
			seen, betweenErr := hook.Report()
			require.Equal(t, 1, seen)
			require.NoError(t, betweenErr)
		})
	}
}

func TestCollectionReviewOverrideCapacityHelpersPropagateClosedTransaction(t *testing.T) {
	ts, owner, _, serverID := setupOwnerAndMember(t)
	channelID := ts.CreateTestChannel(t, serverID, "collection-review-capacity-error")
	categoryID := createTestCategory(t, ts, serverID, "collection-review-capacity-error")
	ctx := collection.WithEnforcement(context.Background())

	for _, tc := range []struct {
		name string
		call func(*sql.Tx) error
	}{
		{
			name: "channel target capacity",
			call: func(tx *sql.Tx) error {
				return rbac.EnsureChannelOverrideCapacityTx(ctx, tx, channelID, "user", owner.ID)
			},
		},
		{
			name: "category target capacity",
			call: func(tx *sql.Tx) error {
				return rbac.EnsureCategoryOverrideCapacityTx(ctx, tx, categoryID, "user", owner.ID)
			},
		},
		{
			name: "category sync capacity",
			call: func(tx *sql.Tx) error {
				return rbac.EnsureCategoryOverrideSyncCapacityTx(ctx, tx, categoryID)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := ts.DB.BeginTx(ctx, nil)
			require.NoError(t, err)
			require.NoError(t, tx.Rollback())
			require.ErrorIs(t, tc.call(tx), sql.ErrTxDone)
		})
	}
}
