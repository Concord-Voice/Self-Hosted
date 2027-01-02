package redemption

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type fakeInsertedCode struct {
	SingleUse  bool
	MaxRedeems any
}

type fakeCodeRow struct {
	id              uuid.UUID
	codeHash        string
	grantKind       string
	grantParams     []byte
	singleUse       bool
	maxRedemptions  sql.NullInt64
	redemptionCount int64
	revoked         bool
}

type fakeRedemptionState struct {
	mu       sync.Mutex
	inserted []fakeInsertedCode
	rows     map[string]*fakeCodeRow
}

type fakeRedemptionConnector struct {
	state *fakeRedemptionState
}

func (c *fakeRedemptionConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeRedemptionConn{state: c.state}, nil
}

func (c *fakeRedemptionConnector) Driver() driver.Driver { return fakeRedemptionDriver{} }

type fakeRedemptionDriver struct{}

func (fakeRedemptionDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("not used")
}

type fakeRedemptionConn struct {
	state *fakeRedemptionState
}

func (c *fakeRedemptionConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not implemented")
}
func (c *fakeRedemptionConn) Close() error              { return nil }
func (c *fakeRedemptionConn) Begin() (driver.Tx, error) { return fakeRedemptionTx{}, nil }
func (c *fakeRedemptionConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return fakeRedemptionTx{}, nil
}

func (c *fakeRedemptionConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()

	if strings.Contains(query, "INSERT INTO redemption_codes") {
		singleUse, ok := args[4].Value.(bool)
		if !ok {
			return nil, errors.New("expected bool single_use arg")
		}
		c.state.inserted = append(c.state.inserted, fakeInsertedCode{
			SingleUse:  singleUse,
			MaxRedeems: args[5].Value,
		})
		return &fakeRows{
			cols: []string{"id"},
			data: [][]driver.Value{{uuid.NewString()}},
		}, nil
	}

	if strings.Contains(query, "UPDATE redemption_codes") {
		if !strings.Contains(query, "AND (NOT single_use OR redemption_count = 0)") {
			return nil, errors.New("claim query missing single_use guard")
		}
		codeHash, _ := args[0].Value.(string)
		row, ok := c.state.rows[codeHash]
		if !ok || row.revoked {
			return &fakeRows{cols: []string{"id", "grant_kind", "grant_params"}}, nil
		}
		if row.maxRedemptions.Valid && row.redemptionCount >= row.maxRedemptions.Int64 {
			return &fakeRows{cols: []string{"id", "grant_kind", "grant_params"}}, nil
		}
		if row.singleUse && row.redemptionCount != 0 {
			return &fakeRows{cols: []string{"id", "grant_kind", "grant_params"}}, nil
		}
		row.redemptionCount++
		return &fakeRows{
			cols: []string{"id", "grant_kind", "grant_params"},
			data: [][]driver.Value{{row.id.String(), row.grantKind, row.grantParams}},
		}, nil
	}

	return nil, errors.New("unexpected query: " + query)
}

type fakeRedemptionTx struct{}

func (fakeRedemptionTx) Commit() error   { return nil }
func (fakeRedemptionTx) Rollback() error { return nil }

type fakeRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func newFakeRedemptionDB(t *testing.T, state *fakeRedemptionState) *sql.DB {
	t.Helper()
	db := sql.OpenDB(&fakeRedemptionConnector{state: state})
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestIssuer_SingleUseNilMaxRedeemsNormalizesWithoutMutatingCaller(t *testing.T) {
	state := &fakeRedemptionState{}
	db := newFakeRedemptionDB(t, state)
	iss := NewIssuer(db, NewCatalog(), nil)

	spec := IssueSpec{
		GrantKind:  "feature:custom_themes",
		Count:      2,
		SingleUse:  true,
		MaxRedeems: nil,
	}

	codes, err := iss.Issue(context.Background(), spec)
	require.NoError(t, err)
	require.Len(t, codes, 2)
	require.Nil(t, spec.MaxRedeems, "Issue must not mutate caller spec.MaxRedeems pointer")

	require.Len(t, state.inserted, 2)
	for _, row := range state.inserted {
		require.True(t, row.SingleUse)
		require.Equal(t, int64(1), row.MaxRedeems)
	}
}

func TestHandler_AdminGenerate_SingleUseAndMaxRedemptionsValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const adminSecret = "test-admin-secret-at-least-32-bytes" //nolint:gosec // test fixture

	state := &fakeRedemptionState{}
	db := newFakeRedemptionDB(t, state)
	iss := NewIssuer(db, NewCatalog(), nil)
	h := NewHandler(nil, iss, adminSecret, logger.New("test"))

	r := gin.New()
	r.POST("/api/v1/admin/redemption/codes",
		func(c *gin.Context) {
			c.Set("user_id", uuid.NewString())
			c.Next()
		},
		h.AdminGate(),
		h.Generate,
	)

	doGenerate := func(payload map[string]any) *httptest.ResponseRecorder {
		body, err := json.Marshal(payload)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/redemption/codes", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Admin-Token", adminSecret)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	rejected := []struct {
		name       string
		singleUse  bool
		maxRedeems int
	}{
		{name: "single_use true with max_redemptions 2", singleUse: true, maxRedeems: 2},
		{name: "single_use true with max_redemptions 0", singleUse: true, maxRedeems: 0},
		{name: "single_use false with max_redemptions 0", singleUse: false, maxRedeems: 0},
		{name: "single_use false with max_redemptions -1", singleUse: false, maxRedeems: -1},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			w := doGenerate(map[string]any{
				"grant_kind":      "feature:custom_themes",
				"count":           1,
				"single_use":      tc.singleUse,
				"max_redemptions": tc.maxRedeems,
			})
			require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		})
	}

	t.Run("single_use true with nil max_redemptions normalizes to 1", func(t *testing.T) {
		w := doGenerate(map[string]any{
			"grant_kind": "feature:custom_themes",
			"count":      1,
			"single_use": true,
		})
		require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
		require.Len(t, state.inserted, 1)
		require.True(t, state.inserted[0].SingleUse)
		require.Equal(t, int64(1), state.inserted[0].MaxRedeems)
	})
}

func TestEngine_ClaimCode_RejectsSingleUseWithNullCapAndExistingCount(t *testing.T) {
	const (
		hashAlreadyUsedNullCap = "hash-single-use-null-cap-count-1"
		hashFreshSingleUse     = "hash-single-use-cap-1-count-0"
	)

	state := &fakeRedemptionState{
		rows: map[string]*fakeCodeRow{
			hashAlreadyUsedNullCap: {
				id:              uuid.New(),
				codeHash:        hashAlreadyUsedNullCap,
				grantKind:       "feature:custom_themes",
				grantParams:     []byte("{}"),
				singleUse:       true,
				maxRedemptions:  sql.NullInt64{Valid: false},
				redemptionCount: 1,
			},
			hashFreshSingleUse: {
				id:              uuid.New(),
				codeHash:        hashFreshSingleUse,
				grantKind:       "feature:custom_themes",
				grantParams:     []byte("{}"),
				singleUse:       true,
				maxRedemptions:  sql.NullInt64{Int64: 1, Valid: true},
				redemptionCount: 0,
			},
		},
	}
	db := newFakeRedemptionDB(t, state)
	eng := NewEngine(db, NewCatalog(), nil)

	ctx := context.Background()
	userID := uuid.New()
	tx1, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = eng.claimCode(ctx, tx1, hashAlreadyUsedNullCap, userID)
	require.ErrorIs(t, err, ErrCodeNotValid)
	require.Equal(t, int64(1), state.rows[hashAlreadyUsedNullCap].redemptionCount)
	_ = tx1.Rollback()

	// Control: a fresh single_use row claims once and rejects the second attempt.
	tx2, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	claim, err := eng.claimCode(ctx, tx2, hashFreshSingleUse, userID)
	require.NoError(t, err)
	require.Equal(t, "feature:custom_themes", claim.grantKind)
	require.Equal(t, int64(1), state.rows[hashFreshSingleUse].redemptionCount)
	_ = tx2.Commit()

	tx3, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = eng.claimCode(ctx, tx3, hashFreshSingleUse, userID)
	require.ErrorIs(t, err, ErrCodeNotValid)
	_ = tx3.Rollback()
}
