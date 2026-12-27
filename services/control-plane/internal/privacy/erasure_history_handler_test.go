package privacy_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/privacy"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

// TestErasureHistory_ProductionDisabledFailsClosed proves that merely deploying
// the routes cannot enable the scoped erasure workflow. The service is only
// injected after independent reader/worker/operator qualification.
func TestErasureHistory_ProductionDisabledFailsClosed(t *testing.T) {
	operationID := uuid.New()
	nonce := uuid.New()
	contextID := uuid.New()
	decisions := fmt.Sprintf(`[{"context_id":%q,"revision":"context-r1","approve_retirement":true}]`, contextID.String())
	requests := []struct {
		name   string
		method string
		body   string
		call   func(*privacy.Handler, *gin.Context)
	}{
		{"preview", http.MethodGet, "", func(h *privacy.Handler, c *gin.Context) { h.ErasureHistoryPreview(c) }},
		{"prepare", http.MethodPost, fmt.Sprintf(`{"preview_id":"preview","revision":"r1","capability_version":"v2","disclosure_version":"d1","history_action":"keep_eligible","operation_nonce":%q,"context_decisions":%s}`, nonce, decisions), func(h *privacy.Handler, c *gin.Context) { h.ErasureHistoryPrepare(c) }},
		{"review", http.MethodGet, "", func(h *privacy.Handler, c *gin.Context) { h.ErasureHistoryReview(c) }},
		{"cancel", http.MethodPost, fmt.Sprintf(`{"operation_id":%q}`, operationID), func(h *privacy.Handler, c *gin.Context) { h.ErasureHistoryCancel(c) }},
		{"confirm", http.MethodPost, fmt.Sprintf(`{"operation_id":%q,"operation_nonce":%q,"history_action":"purge_authored","review_revision":"review-r1","context_decisions":%s,"password":"fresh-password"}`, operationID, nonce, decisions), func(h *privacy.Handler, c *gin.Context) { h.ErasureHistoryConfirm(c) }},
		{"status after logout", http.MethodPost, fmt.Sprintf(`{"operation_id":%q,"status_secret":"receipt-secret"}`, operationID), func(h *privacy.Handler, c *gin.Context) { h.ErasureHistoryStatus(c) }},
	}

	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
			userID := "history-user"
			if tc.name == "status after logout" {
				userID = ""
			}
			c, response := newTestContext(t, tc.body, userID)
			c.Request.Method = tc.method

			tc.call(h, c)

			assert.Equal(t, http.StatusServiceUnavailable, response.Code)
			assert.JSONEq(t, `{"error_code":"erasure_unavailable"}`, response.Body.String())
			assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
		})
	}
}

type erasureHistoryServiceSpy struct {
	prepareCalls int
	prepare      erasurehistory.Review
	review       erasurehistory.Review
	confirm      erasurehistory.Result
	confirmErr   error
	status       erasurehistory.Result
	statusErr    error
}

func (s *erasureHistoryServiceSpy) Preview(context.Context, loginfamily.AccessIdentity) (erasurehistory.Preview, error) {
	return erasurehistory.Preview{}, nil
}
func (s *erasureHistoryServiceSpy) Prepare(_ context.Context, _ loginfamily.AccessIdentity, _ erasurehistory.PrepareRequest) (erasurehistory.Review, error) {
	s.prepareCalls++
	return s.prepare, nil
}
func (s *erasureHistoryServiceSpy) Review(context.Context, loginfamily.AccessIdentity) (erasurehistory.Review, error) {
	return s.review, nil
}
func (s *erasureHistoryServiceSpy) Cancel(context.Context, loginfamily.AccessIdentity, erasurehistory.CancelRequest) error {
	return nil
}
func (s *erasureHistoryServiceSpy) Confirm(context.Context, loginfamily.AccessIdentity, erasurehistory.ConfirmRequest) (erasurehistory.Result, error) {
	return s.confirm, s.confirmErr
}
func (s *erasureHistoryServiceSpy) Status(context.Context, erasurehistory.StatusRequest) (erasurehistory.Result, error) {
	return s.status, s.statusErr
}

// TestErasureHistoryPrepare_InvalidInputHasNoServiceSideEffect pairs every
// rejection with the preparation call count: malformed or unauthorised choice
// material cannot reserve an operation, send email, or consume proof.
func TestErasureHistoryPrepare_InvalidInputHasNoServiceSideEffect(t *testing.T) {
	nonce := uuid.New()
	contextID := uuid.New()
	base := fmt.Sprintf(`{"preview_id":"preview","revision":"r1","capability_version":"v2","disclosure_version":"d1","history_action":"keep_eligible","operation_nonce":%q,"context_decisions":[{"context_id":%q,"revision":"context-r1","approve_retirement":true}]}`, nonce, contextID)
	for name, body := range map[string]string{
		"duplicate action":         strings.Replace(base, `"history_action":"keep_eligible"`, `"history_action":"keep_eligible","history_action":"purge_authored"`, 1),
		"unknown legacy authority": strings.TrimSuffix(base, `}`) + `,"confirmed_owned_server_ids":[]}`,
		"null nested value":        strings.Replace(base, `"revision":"context-r1"`, `"revision":null`, 1),
		"unapproved context":       strings.Replace(base, `"approve_retirement":true`, `"approve_retirement":false`, 1),
		"wrong action":             strings.Replace(base, `"keep_eligible"`, `"purge_everything"`, 1),
		"uppercase UUID":           strings.Replace(base, contextID.String(), strings.ToUpper(contextID.String()), 1),
		"trailing JSON":            base + ` {}`,
	} {
		t.Run(name, func(t *testing.T) {
			spy := &erasureHistoryServiceSpy{}
			h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
			h.SetErasureHistoryService(spy)
			c, response := newTestContext(t, body, "history-user")
			h.ErasureHistoryPrepare(c)

			assert.Equal(t, http.StatusBadRequest, response.Code)
			assert.JSONEq(t, `{"error_code":"invalid_request"}`, response.Body.String())
			assert.Zero(t, spy.prepareCalls, "invalid input must not reach the service")
		})
	}
}

func historyConfirmBody(action erasurehistory.Action) string {
	return fmt.Sprintf(`{"operation_id":%q,"operation_nonce":%q,"history_action":%q,"review_revision":"r1","context_decisions":[],"password":"proof"}`, uuid.New(), uuid.New(), action)
}

func TestErasureHistoryConfirmRefusesUnknownOrMismatchedReplies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result erasurehistory.Result
	}{
		{"unknown state", erasurehistory.Result{State: "unexpected", Action: erasurehistory.KeepEligible}},
		{"mismatched action", erasurehistory.Result{State: erasurehistory.InProgress, Action: erasurehistory.PurgeAuthored}},
		{"completed active work remains", erasurehistory.Result{State: erasurehistory.Completed, Action: erasurehistory.KeepEligible}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spy := &erasureHistoryServiceSpy{confirm: tc.result}
			h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
			h.SetErasureHistoryService(spy)
			c, response := newTestContext(t, historyConfirmBody(erasurehistory.KeepEligible), "history-user")
			h.ErasureHistoryConfirm(c)
			assert.Equal(t, http.StatusServiceUnavailable, response.Code)
			assert.JSONEq(t, `{"error_code":"erasure_unavailable"}`, response.Body.String())
		})
	}
}

func TestErasureHistoryConfirmKnownReplies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result erasurehistory.Result
		status int
	}{
		{"email", erasurehistory.Result{State: erasurehistory.EmailRequired, Action: erasurehistory.KeepEligible}, http.StatusAccepted},
		{"in progress", erasurehistory.Result{State: erasurehistory.InProgress, Action: erasurehistory.KeepEligible}, http.StatusAccepted},
		{"completed active done", erasurehistory.Result{State: erasurehistory.Completed, Action: erasurehistory.KeepEligible, ActiveDone: true}, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
			h.SetErasureHistoryService(&erasureHistoryServiceSpy{confirm: tc.result})
			c, response := newTestContext(t, historyConfirmBody(erasurehistory.KeepEligible), "history-user")
			h.ErasureHistoryConfirm(c)
			// A direct handler call skips Gin's final header flush for 204.
			c.Writer.WriteHeaderNow()
			assert.Equal(t, tc.status, response.Code)
			assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
		})
	}
}

func TestErasureHistoryStatusRefusesInvalidReceipt(t *testing.T) {
	h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
	h.SetErasureHistoryService(&erasureHistoryServiceSpy{statusErr: erasurehistory.ErrUnauthorized})
	c, response := newTestContext(t, fmt.Sprintf(`{"operation_id":%q,"status_secret":"receipt"}`, uuid.New()), "")
	h.ErasureHistoryStatus(c)
	assert.Equal(t, http.StatusUnauthorized, response.Code)
	assert.JSONEq(t, `{"error_code":"status_receipt_invalid"}`, response.Body.String())
}

func TestErasureHistoryReviewNeverReturnsPreparationReceipt(t *testing.T) {
	review := erasurehistory.Review{
		OperationID: uuid.New(), OperationNonce: uuid.New(), ReviewRevision: "r1",
		Action: erasurehistory.KeepEligible, ContextDecisions: []erasurehistory.Decision{},
		State: erasurehistory.Ready, StatusSecret: "raw-receipt",
	}
	h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
	h.SetErasureHistoryService(&erasureHistoryServiceSpy{review: review})
	c, response := newTestContext(t, "", "history-user")
	h.ErasureHistoryReview(c)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.NotContains(t, response.Body.String(), "raw-receipt")
	assert.NotContains(t, response.Body.String(), "status_secret")
}
