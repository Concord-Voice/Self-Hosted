package privacy_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/privacy"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func contractPrepare(nonce uuid.UUID) string {
	return fmt.Sprintf(`{"preview_id":"p","revision":"r","capability_version":"2","disclosure_version":"d","history_action":"keep_eligible","operation_nonce":%q,"context_decisions":[]}`, nonce)
}

func contractConfirm() string {
	return fmt.Sprintf(`{"operation_id":%q,"operation_nonce":%q,"history_action":"keep_eligible","review_revision":"r","context_decisions":[],"password":"proof"}`, uuid.New(), uuid.New())
}

func TestErasureHistoryContract_AuthenticatedRoutesRequireActor(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		call func(*privacy.Handler, *gin.Context)
	}{
		{"preview", "", (*privacy.Handler).ErasureHistoryPreview},
		{"prepare", contractPrepare(uuid.New()), (*privacy.Handler).ErasureHistoryPrepare},
		{"review", "", (*privacy.Handler).ErasureHistoryReview},
		{"cancel", fmt.Sprintf(`{"operation_id":%q}`, uuid.New()), (*privacy.Handler).ErasureHistoryCancel},
		{"confirm", contractConfirm(), (*privacy.Handler).ErasureHistoryConfirm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
			h.SetErasureHistoryService(&erasureHistoryServiceSpy{})
			c, response := newTestContext(t, tc.body, "")
			tc.call(h, c)
			assert.Equal(t, http.StatusUnauthorized, response.Code)
			assert.JSONEq(t, `{"error_code":"authentication_required"}`, response.Body.String())
		})
	}
}

func TestErasureHistoryContract_InputRefusals(t *testing.T) {
	canonical := "aabbccdd-eeff-4a11-8b22-ccddeeff0011"
	upper := strings.ToUpper(canonical)
	for _, tc := range []struct {
		name   string
		body   string
		call   func(*privacy.Handler, *gin.Context)
		status int
		want   string
	}{
		{"prepare array", "[]", (*privacy.Handler).ErasureHistoryPrepare, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"prepare uppercase exact nonce", strings.Replace(contractPrepare(uuid.MustParse(canonical)), canonical, upper, 1), (*privacy.Handler).ErasureHistoryPrepare, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"cancel missing operation", "{ }", (*privacy.Handler).ErasureHistoryCancel, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"cancel nil operation", `{"operation_id":null}`, (*privacy.Handler).ErasureHistoryCancel, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"confirm malformed object", "{", (*privacy.Handler).ErasureHistoryConfirm, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"confirm missing proof", strings.Replace(contractConfirm(), `,"password":"proof"`, "", 1), (*privacy.Handler).ErasureHistoryConfirm, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"confirm nil operation", fmt.Sprintf(`{"operation_id":"00000000-0000-0000-0000-000000000000","operation_nonce":%q,"history_action":"keep_eligible","review_revision":"r","context_decisions":[],"password":"proof"}`, uuid.New()), (*privacy.Handler).ErasureHistoryConfirm, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"confirm unapproved context", fmt.Sprintf(`{"operation_id":%q,"operation_nonce":%q,"history_action":"keep_eligible","review_revision":"r","context_decisions":[{"context_id":%q,"revision":"r","approve_retirement":false}],"password":"proof"}`, uuid.New(), uuid.New(), uuid.New()), (*privacy.Handler).ErasureHistoryConfirm, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"confirm duplicate context", fmt.Sprintf(`{"operation_id":%q,"operation_nonce":%q,"history_action":"keep_eligible","review_revision":"r","context_decisions":[{"context_id":%q,"revision":"r","approve_retirement":true},{"context_id":%q,"revision":"r","approve_retirement":true}],"password":"proof"}`, uuid.New(), uuid.New(), canonical, canonical), (*privacy.Handler).ErasureHistoryConfirm, http.StatusBadRequest, `{"error_code":"invalid_request"}`},
		{"status duplicate receipt", fmt.Sprintf(`{"operation_id":%q,"status_secret":"a","status_secret":"b"}`, uuid.New()), (*privacy.Handler).ErasureHistoryStatus, http.StatusUnauthorized, `{"error_code":"status_receipt_invalid"}`},
		{"status whitespace receipt", fmt.Sprintf(`{"operation_id":%q,"status_secret":" receipt"}`, uuid.New()), (*privacy.Handler).ErasureHistoryStatus, http.StatusUnauthorized, `{"error_code":"status_receipt_invalid"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
			h.SetErasureHistoryService(&erasureHistoryServiceSpy{})
			c, response := newTestContext(t, tc.body, "history-user")
			tc.call(h, c)
			assert.Equal(t, tc.status, response.Code)
			assert.JSONEq(t, tc.want, response.Body.String())
		})
	}
}

func TestErasureHistoryContract_ValidPrepareReturnsMatchingReceipt(t *testing.T) {
	nonce := uuid.New()
	review := erasurehistory.Review{OperationID: uuid.New(), OperationNonce: nonce, ReviewRevision: "r", Action: erasurehistory.KeepEligible, ContextDecisions: []erasurehistory.Decision{}, State: erasurehistory.Ready, StatusSecret: "receipt"}
	h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
	h.SetErasureHistoryService(&erasureHistoryServiceSpy{prepare: review})
	c, response := newTestContext(t, contractPrepare(nonce), "history-user")
	h.ErasureHistoryPrepare(c)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.Contains(t, response.Body.String(), `"status_secret":"receipt"`)
}

func TestErasureHistoryContract_RejectsInconsistentServiceReplies(t *testing.T) {
	h := privacy.NewHandler(&stubAccountDeleter{}, nil, logger.New("test"))
	h.SetErasureHistoryService(&erasureHistoryServiceSpy{review: erasurehistory.Review{State: "bad", Action: erasurehistory.KeepEligible, ContextDecisions: []erasurehistory.Decision{}}})
	c, response := newTestContext(t, "", "history-user")
	h.ErasureHistoryReview(c)
	assert.Equal(t, http.StatusServiceUnavailable, response.Code)
	assert.JSONEq(t, `{"error_code":"erasure_unavailable"}`, response.Body.String())
}
