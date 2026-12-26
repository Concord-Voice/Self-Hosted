package privacy

import (
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// The wire types retain UUID spellings until validation. Decoding directly to
// uuid.UUID accepts non-canonical spellings, which would let a client create
// distinct byte representations of the same decision in downstream systems
// even though the protocol defines one canonical representation.
type erasureHistoryDecisionJSON struct {
	ContextID         string `json:"context_id"`
	Revision          string `json:"revision"`
	ApproveRetirement bool   `json:"approve_retirement"`
}

type erasureHistoryPrepareJSON struct {
	PreviewID         string                       `json:"preview_id"`
	Revision          string                       `json:"revision"`
	CapabilityVersion string                       `json:"capability_version"`
	DisclosureVersion string                       `json:"disclosure_version"`
	Action            erasurehistory.Action        `json:"history_action"`
	OperationNonce    string                       `json:"operation_nonce"`
	ContextDecisions  []erasureHistoryDecisionJSON `json:"context_decisions"`
}

type erasureHistoryCancelJSON struct {
	OperationID string `json:"operation_id"`
}

type erasureHistoryConfirmJSON struct {
	OperationID      string                       `json:"operation_id"`
	OperationNonce   string                       `json:"operation_nonce"`
	Action           erasurehistory.Action        `json:"history_action"`
	ReviewRevision   string                       `json:"review_revision"`
	ContextDecisions []erasureHistoryDecisionJSON `json:"context_decisions"`
	Password         string                       `json:"password"` //nolint:gosec // request-only proof
	MFACode          string                       `json:"mfa_code,omitempty"`
	EmailToken       string                       `json:"email_token,omitempty"`
}

type erasureHistoryStatusJSON struct {
	OperationID  string `json:"operation_id"`
	StatusSecret string `json:"status_secret"`
}

func bindErasureHistoryPrepare(c *gin.Context) (erasurehistory.PrepareRequest, error) {
	var body erasureHistoryPrepareJSON
	if err := decodeErasureHistoryJSONObject(c.Request, c.Writer, &body); err != nil {
		return erasurehistory.PrepareRequest{}, err
	}
	nonce, err := canonicalErasureHistoryUUID(body.OperationNonce, true)
	if err != nil || body.PreviewID == "" || body.Revision == "" || body.CapabilityVersion == "" ||
		body.DisclosureVersion == "" || !validErasureHistoryAction(body.Action) {
		return erasurehistory.PrepareRequest{}, errInvalidErasureHistoryJSON
	}
	decisions, err := erasureHistoryDecisions(body.ContextDecisions)
	if err != nil {
		return erasurehistory.PrepareRequest{}, err
	}
	return erasurehistory.PrepareRequest{
		PreviewID: body.PreviewID, Revision: body.Revision, CapabilityVersion: body.CapabilityVersion,
		DisclosureVersion: body.DisclosureVersion, Action: body.Action, OperationNonce: nonce,
		ContextDecisions: decisions,
	}, nil
}

func bindErasureHistoryCancel(c *gin.Context) (erasurehistory.CancelRequest, error) {
	var body erasureHistoryCancelJSON
	if err := decodeErasureHistoryJSONObject(c.Request, c.Writer, &body); err != nil {
		return erasurehistory.CancelRequest{}, err
	}
	operationID, err := canonicalErasureHistoryUUID(body.OperationID, false)
	if err != nil {
		return erasurehistory.CancelRequest{}, err
	}
	return erasurehistory.CancelRequest{OperationID: operationID}, nil
}

func bindErasureHistoryConfirm(c *gin.Context) (erasurehistory.ConfirmRequest, error) {
	var body erasureHistoryConfirmJSON
	if err := decodeErasureHistoryJSONObject(c.Request, c.Writer, &body); err != nil {
		return erasurehistory.ConfirmRequest{}, err
	}
	operationID, err := canonicalErasureHistoryUUID(body.OperationID, false)
	if err != nil {
		return erasurehistory.ConfirmRequest{}, err
	}
	nonce, err := canonicalErasureHistoryUUID(body.OperationNonce, true)
	if err != nil || body.ReviewRevision == "" || body.Password == "" || !validErasureHistoryAction(body.Action) {
		return erasurehistory.ConfirmRequest{}, errInvalidErasureHistoryJSON
	}
	decisions, err := erasureHistoryDecisions(body.ContextDecisions)
	if err != nil {
		return erasurehistory.ConfirmRequest{}, err
	}
	return erasurehistory.ConfirmRequest{
		OperationID: operationID, OperationNonce: nonce, Action: body.Action, ReviewRevision: body.ReviewRevision,
		ContextDecisions: decisions, Password: body.Password, MFACode: body.MFACode, EmailToken: body.EmailToken,
	}, nil
}

func bindErasureHistoryStatus(c *gin.Context) (erasurehistory.StatusRequest, error) {
	var body erasureHistoryStatusJSON
	if err := decodeErasureHistoryJSONObject(c.Request, c.Writer, &body); err != nil {
		return erasurehistory.StatusRequest{}, err
	}
	operationID, err := canonicalErasureHistoryUUID(body.OperationID, false)
	if err != nil || body.StatusSecret == "" || strings.TrimSpace(body.StatusSecret) != body.StatusSecret {
		return erasurehistory.StatusRequest{}, errInvalidErasureHistoryJSON
	}
	return erasurehistory.StatusRequest{OperationID: operationID, StatusSecret: body.StatusSecret}, nil
}

func erasureHistoryDecisions(raw []erasureHistoryDecisionJSON) ([]erasurehistory.Decision, error) {
	if raw == nil || len(raw) > erasurehistory.MaxContexts {
		return nil, errInvalidErasureHistoryJSON
	}
	decisions := make([]erasurehistory.Decision, len(raw))
	for index, decision := range raw {
		contextID, err := canonicalErasureHistoryUUID(decision.ContextID, false)
		if err != nil || strings.TrimSpace(decision.Revision) == "" || !decision.ApproveRetirement {
			return nil, errInvalidErasureHistoryJSON
		}
		decisions[index] = erasurehistory.Decision{
			ContextID: contextID, Revision: decision.Revision, ApproveRetirement: true,
		}
	}
	if !validErasureHistoryDecisions(decisions) {
		return nil, errInvalidErasureHistoryJSON
	}
	return decisions, nil
}

func canonicalErasureHistoryUUID(raw string, requireV4 bool) (uuid.UUID, error) {
	parsed, err := uuid.Parse(raw)
	if err != nil || parsed == uuid.Nil || parsed.String() != raw || (requireV4 && (parsed.Version() != 4 || parsed.Variant() != uuid.RFC4122)) {
		return uuid.Nil, errInvalidErasureHistoryJSON
	}
	return parsed, nil
}
