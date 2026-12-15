package users

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	errMsgUpdateLinkPreviewPolicy = "Failed to update link preview policy"
	// linkPreviewPolicyMaxEncryptedDataBytes accommodates two complete 200-entry
	// hostname lists after E2EE framing and base64 encoding. It is intentionally
	// larger than the general encrypted-preferences limit.
	linkPreviewPolicyMaxEncryptedDataBytes = 196_608
	linkPreviewPolicyMaxRequestBodyBytes   = 256 * 1_024
	linkPreviewPolicyMaxVersion            = 2_147_483_647
)

var linkPreviewPolicyBlobConfig = e2eeBlobConfig{
	selectSQL: `SELECT encrypted_data, version, updated_at
		FROM link_preview_policies WHERE user_id = $1`,
	versionForUpdateSQL: `SELECT version FROM link_preview_policies
		WHERE user_id = $1 FOR UPDATE`,
	rotateSQL: `UPDATE link_preview_policies
		SET encrypted_data = $1, version = version + 1, updated_at = NOW()
		WHERE user_id = $2 AND version = $3
		RETURNING version`,
	jsonKey:       "link_preview_policy",
	logLabel:      "link preview policy",
	broadcastType: "link_preview_policy_updated",
}

type linkPreviewPolicyRequest struct {
	EncryptedData                 *string `json:"encrypted_data"`
	ExpectedVersion               *int    `json:"expected_version"`
	ExpectedPreferencesVersion    *int    `json:"expected_preferences_version"`
	hasExpectedPreferencesVersion bool
}

type normalizedLinkPreviewPolicyRequest struct {
	EncryptedData              string
	ExpectedVersion            int
	ExpectedPreferencesVersion *int
}

type linkPreviewPolicyVersionConflictError struct {
	CurrentVersion int
}

func (e *linkPreviewPolicyVersionConflictError) Error() string {
	return "link preview policy version conflict"
}

type linkPreviewPolicyOperationError struct {
	operation string
	cause     error
}

func (e *linkPreviewPolicyOperationError) Error() string {
	return "link preview policy " + e.operation + " failed"
}

func (e *linkPreviewPolicyOperationError) Unwrap() error {
	return e.cause
}

func decodeLinkPreviewPolicyRequest(w http.ResponseWriter, r *http.Request) (linkPreviewPolicyRequest, error) {
	r.Body = http.MaxBytesReader(w, r.Body, linkPreviewPolicyMaxRequestBodyBytes)
	decoder := json.NewDecoder(r.Body)

	var raw map[string]json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return linkPreviewPolicyRequest{}, err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		if err == nil {
			return linkPreviewPolicyRequest{}, fmt.Errorf("trailing JSON is not allowed")
		}
		return linkPreviewPolicyRequest{}, err
	}

	var req linkPreviewPolicyRequest
	for name, value := range raw {
		switch name {
		case "encrypted_data":
			if err := json.Unmarshal(value, &req.EncryptedData); err != nil {
				return linkPreviewPolicyRequest{}, err
			}
		case "expected_version":
			if err := json.Unmarshal(value, &req.ExpectedVersion); err != nil {
				return linkPreviewPolicyRequest{}, err
			}
		case "expected_preferences_version":
			req.hasExpectedPreferencesVersion = true
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return linkPreviewPolicyRequest{}, fmt.Errorf("expected_preferences_version cannot be null")
			}
			if err := json.Unmarshal(value, &req.ExpectedPreferencesVersion); err != nil {
				return linkPreviewPolicyRequest{}, err
			}
		default:
			return linkPreviewPolicyRequest{}, fmt.Errorf("unknown field %q", name)
		}
	}
	return req, nil
}

func validateLinkPreviewPolicyRequest(req linkPreviewPolicyRequest) (normalizedLinkPreviewPolicyRequest, error) {
	if req.EncryptedData == nil || *req.EncryptedData == "" {
		return normalizedLinkPreviewPolicyRequest{}, fmt.Errorf("encrypted_data must be nonempty")
	}
	if len(*req.EncryptedData) > linkPreviewPolicyMaxEncryptedDataBytes {
		return normalizedLinkPreviewPolicyRequest{}, fmt.Errorf("encrypted_data exceeds size limit")
	}
	if strings.ContainsAny(*req.EncryptedData, "\r\n") {
		return normalizedLinkPreviewPolicyRequest{}, fmt.Errorf("encrypted_data must be single-line base64")
	}
	if _, err := base64.StdEncoding.DecodeString(*req.EncryptedData); err != nil {
		return normalizedLinkPreviewPolicyRequest{}, fmt.Errorf("encrypted_data must be valid base64: %w", err)
	}
	if req.ExpectedVersion == nil || *req.ExpectedVersion < 0 ||
		*req.ExpectedVersion > linkPreviewPolicyMaxVersion {
		return normalizedLinkPreviewPolicyRequest{}, fmt.Errorf("expected_version must be nonnegative")
	}
	if req.hasExpectedPreferencesVersion {
		if req.ExpectedPreferencesVersion == nil {
			return normalizedLinkPreviewPolicyRequest{}, fmt.Errorf("expected_preferences_version must be an integer")
		}
		if *req.ExpectedVersion != 0 {
			return normalizedLinkPreviewPolicyRequest{}, fmt.Errorf("expected_preferences_version is only allowed on create")
		}
		if *req.ExpectedPreferencesVersion <= 0 ||
			*req.ExpectedPreferencesVersion > linkPreviewPolicyMaxVersion {
			return normalizedLinkPreviewPolicyRequest{}, fmt.Errorf("expected_preferences_version must be positive")
		}
	}

	return normalizedLinkPreviewPolicyRequest{
		EncryptedData:              *req.EncryptedData,
		ExpectedVersion:            *req.ExpectedVersion,
		ExpectedPreferencesVersion: req.ExpectedPreferencesVersion,
	}, nil
}

// GetLinkPreviewPolicy returns only the caller's opaque encrypted policy.
func (h *Handler) GetLinkPreviewPolicy(c *gin.Context) {
	h.getE2EEBlob(c, linkPreviewPolicyBlobConfig)
}

// UpdateLinkPreviewPolicy conditionally writes the caller's encrypted policy.
// A source preferences version is accepted only for a first-write import, so a
// stale general-preferences snapshot cannot seed this independent record.
func (h *Handler) UpdateLinkPreviewPolicy(c *gin.Context) {
	uid, err := authenticatedLinkPreviewPolicyUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return
	}

	req, err := decodeLinkPreviewPolicyRequest(c.Writer, c.Request)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid link preview policy request"})
		return
	}
	normalized, err := validateLinkPreviewPolicyRequest(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid link preview policy request"})
		return
	}

	version, err := h.writeLinkPreviewPolicy(
		c.Request.Context(), uid, middleware.TokenCredentialEpoch(c), normalized,
	)
	if err != nil {
		var conflict *linkPreviewPolicyVersionConflictError
		if errors.As(err, &conflict) {
			c.JSON(http.StatusConflict, gin.H{
				"code":            "version_conflict",
				"current_version": conflict.CurrentVersion,
			})
			return
		}
		if errors.Is(err, credepoch.ErrEpochMismatch) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
			return
		}
		var operationErr *linkPreviewPolicyOperationError
		if errors.As(err, &operationErr) {
			h.log.Error(errMsgUpdateLinkPreviewPolicy, "error_class", operationErr.operation)
		} else {
			h.log.Error(errMsgUpdateLinkPreviewPolicy, "error_class", "unknown")
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgUpdateLinkPreviewPolicy})
		return
	}

	if h.hub != nil {
		h.hub.BroadcastToUser(uid, websocket.OutgoingMessage{
			Type: linkPreviewPolicyBlobConfig.broadcastType,
			Data: map[string]interface{}{"version": version},
		})
	}
	c.JSON(http.StatusOK, gin.H{"version": version})
}

func authenticatedLinkPreviewPolicyUser(c *gin.Context) (uuid.UUID, error) {
	userID, exists := c.Get("user_id")
	if !exists {
		return uuid.Nil, errors.New("missing user id")
	}
	uid, ok := userID.(string)
	if !ok {
		return uuid.Nil, errors.New("invalid user id")
	}
	return uuid.Parse(uid)
}

// Take the rotation-compatible user lock up front. Guarding the signed family
// under that lock checks both its current epoch and live status before either
// version read. A share lock followed by a lock upgrade would break lock order.
func guardLinkPreviewPolicyWriter(ctx context.Context, tx *sql.Tx, userID uuid.UUID, tokenEpoch string) error {
	identity, ok := loginfamily.AccessIdentityFromContext(ctx)
	if !ok || identity.UserID != userID || identity.CredentialEpoch != tokenEpoch {
		return credepoch.ErrEpochMismatch
	}
	barrier, err := loginfamily.AcquireWriterBarrierTx(ctx, tx)
	if err != nil {
		return linkPreviewPolicyOperation("writer_barrier", err)
	}
	if _, err = loginfamily.LockUsersTx(ctx, tx, barrier, []uuid.UUID{userID}, loginfamily.UserNoKeyUpdate); err != nil {
		return linkPreviewPolicyOperation("lock_user", err)
	}
	if err = loginfamily.GuardLockedActorFamilyTx(ctx, tx, identity); err != nil {
		if errors.Is(err, loginfamily.ErrDenied) {
			return credepoch.ErrEpochMismatch
		}
		return linkPreviewPolicyOperation("guard_family", err)
	}
	return nil
}

func (h *Handler) writeLinkPreviewPolicy(
	ctx context.Context,
	userID uuid.UUID,
	tokenEpoch string,
	req normalizedLinkPreviewPolicyRequest,
) (version int, err error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, linkPreviewPolicyOperation("begin", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, linkPreviewPolicyOperation("rollback", rollbackErr))
		}
	}()

	if err := guardLinkPreviewPolicyWriter(ctx, tx, userID, tokenEpoch); err != nil {
		return 0, err
	}

	if req.ExpectedPreferencesVersion != nil {
		currentPreferencesVersion, sourceErr := readLinkPreviewPolicySourceVersion(ctx, tx, userID)
		if sourceErr != nil {
			return 0, linkPreviewPolicyOperation("read_preferences_version", sourceErr)
		}
		if currentPreferencesVersion != *req.ExpectedPreferencesVersion {
			currentVersion, versionErr := readLinkPreviewPolicyVersion(ctx, tx, userID)
			if versionErr != nil {
				return 0, linkPreviewPolicyOperation("read_policy_version", versionErr)
			}
			return 0, &linkPreviewPolicyVersionConflictError{CurrentVersion: currentVersion}
		}
	}

	currentVersion, err := readLinkPreviewPolicyVersion(ctx, tx, userID)
	if err != nil {
		return 0, linkPreviewPolicyOperation("read_policy_version", err)
	}
	if currentVersion != req.ExpectedVersion {
		return 0, &linkPreviewPolicyVersionConflictError{CurrentVersion: currentVersion}
	}

	if req.ExpectedVersion == 0 {
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO link_preview_policies (user_id, encrypted_data, version, updated_at)
			VALUES ($1, $2, 1, NOW())
			RETURNING version`, userID, req.EncryptedData,
		).Scan(&version); err != nil {
			return 0, linkPreviewPolicyOperation("insert", err)
		}
	} else if err := tx.QueryRowContext(ctx, linkPreviewPolicyBlobConfig.rotateSQL,
		req.EncryptedData, userID, req.ExpectedVersion,
	).Scan(&version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, &linkPreviewPolicyVersionConflictError{CurrentVersion: currentVersion}
		}
		return 0, linkPreviewPolicyOperation("update", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, linkPreviewPolicyOperation("commit", err)
	}
	return version, nil
}

func readLinkPreviewPolicySourceVersion(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (int, error) {
	var version int
	err := tx.QueryRowContext(ctx,
		`SELECT version FROM user_preferences WHERE user_id = $1`, userID,
	).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return version, nil
}

func readLinkPreviewPolicyVersion(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (int, error) {
	var version int
	err := tx.QueryRowContext(ctx, linkPreviewPolicyBlobConfig.versionForUpdateSQL, userID).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return version, nil
}

func linkPreviewPolicyOperation(operation string, cause error) error {
	return &linkPreviewPolicyOperationError{operation: operation, cause: cause}
}
