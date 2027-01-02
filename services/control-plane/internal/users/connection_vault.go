package users

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	errMsgUpdateConnectionVault            = "Failed to update connection vault"
	errMsgDeleteConnectionVault            = "Failed to delete connection vault"
	errMsgConnectionVaultUnavailable       = "Connection vault is not available on self-hosted instances"
	connectionVaultMaxEncryptedDataBytes   = 196_608
	connectionVaultMaxRequestBodyBytes     = 256 * 1_024
	connectionVaultMaxVersion              = 2_147_483_647
	connectionVaultEnvelopePrefix          = "b1:"
	connectionVaultMinDecodedCiphertextLen = 28 // 12-byte GCM IV + 16-byte authentication tag
)

var connectionVaultBlobConfig = e2eeBlobConfig{
	selectSQL: `SELECT encrypted_data, version, updated_at
		FROM connection_vaults WHERE user_id = $1`,
	versionForUpdateSQL: `SELECT version FROM connection_vaults
		WHERE user_id = $1 FOR UPDATE`,
	rotateSQL: `UPDATE connection_vaults
		SET encrypted_data = $1, version = version + 1, updated_at = NOW()
		WHERE user_id = $2 AND version = $3
		RETURNING version`,
	jsonKey:       "connection_vault",
	logLabel:      "connection vault",
	broadcastType: "connection_vault_updated",
}

type connectionVaultRequest struct {
	EncryptedData   *string `json:"encrypted_data"`
	ExpectedVersion *int    `json:"expected_version"`
}

type normalizedConnectionVaultRequest struct {
	EncryptedData   string
	ExpectedVersion int
}

type connectionVaultVersionConflictError struct {
	CurrentVersion int
}

func (e *connectionVaultVersionConflictError) Error() string {
	return "connection vault version conflict"
}

type connectionVaultOperationError struct {
	operation string
	cause     error
}

func (e *connectionVaultOperationError) Error() string {
	return "connection vault " + e.operation + " failed"
}

func (e *connectionVaultOperationError) Unwrap() error {
	return e.cause
}

func connectionVaultOperation(operation string, cause error) error {
	return &connectionVaultOperationError{operation: operation, cause: cause}
}

func validateConnectionVaultCiphertext(data string) error {
	if data == "" {
		return errors.New("encrypted_data must be nonempty")
	}
	if len(data) > connectionVaultMaxEncryptedDataBytes {
		return errors.New("encrypted_data exceeds size limit")
	}
	if strings.ContainsAny(data, "\r\n") {
		return errors.New("encrypted_data must be single-line base64")
	}
	if !strings.HasPrefix(data, connectionVaultEnvelopePrefix) {
		return errors.New("encrypted_data must use b1: envelope prefix")
	}
	payload := strings.TrimPrefix(data, connectionVaultEnvelopePrefix)
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return fmt.Errorf("encrypted_data must be valid base64: %w", err)
	}
	if base64.StdEncoding.EncodeToString(decoded) != payload {
		return errors.New("encrypted_data must use canonical base64")
	}
	if len(decoded) < connectionVaultMinDecodedCiphertextLen {
		return errors.New("encrypted_data ciphertext too short")
	}
	return nil
}

func decodeConnectionVaultRequest(c *gin.Context) (connectionVaultRequest, error) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, connectionVaultMaxRequestBodyBytes)
	var raw map[string]json.RawMessage
	if err := c.ShouldBindBodyWithJSON(&raw); err != nil {
		return connectionVaultRequest{}, err
	}
	cached, _ := c.Get(gin.BodyBytesKey)
	body, ok := cached.([]byte)
	if !ok || !json.Valid(body) {
		return connectionVaultRequest{}, fmt.Errorf("expected a single JSON document")
	}

	var req connectionVaultRequest
	for name, value := range raw {
		switch name {
		case "encrypted_data":
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return connectionVaultRequest{}, errors.New("encrypted_data cannot be null")
			}
			if err := json.Unmarshal(value, &req.EncryptedData); err != nil {
				return connectionVaultRequest{}, err
			}
		case "expected_version":
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return connectionVaultRequest{}, errors.New("expected_version cannot be null")
			}
			if err := json.Unmarshal(value, &req.ExpectedVersion); err != nil {
				return connectionVaultRequest{}, err
			}
		default:
			return connectionVaultRequest{}, fmt.Errorf("unknown field %q", name)
		}
	}
	return req, nil
}

func validateConnectionVaultRequest(req connectionVaultRequest) (normalizedConnectionVaultRequest, error) {
	if req.EncryptedData == nil {
		return normalizedConnectionVaultRequest{}, errors.New("encrypted_data is required")
	}
	if err := validateConnectionVaultCiphertext(*req.EncryptedData); err != nil {
		return normalizedConnectionVaultRequest{}, err
	}
	if req.ExpectedVersion == nil || *req.ExpectedVersion < 0 ||
		*req.ExpectedVersion >= connectionVaultMaxVersion {
		return normalizedConnectionVaultRequest{}, errors.New("expected_version must be nonnegative and below max version")
	}
	return normalizedConnectionVaultRequest{
		EncryptedData:   *req.EncryptedData,
		ExpectedVersion: *req.ExpectedVersion,
	}, nil
}

func parseDeleteExpectedVersion(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("expected_version is required")
	}
	version, err := strconv.Atoi(raw)
	if err != nil || version <= 0 || version > connectionVaultMaxVersion {
		return 0, errors.New("expected_version must be a positive integer")
	}
	if strconv.Itoa(version) != raw {
		return 0, errors.New("expected_version must be canonical base-10")
	}
	return version, nil
}

func (h *Handler) requireCVNetConnectionVault(c *gin.Context) bool {
	if config.IsSelfHostedInstance(h.instanceType) {
		c.JSON(http.StatusForbidden, gin.H{
			"error": errMsgConnectionVaultUnavailable,
			"code":  "connection_vault_unavailable",
		})
		return false
	}
	return true
}

// GetConnectionVault returns only the caller's opaque encrypted CVNet connection vault.
func (h *Handler) GetConnectionVault(c *gin.Context) {
	if !h.requireCVNetConnectionVault(c) {
		return
	}
	h.getE2EEBlob(c, connectionVaultBlobConfig)
}

// UpdateConnectionVault conditionally writes the caller's opaque encrypted CVNet connection vault.
func (h *Handler) UpdateConnectionVault(c *gin.Context) {
	if !h.requireCVNetConnectionVault(c) {
		return
	}
	uid, err := authenticatedLinkPreviewPolicyUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return
	}

	req, err := decodeConnectionVaultRequest(c)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid connection vault request"})
		return
	}
	normalized, err := validateConnectionVaultRequest(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid connection vault request"})
		return
	}

	version, err := h.writeConnectionVault(
		c.Request.Context(), uid, middleware.TokenCredentialEpoch(c), normalized,
	)
	if err != nil {
		h.respondConnectionVaultWriteError(c, err, errMsgUpdateConnectionVault)
		return
	}

	if h.hub != nil {
		h.hub.BroadcastToUser(uid, websocket.OutgoingMessage{
			Type: connectionVaultBlobConfig.broadcastType,
			Data: map[string]interface{}{"version": version},
		})
	}
	c.JSON(http.StatusOK, gin.H{"version": version})
}

// DeleteConnectionVault conditionally deletes the caller's CVNet connection vault using CAS.
func (h *Handler) DeleteConnectionVault(c *gin.Context) {
	if !h.requireCVNetConnectionVault(c) {
		return
	}
	uid, err := authenticatedLinkPreviewPolicyUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return
	}

	expectedVersionValues := c.Request.URL.Query()["expected_version"]
	if len(expectedVersionValues) != 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid connection vault delete request"})
		return
	}
	expectedVersion, err := parseDeleteExpectedVersion(expectedVersionValues[0])
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid connection vault delete request"})
		return
	}

	if err := h.deleteConnectionVault(
		c.Request.Context(), uid, middleware.TokenCredentialEpoch(c), expectedVersion,
	); err != nil {
		h.respondConnectionVaultWriteError(c, err, errMsgDeleteConnectionVault)
		return
	}

	if h.hub != nil {
		h.hub.BroadcastToUser(uid, websocket.OutgoingMessage{
			Type: connectionVaultBlobConfig.broadcastType,
			Data: map[string]interface{}{"version": 0},
		})
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (h *Handler) respondConnectionVaultWriteError(c *gin.Context, err error, failMsg string) {
	var conflict *connectionVaultVersionConflictError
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
	var operationErr *connectionVaultOperationError
	if errors.As(err, &operationErr) {
		h.log.Error(failMsg, "error_class", operationErr.operation)
	} else {
		h.log.Error(failMsg, "error_class", "unknown")
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
}

func (h *Handler) writeConnectionVault(
	ctx context.Context,
	userID uuid.UUID,
	tokenEpoch string,
	req normalizedConnectionVaultRequest,
) (version int, err error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, connectionVaultOperation("begin", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, connectionVaultOperation("rollback", rollbackErr))
		}
	}()

	if err := guardLinkPreviewPolicyWriter(ctx, tx, userID, tokenEpoch); err != nil {
		if errors.Is(err, credepoch.ErrEpochMismatch) {
			return 0, err
		}
		return 0, connectionVaultOperation("guard_writer", err)
	}

	currentVersion, err := readConnectionVaultVersion(ctx, tx, userID)
	if err != nil {
		return 0, connectionVaultOperation("read_version", err)
	}
	if currentVersion != req.ExpectedVersion {
		return 0, &connectionVaultVersionConflictError{CurrentVersion: currentVersion}
	}

	if req.ExpectedVersion == 0 {
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO connection_vaults (user_id, encrypted_data, version, updated_at)
			VALUES ($1, $2, 1, NOW())
			RETURNING version`, userID, req.EncryptedData,
		).Scan(&version); err != nil {
			return 0, connectionVaultOperation("insert", err)
		}
	} else if err := tx.QueryRowContext(ctx, connectionVaultBlobConfig.rotateSQL,
		req.EncryptedData, userID, req.ExpectedVersion,
	).Scan(&version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, &connectionVaultVersionConflictError{CurrentVersion: currentVersion}
		}
		return 0, connectionVaultOperation("update", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, connectionVaultOperation("commit", err)
	}
	return version, nil
}

func (h *Handler) deleteConnectionVault(
	ctx context.Context,
	userID uuid.UUID,
	tokenEpoch string,
	expectedVersion int,
) (err error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return connectionVaultOperation("begin", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, connectionVaultOperation("rollback", rollbackErr))
		}
	}()

	if err := guardLinkPreviewPolicyWriter(ctx, tx, userID, tokenEpoch); err != nil {
		if errors.Is(err, credepoch.ErrEpochMismatch) {
			return err
		}
		return connectionVaultOperation("guard_writer", err)
	}

	currentVersion, err := readConnectionVaultVersion(ctx, tx, userID)
	if err != nil {
		return connectionVaultOperation("read_version", err)
	}
	if currentVersion == 0 || currentVersion != expectedVersion {
		return &connectionVaultVersionConflictError{CurrentVersion: currentVersion}
	}

	res, err := tx.ExecContext(ctx,
		`DELETE FROM connection_vaults WHERE user_id = $1 AND version = $2`,
		userID, expectedVersion,
	)
	if err != nil {
		return connectionVaultOperation("delete", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return connectionVaultOperation("delete_rows_affected", err)
	}
	if affected != 1 {
		return &connectionVaultVersionConflictError{CurrentVersion: currentVersion}
	}

	if err := tx.Commit(); err != nil {
		return connectionVaultOperation("commit", err)
	}
	return nil
}

func readConnectionVaultVersion(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (int, error) {
	var version int
	err := tx.QueryRowContext(ctx, connectionVaultBlobConfig.versionForUpdateSQL, userID).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return version, nil
}
