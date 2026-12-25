package emojis

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const errMsgRollbackEmojiTx = "Failed to roll back emoji transaction"

type updateEmojiRequest struct {
	Name    string `json:"name"`
	MFACode string `json:"mfa_code"`
}

type deletedEmojiRow struct {
	name           string
	storageKey     string
	storageBackend *string
}

// CreateEmoji uploads, processes, and registers a new custom emoji for a server.
// POST /api/v1/servers/:id/emojis
func (h *Handler) CreateEmoji(c *gin.Context) {
	serverUUID, ok := parseCanonicalUUID(c.Param(paramServerID))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidServerID})
		return
	}
	serverID := serverUUID.String()

	store, ok := h.resolveTier1WriteStore(c)
	if !ok {
		return
	}

	userID := c.GetString(ctxKeyUserID)
	if !h.requireManageServerPrecheck(c, serverID, userID) {
		return
	}

	name, mfaCode, raw, ok := h.parseEmojiUploadForm(c)
	if !ok {
		return
	}

	processed, ok := h.processEmojiUpload(c, raw)
	if !ok {
		return
	}

	confirm, ok := h.chargeEmojiGate(c, serverUUID, userID, mfaCode)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	emoji, outcome, err := h.createEmojiTx(ctx, createEmojiParams{
		store:      store,
		serverID:   serverID,
		userID:     userID,
		tokenEpoch: middleware.TokenCredentialEpoch(c),
		name:       name,
		processed:  processed,
		confirm:    confirm,
	})
	if err != nil {
		if rErr := stepup.RefundIfBusy(ctx, err, confirm.charged); rErr != nil {
			h.log.Warn("Could not refund busy emoji create gate attempt", jsonKeyError, rErr)
		}
		h.writeEmojiMutationError(c, err)
		return
	}

	h.settleEmojiGate(ctx, outcome, confirm, userID)
	h.broadcastEmojiEvent(serverUUID, "server_emoji_created", gin.H{
		jsonKeyServerID: serverID,
		jsonKeyEmoji:    emoji,
	})
	c.JSON(http.StatusCreated, gin.H{jsonKeyEmoji: emoji})
}

func writeEmojiFileTooLarge(c *gin.Context) {
	c.JSON(http.StatusRequestEntityTooLarge, gin.H{
		jsonKeyError: "Emoji file is too large",
		jsonKeyCode:  "emoji_file_too_large",
		"max_size":   media.EmojiMaxUploadBytes,
	})
}

func (h *Handler) parseEmojiUploadForm(c *gin.Context) (name, mfaCode string, raw []byte, ok bool) {
	maxBody := media.EmojiMaxUploadBytes + emojiMultipartOverhead
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)
	if err := c.Request.ParseMultipartForm(maxBody); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeEmojiFileTooLarge(c)
			return "", "", nil, false
		}
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: "Invalid multipart form"})
		return "", "", nil, false
	}
	if c.Request.MultipartForm != nil {
		defer func() {
			if rmErr := c.Request.MultipartForm.RemoveAll(); rmErr != nil && h.log != nil {
				h.log.Warn("Failed to clean up emoji multipart temp files", jsonKeyError, rmErr)
			}
		}()
	}

	name = models.NormalizeEmojiName(c.Request.FormValue("name"))
	if !models.IsValidEmojiName(name) {
		c.JSON(http.StatusBadRequest, gin.H{
			jsonKeyError: errMsgInvalidEmojiName,
			jsonKeyCode:  errCodeInvalidEmojiName,
		})
		return "", "", nil, false
	}

	mfaCode = c.Request.FormValue("mfa_code")
	if len(mfaCode) > maxStepUpCodeLen {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidRequestBody})
		return "", "", nil, false
	}

	file, header, err := c.Request.FormFile("file")
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeEmojiFileTooLarge(c)
			return "", "", nil, false
		}
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: "Missing or invalid emoji file"})
		return "", "", nil, false
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && h.log != nil {
			h.log.Warn("Failed to close uploaded emoji file", jsonKeyError, closeErr)
		}
	}()

	if header.Size > media.EmojiMaxUploadBytes {
		writeEmojiFileTooLarge(c)
		return "", "", nil, false
	}

	raw, err = io.ReadAll(io.LimitReader(file, media.EmojiMaxUploadBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeEmojiFileTooLarge(c)
			return "", "", nil, false
		}
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: "Failed to read emoji file"})
		return "", "", nil, false
	}
	if int64(len(raw)) > media.EmojiMaxUploadBytes {
		writeEmojiFileTooLarge(c)
		return "", "", nil, false
	}
	return name, mfaCode, raw, true
}

func (h *Handler) processEmojiUpload(c *gin.Context, raw []byte) (*media.ProcessedEmoji, bool) {
	processed, err := media.ProcessEmojiImage(raw)
	if err == nil {
		return processed, true
	}
	if errors.Is(err, media.ErrEmojiProcessingBusy) {
		c.Header("Retry-After", "1")
		c.JSON(http.StatusServiceUnavailable, gin.H{
			jsonKeyError: "Emoji processing is busy, please try again",
			jsonKeyCode:  "emoji_processing_busy",
		})
		return nil, false
	}
	if errors.Is(err, media.ErrEmojiUnsupportedFormat) {
		c.JSON(http.StatusBadRequest, gin.H{
			jsonKeyError: "Unsupported image type",
			jsonKeyCode:  "unsupported_image_type",
		})
		return nil, false
	}
	var tooLarge *media.EmojiOutputTooLargeError
	if errors.As(err, &tooLarge) {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{
			jsonKeyError: tooLarge.Error(),
			jsonKeyCode:  "emoji_processed_too_large",
			"max_size":   tooLarge.MaxBytes,
		})
		return nil, false
	}
	c.JSON(http.StatusBadRequest, gin.H{
		jsonKeyError: "Invalid emoji image",
		jsonKeyCode:  "invalid_emoji_image",
	})
	return nil, false
}

type createEmojiParams struct {
	store      media.ObjectStore
	serverID   string
	userID     string
	tokenEpoch string
	name       string
	processed  *media.ProcessedEmoji
	confirm    emojiGateConfirm
}

type insertEmojiAuditParams struct {
	emojiID    string
	serverID   string
	userID     string
	name       string
	storageKey string
	processed  *media.ProcessedEmoji
}

func (h *Handler) createEmojiTx(ctx context.Context, p createEmojiParams) (models.ServerEmoji, mfaenforce.Outcome, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) && h.log != nil {
			h.log.Warn(errMsgRollbackEmojiTx, jsonKeyError, rbErr)
		}
	}()

	g, err := h.lockEmojiMutationTx(ctx, tx, p.serverID, p.userID, p.tokenEpoch)
	if err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}

	if err := h.checkEmojiCapAndNameTx(ctx, tx, p.serverID, p.name); err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}

	outcome, stepErr := mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
		Verifier: h.mfaVerifier,
		ActorID:  p.userID,
		Purpose:  stepup.PurposeServerEmojiCreate,
		Code:     p.confirm.code,
		Grace:    p.confirm.grace,
	}, true)
	if stepErr != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, stepErr
	}

	emojiID := uuid.New().String()
	storageKey := models.EmojiStorageKey(p.serverID, emojiID)

	putCtx, cancel := context.WithTimeout(ctx, emojiPutObjectTimeout)
	putErr := p.store.PutObject(putCtx, storageKey, bytes.NewReader(p.processed.Data), int64(len(p.processed.Data)), p.processed.ContentType)
	cancel()
	if putErr != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, putErr
	}

	emoji, err := insertEmojiAndAuditTx(ctx, tx, insertEmojiAuditParams{
		emojiID:    emojiID,
		serverID:   p.serverID,
		userID:     p.userID,
		name:       p.name,
		storageKey: storageKey,
		processed:  p.processed,
	})
	if err != nil {
		h.rollbackTx(tx)
		h.cleanupOrphanEmojiPut(ctx, p.store, storageKey)
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}

	if err := tx.Commit(); err != nil {
		// Ambiguous commit outcome: do NOT DeleteObject here; OrphanReaper
		// reclaims unreferenced blobs after 24h if the commit rolled back.
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}

	emoji.URL = models.EmojiMediaURL(p.serverID, emojiID)
	emoji.Available = true
	return emoji, outcome, nil
}

func (h *Handler) checkEmojiCapAndNameTx(ctx context.Context, tx *sql.Tx, serverID, name string) error {
	tier, err := entitlements.ResolveServerTierForInstanceTx(ctx, tx, serverID, h.instanceType)
	if err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_emojis WHERE server_id = $1`, serverID).Scan(&count); err != nil {
		return err
	}
	ent := entitlements.ForServer(tier)
	if !ent.AllowsCosmetic(entitlements.CosmeticEmoji, count) {
		return &cosmeticCapReachedError{
			limit: ent.MaxServerCustomEmoji,
			err:   entitlements.CosmeticCapError(ent, entitlements.CosmeticEmoji),
		}
	}

	var taken bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM server_emojis WHERE server_id = $1 AND name = $2)`,
		serverID, name,
	).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return errEmojiNameTaken
	}
	return nil
}

func insertEmojiAndAuditTx(ctx context.Context, tx *sql.Tx, p insertEmojiAuditParams) (models.ServerEmoji, error) {
	uploaderID := p.userID
	emoji := models.ServerEmoji{
		ID:         p.emojiID,
		ServerID:   p.serverID,
		Name:       p.name,
		MimeType:   p.processed.ContentType,
		FileSize:   len(p.processed.Data),
		Width:      p.processed.Width,
		Height:     p.processed.Height,
		IsAnimated: p.processed.IsAnimated,
		UploaderID: &uploaderID,
	}

	if err := tx.QueryRowContext(ctx, `
		INSERT INTO server_emojis (
			id, server_id, name, storage_key, storage_backend,
			mime_type, file_size, width, height, is_animated, uploader_id
		)
		VALUES ($1, $2, $3, $4, NULL, $5, $6, $7, $8, $9, $10)
		RETURNING created_at, updated_at
	`, emoji.ID, emoji.ServerID, emoji.Name, p.storageKey,
		emoji.MimeType, emoji.FileSize, emoji.Width, emoji.Height, emoji.IsAnimated, p.userID,
	).Scan(&emoji.CreatedAt, &emoji.UpdatedAt); err != nil {
		return models.ServerEmoji{}, err
	}

	meta, err := json.Marshal(map[string]any{
		"name":        p.name,
		"is_animated": p.processed.IsAnimated,
	})
	if err != nil {
		return models.ServerEmoji{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log (server_id, actor_id, action, target_type, target_id, metadata)
		VALUES ($1, $2, 'emoji_created', 'emoji', $3, $4)
	`, p.serverID, p.userID, p.emojiID, string(meta)); err != nil {
		return models.ServerEmoji{}, err
	}
	return emoji, nil
}

func (h *Handler) cleanupOrphanEmojiPut(ctx context.Context, store media.ObjectStore, storageKey string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), emojiCleanupDeleteTimeout)
	defer cancel()
	if err := store.DeleteObject(cleanupCtx, storageKey); err != nil {
		h.log.Warn("Best-effort cleanup of failed emoji upload incomplete", jsonKeyError, err)
	}
}

// UpdateEmoji renames a custom server emoji (allowed even on locked emojis).
// PATCH /api/v1/servers/:id/emojis/:emoji_id
func (h *Handler) UpdateEmoji(c *gin.Context) {
	serverUUID, ok := parseCanonicalUUID(c.Param(paramServerID))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidServerID})
		return
	}
	emojiUUID, ok := parseCanonicalUUID(c.Param(paramEmojiID))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidEmojiID})
		return
	}
	serverID := serverUUID.String()
	emojiID := emojiUUID.String()

	req, newName, ok := decodeUpdateEmojiRequest(c)
	if !ok {
		return
	}

	userID := c.GetString(ctxKeyUserID)
	if !h.requireManageServerPrecheck(c, serverID, userID) {
		return
	}

	confirm, ok := h.chargeEmojiGate(c, serverUUID, userID, req.MFACode)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	emoji, outcome, err := h.updateEmojiTx(
		ctx, serverID, emojiID, userID, middleware.TokenCredentialEpoch(c), newName, confirm,
	)
	if err != nil {
		if rErr := stepup.RefundIfBusy(ctx, err, confirm.charged); rErr != nil {
			h.log.Warn("Could not refund busy emoji update gate attempt", jsonKeyError, rErr)
		}
		h.writeEmojiMutationError(c, err)
		return
	}

	h.settleEmojiGate(ctx, outcome, confirm, userID)
	h.broadcastEmojiEvent(serverUUID, "server_emoji_updated", gin.H{
		jsonKeyServerID: serverID,
		jsonKeyEmoji:    emoji,
	})
	c.JSON(http.StatusOK, gin.H{jsonKeyEmoji: emoji})
}

func decodeUpdateEmojiRequest(c *gin.Context) (updateEmojiRequest, string, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, emojiJSONMaxBodyBytes)
	var req updateEmojiRequest
	if err := c.ShouldBindBodyWithJSON(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{jsonKeyError: "Request body too large"})
			return updateEmojiRequest{}, "", false
		}
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidRequestBody})
		return updateEmojiRequest{}, "", false
	}
	cached, _ := c.Get(gin.BodyBytesKey)
	raw, isBytes := cached.([]byte)
	if !isBytes || !json.Valid(raw) {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidRequestBody})
		return updateEmojiRequest{}, "", false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var strict updateEmojiRequest
	if err := dec.Decode(&strict); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidRequestBody})
		return updateEmojiRequest{}, "", false
	}
	if len(strict.MFACode) > maxStepUpCodeLen {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidRequestBody})
		return updateEmojiRequest{}, "", false
	}
	normalized := models.NormalizeEmojiName(strict.Name)
	if !models.IsValidEmojiName(normalized) {
		c.JSON(http.StatusBadRequest, gin.H{
			jsonKeyError: errMsgInvalidEmojiName,
			jsonKeyCode:  errCodeInvalidEmojiName,
		})
		return updateEmojiRequest{}, "", false
	}
	return strict, normalized, true
}

func (h *Handler) updateEmojiTx(
	ctx context.Context,
	serverID, emojiID, userID, tokenEpoch, newName string,
	confirm emojiGateConfirm,
) (models.ServerEmoji, mfaenforce.Outcome, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) && h.log != nil {
			h.log.Warn(errMsgRollbackEmojiTx, jsonKeyError, rbErr)
		}
	}()

	g, err := h.lockEmojiMutationTx(ctx, tx, serverID, userID, tokenEpoch)
	if err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}

	var emoji models.ServerEmoji
	err = tx.QueryRowContext(ctx, `
		SELECT id, server_id, name, mime_type, file_size, width, height,
		       is_animated, uploader_id, created_at, updated_at
		FROM server_emojis
		WHERE id = $1 AND server_id = $2
		FOR UPDATE
	`, emojiID, serverID).Scan(
		&emoji.ID, &emoji.ServerID, &emoji.Name, &emoji.MimeType, &emoji.FileSize,
		&emoji.Width, &emoji.Height, &emoji.IsAnimated, &emoji.UploaderID,
		&emoji.CreatedAt, &emoji.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, errEmojiNotFound
	}
	if err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}

	oldName := emoji.Name
	if newName != oldName {
		var taken bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM server_emojis WHERE server_id = $1 AND name = $2 AND id <> $3)`,
			serverID, newName, emojiID,
		).Scan(&taken); err != nil {
			return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
		}
		if taken {
			return models.ServerEmoji{}, mfaenforce.Unconfirmed, errEmojiNameTaken
		}
	}

	outcome, stepErr := mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
		Verifier: h.mfaVerifier,
		ActorID:  userID,
		Purpose:  stepup.PurposeServerEmojiUpdate,
		Code:     confirm.code,
		Grace:    confirm.grace,
	}, true)
	if stepErr != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, stepErr
	}

	if err := tx.QueryRowContext(ctx, `
		UPDATE server_emojis
		SET name = $1, updated_at = NOW()
		WHERE id = $2 AND server_id = $3
		RETURNING updated_at
	`, newName, emojiID, serverID).Scan(&emoji.UpdatedAt); err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}
	emoji.Name = newName

	meta, err := json.Marshal(map[string]any{
		"old_name": oldName,
		"new_name": newName,
	})
	if err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log (server_id, actor_id, action, target_type, target_id, metadata)
		VALUES ($1, $2, 'emoji_updated', 'emoji', $3, $4)
	`, serverID, userID, emojiID, string(meta)); err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}

	available, err := h.computeLiveEmojiAvailabilityTx(ctx, tx, serverID, emoji)
	if err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}
	emoji.Available = available
	emoji.URL = models.EmojiMediaURL(serverID, emojiID)

	if err := tx.Commit(); err != nil {
		return models.ServerEmoji{}, mfaenforce.Unconfirmed, err
	}
	return emoji, outcome, nil
}

func (h *Handler) computeLiveEmojiAvailabilityTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	emoji models.ServerEmoji,
) (bool, error) {
	tier, err := entitlements.ResolveServerTierForInstanceTx(ctx, tx, serverID, h.instanceType)
	if err != nil {
		return false, err
	}
	limit := entitlements.ForServer(tier).MaxServerCustomEmoji
	if limit < 0 {
		return true, nil
	}
	var rank int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM server_emojis
		WHERE server_id = $1 AND (created_at, id) < ($2, $3::uuid)
	`, serverID, emoji.CreatedAt, emoji.ID).Scan(&rank); err != nil {
		return false, err
	}
	return rank < limit, nil
}

// DeleteEmoji removes a custom server emoji (always allowed on locked emojis).
// DELETE /api/v1/servers/:id/emojis/:emoji_id
func (h *Handler) DeleteEmoji(c *gin.Context) {
	serverUUID, ok := parseCanonicalUUID(c.Param(paramServerID))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidServerID})
		return
	}
	emojiUUID, ok := parseCanonicalUUID(c.Param(paramEmojiID))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidEmojiID})
		return
	}
	serverID := serverUUID.String()
	emojiID := emojiUUID.String()

	stepIn, sErr := stepup.ReadOptionalStepUp(c)
	if sErr != nil {
		mfaenforce.WriteError(c, h.log, sErr, nil)
		return
	}

	userID := c.GetString(ctxKeyUserID)
	if !h.requireManageServerPrecheck(c, serverID, userID) {
		return
	}

	confirm, ok := h.chargeEmojiGate(c, serverUUID, userID, stepIn.MFACode)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	deleted, outcome, err := h.deleteEmojiTx(
		ctx, serverID, emojiID, userID, middleware.TokenCredentialEpoch(c), confirm,
	)
	if err != nil {
		if rErr := stepup.RefundIfBusy(ctx, err, confirm.charged); rErr != nil {
			h.log.Warn("Could not refund busy emoji delete gate attempt", jsonKeyError, rErr)
		}
		h.writeEmojiMutationError(c, err)
		return
	}

	h.settleEmojiGate(ctx, outcome, confirm, userID)
	h.deleteEmojiBlobBestEffort(ctx, deleted.storageKey, deleted.storageBackend)
	h.broadcastEmojiEvent(serverUUID, "server_emoji_deleted", gin.H{
		jsonKeyServerID: serverID,
		jsonKeyEmojiID:  emojiID,
	})
	c.JSON(http.StatusOK, gin.H{
		"deleted":      true,
		jsonKeyEmojiID: emojiID,
	})
}

func (h *Handler) deleteEmojiTx(
	ctx context.Context,
	serverID, emojiID, userID, tokenEpoch string,
	confirm emojiGateConfirm,
) (deletedEmojiRow, mfaenforce.Outcome, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, err
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) && h.log != nil {
			h.log.Warn(errMsgRollbackEmojiTx, jsonKeyError, rbErr)
		}
	}()

	g, err := h.lockEmojiMutationTx(ctx, tx, serverID, userID, tokenEpoch)
	if err != nil {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, err
	}

	var row deletedEmojiRow
	err = tx.QueryRowContext(ctx, `
		SELECT name, storage_key, storage_backend
		FROM server_emojis
		WHERE id = $1 AND server_id = $2
		FOR UPDATE
	`, emojiID, serverID).Scan(&row.name, &row.storageKey, &row.storageBackend)
	if errors.Is(err, sql.ErrNoRows) {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, errEmojiNotFound
	}
	if err != nil {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, err
	}

	outcome, stepErr := mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
		Verifier: h.mfaVerifier,
		ActorID:  userID,
		Purpose:  stepup.PurposeServerEmojiDelete,
		Code:     confirm.code,
		Grace:    confirm.grace,
	}, true)
	if stepErr != nil {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, stepErr
	}

	if _, err := tx.ExecContext(ctx, `
		DELETE FROM server_emojis
		WHERE id = $1 AND server_id = $2
	`, emojiID, serverID); err != nil {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, err
	}

	meta, err := json.Marshal(map[string]any{
		"name": row.name,
	})
	if err != nil {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log (server_id, actor_id, action, target_type, target_id, metadata)
		VALUES ($1, $2, 'emoji_deleted', 'emoji', $3, $4)
	`, serverID, userID, emojiID, string(meta)); err != nil {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, err
	}

	if err := tx.Commit(); err != nil {
		return deletedEmojiRow{}, mfaenforce.Unconfirmed, err
	}
	return row, outcome, nil
}

func (h *Handler) deleteEmojiBlobBestEffort(ctx context.Context, storageKey string, storageBackend *string) {
	store, err := h.resolveStoreForBackend(storageBackend)
	if err != nil {
		h.log.Warn("Could not resolve storage backend for deleted emoji cleanup", jsonKeyError, err)
		return
	}
	delCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), emojiPostDeleteTimeout)
	defer cancel()
	if err := store.DeleteObject(delCtx, storageKey); err != nil {
		h.log.Warn("Best-effort object delete after emoji deletion incomplete", jsonKeyError, err)
	}
}

func (h *Handler) broadcastEmojiEvent(serverUUID uuid.UUID, eventType string, data map[string]any) {
	if h.hub == nil {
		return
	}
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: eventType,
		Data: data,
	})
}
