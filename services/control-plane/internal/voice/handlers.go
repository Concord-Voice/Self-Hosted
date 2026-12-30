// Package voice provides handlers for voice channel state management.
// It exposes REST endpoints for voice join authorization and participant listing,
// and processes NATS events from the media plane to keep the DB and WS hub in sync.
package voice

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/joinpause"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/roomplacement"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voicecommand"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/mediaproof"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const authRequiredMessage = "Authentication required"

const (
	voiceAdmissionActivationSubject         = "voice.admission.activate"
	voiceAdmissionActivationVersion         = "v1"
	enforcementSnapshotSchemaVersion        = 1
	voiceAdmissionActivationRequestPurpose  = "concord/voice-admission-activate/request/v1"
	voiceAdmissionActivationResponsePurpose = "concord/voice-admission-activate/response/v1"
	voiceAdmissionActivationNotReadyPurpose = "concord/voice-admission-activate/response/not-ready/v1"
	errMsgInvalidVoiceRequestBody           = "Invalid request body"
	errMsgVoiceChannelAccessDenied          = "Channel not found or access denied"
)

type voiceAdmissionActivationAcknowledgement uint8

const (
	voiceAdmissionActivationRejected voiceAdmissionActivationAcknowledgement = iota
	voiceAdmissionActivationNotReady
	voiceAdmissionActivationAccepted
)

type voiceAdmissionActivationExpectation struct {
	channelID, userID, admissionID, socketID, revision, nonce string
}

type voiceAdmissionActivationResponse struct {
	Version, Timestamp, ChannelID, UserID, AdmissionID, SocketID, Revision, Nonce, Result, Proof string
}

type voiceJoinAdmission struct {
	AdmissionID string `json:"admission_id"`
	SocketID    string `json:"socket_id"`
	Activate    bool   `json:"activate"`
}

func verifyVoiceAdmissionActivationResponse(
	responseRaw []byte,
	secret string,
	expected voiceAdmissionActivationExpectation,
) voiceAdmissionActivationAcknowledgement {
	var response voiceAdmissionActivationResponse
	if err := json.Unmarshal(responseRaw, &response); err != nil ||
		response.Version != voiceAdmissionActivationVersion ||
		response.ChannelID != expected.channelID || response.UserID != expected.userID ||
		response.AdmissionID != expected.admissionID || response.SocketID != expected.socketID ||
		response.Revision != expected.revision || response.Nonce != expected.nonce {
		return voiceAdmissionActivationRejected
	}
	fields := []string{"activate", expected.channelID, expected.userID, expected.admissionID, expected.socketID, expected.revision, expected.nonce, response.Result}
	switch response.Result {
	case "not_ready":
		if mediaproof.Verify(mediaproof.DeriveKey(secret, voiceAdmissionActivationNotReadyPurpose), response.Proof, voiceAdmissionActivationVersion, response.Timestamp, fields...) {
			return voiceAdmissionActivationNotReady
		}
	case "ok":
		if mediaproof.Verify(mediaproof.DeriveKey(secret, voiceAdmissionActivationResponsePurpose), response.Proof, voiceAdmissionActivationVersion, response.Timestamp, fields...) {
			return voiceAdmissionActivationAccepted
		}
	}
	return voiceAdmissionActivationRejected
}

// parseUnpausedVoiceJoinAdmission is parseVoiceJoinAdmission plus the
// conversion join pause. A2 activation completes an admission A1 already
// passed, so a pause that lands between the two must not strand the
// registered half.
func (h *Handler) parseUnpausedVoiceJoinAdmission(c *gin.Context, channelID, userID string, isMediaHop bool) (voiceJoinAdmission, bool) {
	admission, ok := parseVoiceJoinAdmission(c, channelID)
	if !ok {
		return admission, false
	}
	if isMediaHop && admission.Activate {
		return admission, true
	}
	return admission, !joinpause.Refuse(c, h.redis, h.log, userID)
}

func parseVoiceJoinAdmission(c *gin.Context, channelID string) (voiceJoinAdmission, bool) {
	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return voiceJoinAdmission{}, false
	}
	if !middleware.IsMediaPlaneServiceHop(c) {
		return voiceJoinAdmission{}, true
	}

	var admission voiceJoinAdmission
	if err := c.ShouldBindJSON(&admission); err != nil || admission.SocketID == "" || len(admission.SocketID) > 128 {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidVoiceRequestBody})
		return voiceJoinAdmission{}, false
	}
	parsedAdmissionID, err := uuid.Parse(admission.AdmissionID)
	if err != nil || parsedAdmissionID == uuid.Nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidVoiceRequestBody})
		return voiceJoinAdmission{}, false
	}
	return admission, true
}

func (h *Handler) preflightVoiceJoinServer(c *gin.Context, channelID string) (string, bool) {
	var serverID string
	err := h.db.QueryRowContext(c.Request.Context(), `SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgVoiceChannelAccessDenied})
		return "", false
	}
	if err != nil {
		h.log.Error("Failed to preflight voice channel", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return "", false
	}
	return serverID, true
}

func (h *Handler) prepareMediaVoiceAdmission(
	c *gin.Context,
	tx *sql.Tx,
	channelID, userID string,
	admission voiceJoinAdmission,
) (int64, bool) {
	var authorizationRevision int64
	if err := tx.QueryRowContext(c.Request.Context(), `SELECT nextval('voice_authorization_revision_seq')`).Scan(&authorizationRevision); err != nil {
		h.log.Error("Failed to allocate voice authorization revision", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return 0, false
	}
	if !admission.Activate {
		if _, err := tx.ExecContext(c.Request.Context(), `
			INSERT INTO voice_pending_admissions (channel_id, user_id, admission_id, socket_id, expires_at)
			VALUES ($1, $2, $3, $4, clock_timestamp() + INTERVAL '30 seconds')
			ON CONFLICT (channel_id, user_id) DO UPDATE SET admission_id = EXCLUDED.admission_id, socket_id = EXCLUDED.socket_id, expires_at = EXCLUDED.expires_at
		`, channelID, userID, admission.AdmissionID, admission.SocketID); err != nil {
			h.log.Error("Failed to reserve pending voice admission", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
			return 0, false
		}
		return authorizationRevision, true
	}

	var matchedAdmissionID uuid.UUID
	if err := tx.QueryRowContext(c.Request.Context(), `SELECT admission_id FROM voice_pending_admissions WHERE channel_id=$1 AND user_id=$2 AND admission_id=$3 AND socket_id=$4 AND expires_at > clock_timestamp() FOR UPDATE`, channelID, userID, admission.AdmissionID, admission.SocketID).Scan(&matchedAdmissionID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
			return 0, false
		}
		h.log.Error("Failed to validate pending voice admission", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return 0, false
	}
	if !h.renewPendingVoiceAdmission(c, tx, channelID, userID, admission) {
		return 0, false
	}
	return authorizationRevision, true
}

func (h *Handler) authorizeMediaVoiceAdmission(
	c *gin.Context,
	tx *sql.Tx,
	channelID, userID string,
	admission voiceJoinAdmission,
) (int64, bool) {
	authorizationRevision, ok := h.prepareMediaVoiceAdmission(c, tx, channelID, userID, admission)
	if !ok || !admission.Activate {
		return authorizationRevision, ok
	}
	if !h.activateMediaVoiceAdmission(c, channelID, userID, admission, authorizationRevision) {
		return 0, false
	}
	return authorizationRevision, true
}

func (h *Handler) activateMediaVoiceAdmission(
	c *gin.Context,
	channelID, userID string,
	admission voiceJoinAdmission,
	authorizationRevision int64,
) bool {
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		h.log.Error("Failed to generate voice admission nonce", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return false
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	revision := strconv.FormatInt(authorizationRevision, 10)
	nonce := hex.EncodeToString(nonceBytes[:])
	fields := []string{"activate", channelID, userID, admission.AdmissionID, admission.SocketID, revision, nonce}
	requestKey := mediaproof.DeriveKey(h.cfg.JWTSecret, voiceAdmissionActivationRequestPurpose)
	proof := mediaproof.Sign(requestKey, voiceAdmissionActivationVersion, timestamp, fields...)
	request := gin.H{"version": voiceAdmissionActivationVersion, "timestamp": timestamp, "channelId": channelID, "userId": userID, "admissionId": admission.AdmissionID, "socketId": admission.SocketID, "revision": revision, "nonce": nonce, "proof": proof}
	if h.nats == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return false
	}
	requestCtx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	responseRaw, requestErr := h.nats.RequestWithContext(requestCtx, voiceAdmissionActivationSubject, request)
	cancel()
	if requestErr != nil {
		h.log.Error("Voice admission activation failed", "error", requestErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return false
	}
	expectedResponse := voiceAdmissionActivationExpectation{channelID, userID, admission.AdmissionID, admission.SocketID, revision, nonce}
	acknowledgement := verifyVoiceAdmissionActivationResponse(responseRaw, h.cfg.JWTSecret, expectedResponse)
	if acknowledgement == voiceAdmissionActivationNotReady {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	if acknowledgement != voiceAdmissionActivationAccepted {
		h.log.Error("Voice admission activation acknowledgement rejected")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return false
	}
	return true
}

func (h *Handler) renewPendingVoiceAdmission(
	c *gin.Context,
	tx *sql.Tx,
	channelID, userID string,
	admission voiceJoinAdmission,
) bool {
	result, err := tx.ExecContext(c.Request.Context(), `
		UPDATE voice_pending_admissions
		SET expires_at = clock_timestamp() + INTERVAL '30 seconds'
		WHERE channel_id = $1 AND user_id = $2 AND admission_id = $3 AND socket_id = $4
	`, channelID, userID, admission.AdmissionID, admission.SocketID)
	if err != nil {
		h.log.Error("Failed to renew pending voice admission", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return false
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil || rowsAffected != 1 {
		if err != nil {
			h.log.Error("Failed to read pending voice admission renewal result", "error", err)
		} else {
			h.log.Error("Unexpected pending voice admission renewal result", "rows_affected", rowsAffected)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return false
	}
	return true
}

func (h *Handler) maybeAuthorizeMediaVoiceAdmission(
	c *gin.Context,
	tx *sql.Tx,
	isMediaHop bool,
	channelID, userID string,
	admission voiceJoinAdmission,
) (int64, bool) {
	if !isMediaHop {
		return 0, true
	}
	return h.authorizeMediaVoiceAdmission(c, tx, channelID, userID, admission)
}

func resolveVoiceJoinMediaEntitlements(
	userTier, serverTier string,
	audioQualityTier *string,
) (entitlements.MediaEntitlements, string) {
	channelTier := ""
	if audioQualityTier != nil {
		channelTier = *audioQualityTier
	}
	return entitlements.MediaForChannel(userTier, serverTier, channelTier), entitlements.RoomCapTierForServer(serverTier)
}

func addVoiceAdmissionRevision(response gin.H, isMediaHop bool, authorizationRevision int64) {
	if isMediaHop {
		response["authorization_revision"] = strconv.FormatInt(authorizationRevision, 10)
	}
}

type voiceJoinAuthorization struct {
	familyUser       loginfamily.UserAuthority
	familyIdentity   loginfamily.AccessIdentity
	channelID        string
	channelName      string
	serverID         string
	audioQualityTier *string
	permissions      rbac.Permission
	serverMuted      bool
	serverDeafened   bool
	username         string
	displayName      sql.NullString
	avatarURL        sql.NullString
}

type voiceJoinAccessFailure struct {
	status  int
	code    string
	message string
	until   time.Time
	cause   error
}

func (failure *voiceJoinAccessFailure) Error() string {
	if failure.cause != nil {
		return failure.cause.Error()
	}
	return failure.message
}

func (failure *voiceJoinAccessFailure) Unwrap() error { return failure.cause }

// CheckChannelVoiceFamilyAccessTx repeats final channel and family authority in
// the caller's READ COMMITTED transaction. It owns the visibility and rollout
// prefix; callers must not acquire a rollout barrier or user/child locks first.
func CheckChannelVoiceFamilyAccessTx(ctx context.Context, tx *sql.Tx, resolver *rbac.Resolver, serverID, channelID string, identity loginfamily.AccessIdentity) (int, error) {
	_, status, err := CheckChannelVoiceFamilyAuthorityTx(ctx, tx, resolver, serverID, channelID, identity)
	return status, err
}

// CheckChannelVoiceFamilyAuthorityTx owns the same complete authority prefix as
// CheckChannelVoiceFamilyAccessTx and returns its held user capability so callers
// can recheck family lifetime after later registry waits in this exact transaction.
func CheckChannelVoiceFamilyAuthorityTx(ctx context.Context, tx *sql.Tx, resolver *rbac.Resolver, serverID, channelID string, identity loginfamily.AccessIdentity) (loginfamily.UserAuthority, int, error) {
	result, failure := checkChannelVoiceFamilyAccessTx(ctx, tx, resolver, serverID, channelID, identity)
	if failure == nil {
		return result.familyUser, http.StatusNoContent, nil
	}
	return loginfamily.UserAuthority{}, failure.status, failure
}

func checkChannelVoiceFamilyAccessTx(ctx context.Context, tx *sql.Tx, resolver *rbac.Resolver, serverID, channelID string, identity loginfamily.AccessIdentity) (voiceJoinAuthorization, *voiceJoinAccessFailure) {
	if err := rbac.LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		return voiceJoinAuthorization{}, voiceFamilyAccessFailure(err)
	}
	user, err := guardVoiceFamilyTx(ctx, tx, identity)
	if err != nil {
		return voiceJoinAuthorization{}, voiceFamilyAccessFailure(err)
	}
	result, failure := checkChannelVoiceResourceAccessTx(ctx, tx, resolver, serverID, channelID, identity.UserID.String())
	if failure != nil {
		return voiceJoinAuthorization{}, failure
	}
	// Resource locks may have waited past the signed deadline. Revalidate with
	// the same transaction capability, without another barrier or user lock.
	if _, err := loginfamily.GuardAfterUserLockTx(ctx, tx, user, identity, loginfamily.FamilyShare); err != nil {
		return voiceJoinAuthorization{}, voiceFamilyAccessFailure(err)
	}
	result.familyUser, result.familyIdentity = user, identity
	return result, nil
}

func guardVoiceFamilyTx(ctx context.Context, tx *sql.Tx, identity loginfamily.AccessIdentity) (loginfamily.UserAuthority, error) {
	barrier, err := loginfamily.AcquireWriterBarrierTx(ctx, tx)
	if err != nil {
		return loginfamily.UserAuthority{}, err
	}
	users, err := loginfamily.LockUsersTx(ctx, tx, barrier, []uuid.UUID{identity.UserID}, loginfamily.UserShare)
	if err != nil {
		return loginfamily.UserAuthority{}, err
	}
	user, err := users.ForUser(identity.UserID)
	if err != nil {
		return loginfamily.UserAuthority{}, err
	}
	_, err = loginfamily.GuardAfterUserLockTx(ctx, tx, user, identity, loginfamily.FamilyShare)
	return user, err
}

func voiceFamilyAccessFailure(err error) *voiceJoinAccessFailure {
	if errors.Is(err, loginfamily.ErrDenied) {
		return &voiceJoinAccessFailure{status: http.StatusUnauthorized, message: authRequiredMessage, cause: err}
	}
	if errors.Is(err, loginfamily.ErrContract) {
		return &voiceJoinAccessFailure{status: http.StatusInternalServerError, message: errMsgFailedAuthorize, cause: err}
	}
	return &voiceJoinAccessFailure{status: http.StatusServiceUnavailable, message: errMsgFailedAuthorize, cause: err}
}

// recheckVoiceFamilyBeforeCommit validates the same held capability after the
// last reservation wait. The result must belong to this exact transaction.
func recheckVoiceFamilyBeforeCommit(c *gin.Context, tx *sql.Tx, authorization voiceJoinAuthorization) bool {
	_, err := loginfamily.GuardAfterUserLockTx(c.Request.Context(), tx, authorization.familyUser, authorization.familyIdentity, loginfamily.FamilyShare)
	if err == nil {
		return true
	}
	failure := voiceFamilyAccessFailure(err)
	c.JSON(failure.status, gin.H{"error": failure.message})
	return false
}

// recheckActivatedVoiceJoin repeats every authority read after the out-of-tx
// PREPARE acknowledgement. A prepared candidate is not admitted until this
// transaction commits with the exact reservation still intact.
func (h *Handler) recheckActivatedVoiceJoin(c *gin.Context, tx *sql.Tx, preflightServerID, channelID, userID string) (voiceJoinAuthorization, bool) {
	identity, _, verified := middleware.VerifiedAccessFromContext(c)
	if !verified || identity.UserID.String() != userID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": authRequiredMessage})
		return voiceJoinAuthorization{}, false
	}
	result, failure := checkChannelVoiceFamilyAccessTx(c.Request.Context(), tx, h.resolver, preflightServerID, channelID, identity)
	if failure != nil {
		if failure.status >= http.StatusInternalServerError {
			h.log.Error("voice join transaction authorization failed", "failure_class", "authority")
			c.JSON(failure.status, gin.H{"error": errMsgFailedAuthorize})
		} else if !failure.until.IsZero() {
			c.JSON(http.StatusForbidden, gin.H{"error": "Member is timed out", "code": "member_timed_out", "timed_out_until": failure.until})
		} else if failure.code != "" {
			c.JSON(failure.status, gin.H{"error": failure.message, "code": failure.code})
		} else {
			c.JSON(failure.status, gin.H{"error": failure.message})
		}
		return voiceJoinAuthorization{}, false
	}
	if err := tx.QueryRowContext(c.Request.Context(), `
		SELECT sm.server_muted, sm.server_deafened, u.username, u.display_name, u.avatar_url
		FROM server_members sm JOIN users u ON u.id = sm.user_id
		WHERE sm.server_id = $1 AND sm.user_id = $2
	`, result.serverID, userID).Scan(&result.serverMuted, &result.serverDeafened, &result.username, &result.displayName, &result.avatarURL); err != nil {
		h.log.Error("Failed to query server enforcement flags", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return voiceJoinAuthorization{}, false
	}
	return result, true
}

func checkChannelVoiceResourceAccessTx(ctx context.Context, tx *sql.Tx, resolver *rbac.Resolver, preflightServerID, channelID, userID string) (voiceJoinAuthorization, *voiceJoinAccessFailure) {
	var lockedServerID string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM servers WHERE id = $1 FOR UPDATE`, preflightServerID).Scan(&lockedServerID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusForbidden, message: errMsgVoiceChannelAccessDenied}
		}
		return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusInternalServerError, cause: fmt.Errorf("lock voice server: %w", err)}
	}
	var result voiceJoinAuthorization
	var channelType string
	var isNSFW bool
	var timedOutUntil sql.NullTime
	err := tx.QueryRowContext(ctx, `
		SELECT c.id, c.name, c.type, c.is_nsfw, c.server_id, c.audio_quality_tier, sm.timed_out_until
		FROM channels c
		INNER JOIN server_members sm ON sm.server_id = c.server_id AND sm.user_id = $2
		WHERE c.id = $1 AND c.server_id = $3
		FOR UPDATE OF c, sm
	`, channelID, userID, lockedServerID).Scan(&result.channelID, &result.channelName, &channelType, &isNSFW, &result.serverID, &result.audioQualityTier, &timedOutUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusForbidden, message: errMsgVoiceChannelAccessDenied}
	}
	if err != nil {
		return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusInternalServerError, cause: fmt.Errorf("lock voice channel and membership: %w", err)}
	}
	if channelType != "voice" {
		return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusBadRequest, message: "Not a voice channel"}
	}
	result.permissions, err = resolver.ResolveChannelPermissionsTx(ctx, tx, result.serverID, userID, result.channelID)
	if err != nil {
		return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusInternalServerError, cause: fmt.Errorf("resolve voice permissions: %w", err)}
	}
	if !result.permissions.Has(rbac.PermViewVoiceChannels) || !result.permissions.Has(rbac.PermJoinVoice) {
		return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusForbidden, message: errMsgInsufficientPerms}
	}
	if timedOutUntil.Valid && timedOutUntil.Time.After(time.Now().UTC()) {
		return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusForbidden, message: "Member is timed out", until: timedOutUntil.Time}
	}
	if isNSFW {
		allowed, nsfwErr := age.CanAccessNSFW(ctx, tx, userID)
		if nsfwErr != nil {
			return voiceJoinAuthorization{}, &voiceJoinAccessFailure{status: http.StatusInternalServerError, cause: fmt.Errorf("verify voice nsfw access: %w", nsfwErr)}
		}
		if !allowed {
			return voiceJoinAuthorization{}, &voiceJoinAccessFailure{
				status:  http.StatusForbidden,
				code:    "nsfw_access_required",
				message: "NSFW access is required for this channel",
			}
		}
	}
	return result, nil
}

func (h *Handler) completeActivatedVoiceAdmission(
	c *gin.Context,
	tx *sql.Tx,
	preflightServerID, channelID, userID string,
	admission voiceJoinAdmission,
) (voiceJoinAuthorization, int64, bool) {
	provisionalRevision, authorized := h.prepareMediaVoiceAdmission(c, tx, channelID, userID, admission)
	if !authorized {
		return voiceJoinAuthorization{}, 0, false
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("voice join: commit pre-activation transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return voiceJoinAuthorization{}, 0, false
	}
	if !h.activateMediaVoiceAdmission(c, channelID, userID, admission, provisionalRevision) {
		return voiceJoinAuthorization{}, 0, false
	}
	if h.afterVoiceAdmissionPrepareForTest != nil {
		h.afterVoiceAdmissionPrepareForTest()
	}

	finalTx, err := h.db.BeginTx(c.Request.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("voice join: begin final credential transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return voiceJoinAuthorization{}, 0, false
	}
	defer func() {
		if rbErr := finalTx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("voice join: final credential transaction rollback", "error", rbErr)
		}
	}()
	final, authorized := h.recheckActivatedVoiceJoin(c, finalTx, preflightServerID, channelID, userID)
	if !authorized {
		return voiceJoinAuthorization{}, 0, false
	}
	authorizationRevision, authorized := h.prepareMediaVoiceAdmission(c, finalTx, final.channelID, userID, admission)
	if !authorized {
		return voiceJoinAuthorization{}, 0, false
	}
	if !recheckVoiceFamilyBeforeCommit(c, finalTx, final) {
		return voiceJoinAuthorization{}, 0, false
	}
	if err := finalTx.Commit(); err != nil {
		h.log.Error("voice join: commit final credential transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return voiceJoinAuthorization{}, 0, false
	}
	return final, authorizationRevision, true
}

// Handler handles voice-related requests.
type Handler struct {
	db                                *sql.DB
	log                               *logger.Logger
	hub                               *websocket.Hub
	cfg                               *config.Config
	resolver                          *rbac.Resolver
	nats                              *natsclient.Client
	audit                             *rbac.AuditWriter
	entCache                          *entitlements.Cache
	serverTiers                       entitlements.ServerTierResolver
	roomPlacement                     *roomplacement.Selector
	redis                             *redis.Client
	tempGrant                         *tempGrantManager
	softPresence                      *NATSSubscriber
	afterVoiceAdmissionPrepareForTest func()
	commitVoiceEffectTxForTest        func(*sql.Tx) error
	beforeTemporaryGrantForTest       func()
	beforeVoiceEffectForTest          func()
}

// HasAuditWriter reports whether an audit writer was wired.
func (h *Handler) HasAuditWriter() bool {
	return h != nil && h.audit != nil
}

// HandlerDeps groups the dependencies required to construct a Handler.
//
// Production wiring passes the shared rbac.AuditWriter (enforced at startup by
// requireAuditWriterWired in internal/api/router.go). Persistent server
// mute/deafen and audited voice moves write audit rows atomically via LogTx
// and fail closed when Audit is nil. EntCache is the shared
// entitlement-tier cache (#1296) used to resolve the joining user's media
// entitlements (#1300); production wiring passes the same instance the auth
// handler receives.
type HandlerDeps struct {
	DB                   *sql.DB
	Log                  *logger.Logger
	Hub                  *websocket.Hub
	Cfg                  *config.Config
	Resolver             *rbac.Resolver
	NATS                 *natsclient.Client
	Audit                *rbac.AuditWriter
	EntCache             *entitlements.Cache
	ServerTiers          entitlements.ServerTierResolver
	Redis                *redis.Client
	RoomPlacementEnabled bool
}

// NewHandler creates a new voice handler.
func NewHandler(deps HandlerDeps) *Handler {
	return &Handler{
		db:            deps.DB,
		log:           deps.Log,
		hub:           deps.Hub,
		cfg:           deps.Cfg,
		resolver:      deps.Resolver,
		nats:          deps.NATS,
		audit:         deps.Audit,
		entCache:      deps.EntCache,
		serverTiers:   deps.ServerTiers,
		roomPlacement: &roomplacement.Selector{Redis: deps.Redis, Enabled: deps.RoomPlacementEnabled},
		redis:         deps.Redis,
		tempGrant:     newTempGrantManager(deps.DB, deps.Log, deps.Hub, deps.Resolver, deps.NATS),
	}
}

// SetPresenceRecheck forwards the #2445 Rich Presence capture to this handler's
// tempGrantManager, so a REST-triggered temporary-SBAC revoke captures its
// pre-mutation Server Voice audience under the same per-server advisory lock the
// RBAC authority writes use. newTempGrantManager is called at three sites and
// each owns an independent manager, so every owner must forward the executor or
// its revoke path silently keeps the pre-#2445 no-capture behavior.
func (h *Handler) SetPresenceRecheck(p rbac.PresenceRecheck) {
	if h.tempGrant == nil {
		return
	}
	h.tempGrant.SetPresenceRecheck(p)
}

// SetSoftPresenceCleaner wires the shared voice NATSSubscriber so REST
// soft-presence dismissal and moderation ejection reuse the exact terminal
// transaction, outbox, and metrics plumbing.
func (h *Handler) SetSoftPresenceCleaner(s *NATSSubscriber) {
	h.softPresence = s
}

func (h *Handler) softPresenceCleaner() *NATSSubscriber {
	if h.softPresence != nil {
		return h.softPresence
	}
	return &NATSSubscriber{
		db:        h.db,
		log:       h.log,
		hub:       h.hub,
		nats:      h.nats,
		redis:     h.redis,
		tempGrant: h.tempGrant,
	}
}

func (h *Handler) serverTier(ctx context.Context, serverID string) string {
	if h.serverTiers != nil {
		return h.serverTiers.GetServerTier(ctx, serverID)
	}
	return entitlements.ResolveServerTier(ctx, h.db, serverID)
}

func (h *Handler) respondVoiceGuardTxError(c *gin.Context, guardErr error, genericMsg string) {
	if errors.Is(guardErr, credepoch.ErrEpochMismatch) || errors.Is(guardErr, credepoch.ErrBlocked) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": authRequiredMessage})
		return
	}
	h.log.Error("credential-epoch guard read failed", "error", guardErr)
	c.JSON(http.StatusInternalServerError, gin.H{"error": genericMsg})
}

// Participant represents a user currently in a voice channel.
type Participant struct {
	UserID              string     `json:"user_id"`
	Username            string     `json:"username"`
	DisplayName         string     `json:"display_name,omitempty"`
	AvatarURL           string     `json:"avatar_url,omitempty"`
	IsMuted             bool       `json:"is_muted"`
	IsDeafened          bool       `json:"is_deafened"`
	IsVideoOn           bool       `json:"is_video_on"`
	IsScreenSharing     bool       `json:"is_screen_sharing"`
	JoinedAt            string     `json:"joined_at"`
	ServerMuted         bool       `json:"server_muted"`
	ServerDeafened      bool       `json:"server_deafened"`
	ConnectionState     string     `json:"connection_state"`
	DisconnectedAt      *time.Time `json:"disconnected_at,omitempty"`
	DisconnectExpiresAt *time.Time `json:"disconnect_expires_at,omitempty"`
	EventTsUs           int64      `json:"event_ts_us"`
}

func applyParticipantSoftPresenceMetadata(
	p *Participant,
	disconnectedAt, disconnectExpiresAt sql.NullTime,
	lifecycleEventAt time.Time,
) {
	if disconnectedAt.Valid {
		p.ConnectionState = "soft_disconnected"
		disc := disconnectedAt.Time.UTC()
		p.DisconnectedAt = &disc
		if disconnectExpiresAt.Valid {
			exp := disconnectExpiresAt.Time.UTC()
			p.DisconnectExpiresAt = &exp
		}
	} else {
		p.ConnectionState = "connected"
		p.DisconnectedAt = nil
		p.DisconnectExpiresAt = nil
	}
	if !lifecycleEventAt.IsZero() {
		p.EventTsUs = lifecycleEventAt.UTC().UnixMicro()
	}
}

// GetParticipants returns all users currently in a voice channel.
// GET /channels/:id/voice/participants
func (h *Handler) GetParticipants(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}

	// Verify the user has access to this channel's server. A channel that is
	// not a voice channel takes the same no-row branch as a missing one, so a
	// text channel's ID (hidden or not) cannot be told apart from an unknown ID.
	var serverID string
	var isNSFW bool
	err := h.db.QueryRow(`
		SELECT c.server_id, c.is_nsfw FROM channels c
		INNER JOIN server_members sm ON sm.server_id = c.server_id AND sm.user_id = $2
		WHERE c.id = $1 AND c.type = 'voice'
	`, channelID, userID).Scan(&serverID, &isNSFW)

	if err == sql.ErrNoRows {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
		return
	} else if err != nil {
		h.log.Error("Failed to check channel access", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchParticipants})
		return
	}

	// CV-CAN-008: listing voice participants requires ViewVoice — otherwise any
	// server member could enumerate hidden voice room occupancy (usernames,
	// mute/deafen/video/screen-share state) by channel UUID. Server membership
	// alone is insufficient; the WS subscribe path already enforces ViewVoice.
	effectivePerms, permErr := h.resolver.ResolveEffectivePermissionsUncached(c.Request.Context(), serverID, userID, channelID)
	if errors.Is(permErr, rbac.ErrNotMember) {
		// Removed from the server after the lookup above: refused like a missing channel.
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
		return
	}
	if permErr != nil {
		h.log.Error("Failed to check voice view permission", "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchParticipants})
		return
	}
	if !effectivePerms.Has(rbac.PermViewVoiceChannels) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
		return
	}
	if !h.enforceVoiceChannelNSFWAccess(c, isNSFW, userID) {
		return
	}

	// Fetch voice participants with user details, server enforcement flags, and
	// soft-presence metadata, excluding expired soft-disconnects before the 2s reaper runs.
	rows, err := h.db.Query(`
		SELECT vp.user_id, u.username, COALESCE(u.display_name, ''), COALESCE(u.avatar_url, ''),
		       vp.is_muted, vp.is_deafened, vp.is_video_on, vp.is_screen_sharing, vp.joined_at,
		       sm.server_muted, sm.server_deafened,
		       vp.disconnected_at, vp.disconnect_expires_at, vp.lifecycle_event_at
		FROM voice_participants vp
		INNER JOIN users u ON u.id = vp.user_id
		INNER JOIN channels c ON c.id = vp.channel_id
		INNER JOIN server_members sm ON sm.server_id = c.server_id AND sm.user_id = vp.user_id
		WHERE vp.channel_id = $1
		  AND (vp.disconnected_at IS NULL OR vp.disconnect_expires_at > clock_timestamp())
		ORDER BY vp.joined_at ASC
	`, channelID)
	if err != nil {
		h.log.Error("Failed to query voice participants", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchParticipants})
		return
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			h.log.Warn("Failed to close voice participant rows", "error", closeErr)
		}
	}()

	participants := []Participant{}
	for rows.Next() {
		var (
			p                   Participant
			disconnectedAt      sql.NullTime
			disconnectExpiresAt sql.NullTime
			lifecycleEventAt    time.Time
		)
		if err := rows.Scan(
			&p.UserID, &p.Username, &p.DisplayName, &p.AvatarURL,
			&p.IsMuted, &p.IsDeafened, &p.IsVideoOn, &p.IsScreenSharing, &p.JoinedAt,
			&p.ServerMuted, &p.ServerDeafened,
			&disconnectedAt, &disconnectExpiresAt, &lifecycleEventAt,
		); err != nil {
			h.log.Error("Failed to scan voice participant", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchParticipants})
			return
		}
		applyParticipantSoftPresenceMetadata(&p, disconnectedAt, disconnectExpiresAt, lifecycleEventAt)
		participants = append(participants, p)
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Error iterating voice participants", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchParticipants})
		return
	}

	c.JSON(http.StatusOK, gin.H{"participants": participants})
}

func (h *Handler) enforceVoiceChannelNSFWAccess(c *gin.Context, isNSFW bool, userID string) bool {
	if !isNSFW {
		return true
	}
	allowed, err := age.CanAccessNSFW(c.Request.Context(), h.db, userID)
	if err != nil {
		h.log.Error("Failed to verify voice NSFW access", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchParticipants})
		return false
	}
	if !allowed {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "NSFW access is required for this channel",
			"code":  "nsfw_access_required",
		})
		return false
	}
	return true
}

func (h *Handler) reapExpiredSoftPresenceBeforeJoin(c *gin.Context, userID string) bool {
	userUUID, parseErr := uuid.Parse(userID)
	if parseErr != nil || userUUID == uuid.Nil {
		return true
	}
	if _, reapErr := h.softPresenceCleaner().reapExpiredSoftDisconnectedServerVoiceForUser(
		c.Request.Context(), userUUID,
	); reapErr != nil {
		h.log.Error("voice join: expired soft-presence cleanup failed",
			"failure_class", "soft_presence_finalize", "error_type", fmt.Sprintf("%T", reapErr))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return false
	}
	return true
}

func (h *Handler) resolveVoiceJoinTiers(
	ctx context.Context,
	userID, preflightServerID string,
) (string, string) {
	userTier := entitlements.TierFree
	if h.entCache != nil {
		userTier = h.entCache.GetTier(ctx, userID)
	}
	return userTier, h.serverTier(ctx, preflightServerID)
}

type voiceJoinFinalizeParams struct {
	tx                *sql.Tx
	isMediaHop        bool
	preflightServerID string
	channelID         string
	userID            string
	admission         voiceJoinAdmission
	authorization     voiceJoinAuthorization
}

func (h *Handler) finalizeVoiceJoinAuthorizationTx(
	c *gin.Context,
	params voiceJoinFinalizeParams,
) (voiceJoinAuthorization, int64, bool) {
	if params.isMediaHop && params.admission.Activate {
		return h.completeActivatedVoiceAdmission(
			c, params.tx, params.preflightServerID, params.channelID, params.userID, params.admission,
		)
	}
	revision, committed := h.commitVoiceJoinAuthorization(
		c, params.tx, params.isMediaHop, params.channelID, params.userID, params.admission, params.authorization,
	)
	return params.authorization, revision, committed
}

// AuthorizeJoin checks that a user can join a voice channel and returns
// media plane connection details.
// POST /channels/:id/voice/join
func (h *Handler) AuthorizeJoin(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")
	isMediaHop := middleware.IsMediaPlaneServiceHop(c)
	admission, ok := h.parseUnpausedVoiceJoinAdmission(c, channelID, userID, isMediaHop)
	if !ok {
		return
	}
	// The visibility advisory lock needs a stable key before the transaction;
	// revalidation under that lock below remains authoritative.
	preflightServerID, ok := h.preflightVoiceJoinServer(c, channelID)
	if !ok {
		return
	}
	// Finalize any expired soft-disconnect slot (and its held move_granted
	// override) BEFORE running RBAC/temp-grant authorization so a post-deadline
	// reconnect can never ride an expired temp grant while waiting for the 2s reaper.
	if !h.reapExpiredSoftPresenceBeforeJoin(c, userID) {
		return
	}
	// Both resolvers may read through to Postgres. Do that before acquiring the
	// credential and visibility fences so a cold cache cannot lease a second
	// pool connection while the authorization transaction owns the first.
	userTier, serverTier := h.resolveVoiceJoinTiers(c.Request.Context(), userID, preflightServerID)

	// The credential guard owns the users row until the authoritative channel,
	// membership, and permission decision has been made. Committing it before
	// those reads would let a concurrent credential reset linearize between the
	// guard and the successful media-admission response.
	tx, err := h.db.BeginTx(c.Request.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("voice join: begin credential transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("voice join: credential transaction rollback", "error", rbErr)
		}
	}()
	authorization, authorized := h.recheckActivatedVoiceJoin(c, tx, preflightServerID, channelID, userID)
	if !authorized {
		return
	}
	channelID = authorization.channelID
	// Read the managed key only after the authoritative membership and
	// permission check, so a key outage cannot tell a non-member that a channel
	// exists (503 vs 403), and still before any admission side effect.
	iceServers, err := h.cfg.ICEServersChecked(userID)
	if err != nil {
		h.log.Error("Voice join TURN key unavailable", "failure_class", "turn_runtime")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedAuthorize})
		return
	}

	var completed bool
	var authorizationRevision int64
	authorization, authorizationRevision, completed = h.finalizeVoiceJoinAuthorizationTx(c, voiceJoinFinalizeParams{
		tx:                tx,
		isMediaHop:        isMediaHop,
		preflightServerID: preflightServerID,
		channelID:         channelID,
		userID:            userID,
		admission:         admission,
		authorization:     authorization,
	})
	if !completed {
		return
	}
	channelID = authorization.channelID
	// Resolve the server's Mach tier once and reuse it for both the media
	// entitlement and the room-cap tier below: same serverID and request
	// context, so the result is identical, and once #1556 makes serverTier a
	// real (Redis read-through) resolution this avoids a redundant round-trip
	// per channel join.
	// Room-scoped producer caps (#1542) follow the SERVER's Mach tier — the server
	// SUBSCRIPTION provisions the channel's egress capacity, so neither a premium
	// member nor a premium owner on a free server may raise a (large/public)
	// channel's cap (ADR-0029 amendment 2026-07-10, superseding the former
	// server-owner personal-tier resolution). serverTier is the #1556 seam
	// (Groundspeed today; real Mach when server subscriptions ship) and
	// RoomCapTierForServer collapses the ladder to the media-plane's binary
	// free/premium wire, fail-closed to free. The field name stays room_owner_tier
	// for wire stability. DMs do NOT carry this field (see dm/handlers.go) — there
	// the media-plane derives the cap from the max present-participant tier.
	mediaEnt, roomOwnerTier := resolveVoiceJoinMediaEntitlements(userTier, serverTier, authorization.audioQualityTier)

	h.log.Info("Voice join authorized", "user_id", sanitizeLogValue(userID), "channel_id", sanitizeLogValue(channelID), "server_id", sanitizeLogValue(authorization.serverID), "media_tier", mediaEnt.Tier)

	mediaURL, ok := h.claimVoiceJoinPlacement(c, channelID, userID)
	if !ok {
		return
	}
	response := gin.H{
		"allowed":            true,
		"media_server_url":   mediaURL,
		"ice_servers":        iceServers,
		"permissions":        strconv.FormatInt(int64(authorization.permissions), 10),
		"server_muted":       authorization.serverMuted,
		"server_deafened":    authorization.serverDeafened,
		"media_entitlements": mediaEnt,
		"room_owner_tier":    roomOwnerTier,
		// CV-CAN-017: server-authoritative display identity, resolved from the
		// authenticated user_id. The media-plane uses these in place of the
		// client-supplied handshake values so a member cannot spoof its display
		// identity to peers. display_name/avatar_url are empty strings when unset.
		"username":     authorization.username,
		"display_name": authorization.displayName.String,
		"avatar_url":   authorization.avatarURL.String,
		"channel": gin.H{
			"id":                 channelID,
			"name":               authorization.channelName,
			"server_id":          authorization.serverID,
			"audio_quality_tier": authorization.audioQualityTier,
		},
	}
	addVoiceAdmissionRevision(response, isMediaHop, authorizationRevision)
	c.JSON(http.StatusOK, response)
}

// commitVoiceJoinAuthorization records any media admission, rechecks the
// requester's login family and commits the credential transaction.
func (h *Handler) commitVoiceJoinAuthorization(c *gin.Context, tx *sql.Tx, isMediaHop bool, channelID, userID string, admission voiceJoinAdmission, authorization voiceJoinAuthorization) (int64, bool) {
	revision, authorized := h.maybeAuthorizeMediaVoiceAdmission(c, tx, isMediaHop, channelID, userID, admission)
	if !authorized || !recheckVoiceFamilyBeforeCommit(c, tx, authorization) {
		return 0, false
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("voice join: commit credential transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAuthorize})
		return 0, false
	}
	return revision, true
}

// claimVoiceJoinPlacement selects the room's media node and, when placement
// is enabled, mints the join intent that node will require.
func (h *Handler) claimVoiceJoinPlacement(c *gin.Context, channelID, userID string) (string, bool) {
	mediaURL, err := h.roomPlacement.Select(c.Request.Context(), channelID, h.cfg.MediaPlaneURL)
	if err != nil {
		h.log.Error("Failed to claim voice room placement", "failure_class", "placement")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedAuthorize})
		return "", false
	}
	if !h.roomPlacement.Enabled {
		return mediaURL, true
	}
	if err := h.roomPlacement.MintJoinIntent(c.Request.Context(), channelID, userID); err != nil {
		h.log.Error("Failed to mint voice join intent", "failure_class", "placement")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedAuthorize})
		return "", false
	}
	return mediaURL, true
}

// --- Server-enforced voice moderation ---

const (
	errMsgInvalidChannelID       = "Invalid channel ID"
	errMsgInvalidServerID        = "Invalid server ID"
	errMsgInvalidUserID          = "Invalid user ID"
	errMsgNotMember              = "Not a member of this server"
	errMsgFetchParticipants      = "Failed to fetch participants"
	errMsgFailedAuthorize        = "Failed to authorize"
	errMsgFailedRevokeTempAccess = "Failed to revoke temporary access"
	errMsgInsufficientPerms      = "Insufficient permissions"
	errMsgFailedCheckPerms       = "Failed to check permissions"
	errMsgFailedCheckMember      = "Failed to check membership"
	errMsgFailedUnmuteMember     = "Failed to unmute member"
	errMsgFailedDisconnectMember = "Failed to disconnect member"
	errMsgTargetNotMember        = "Target user is not a member of this server"
	errMsgHierarchyViolation     = "Cannot moderate a member with equal or higher role position"
	errMsgTargetNotInVoice       = "Target user is not in a voice channel"
	errMsgCannotTargetSelf       = "Cannot target yourself"
)

// voiceModContext holds the validated state from authorizeVoiceModWith.
type voiceModContext struct {
	serverID string
	targetID string
	// self is true only when the route allows a self action and the actor is
	// the target (compared canonically); the permission and hierarchy steps
	// were skipped for it.
	self bool
	// parent, sub and scope are the route's voiceModPreamble, carried into
	// revalidateVoiceModAuthorityTx so the transaction repeats the scope's
	// steps.
	parent, sub rbac.Permission
	scope       voiceModScope
	// rank and need are set by revalidateVoiceModAuthorityTx for a ranked
	// scope and for scopeServer, on the transaction's snapshot: the target's
	// VoiceRank and what the actor must hold at each channel the action
	// touches (voiceNeed). For scopeServer the actor must also hold need at
	// server scope (revalidateVoiceModServerTx).
	rank rbac.VoiceRank
	need rbac.Permission
	// poolNeed is the need the refuse-only pool step computed (the parent
	// when its rank read failed or was invalid). Only preflightMoveDestination
	// and preflightRevokeChannelScope read it; the transaction recomputes
	// need and never reads poolNeed.
	poolNeed rbac.Permission
	// targetIsOwner is set with rank, and only when rank is RankBelow: the
	// target owns the server. The any-rank audit row records it; no
	// authorization decision reads it.
	targetIsOwner bool
	// extraAnyRank holds any-rank bits a second rank pass in the same
	// transaction needed. ServerUndeafen of a server-muted target sets Mute
	// any rank when its mute pass ranked the actor below the target. The
	// any-rank audit row records it with sub. No authorization decision reads
	// it.
	extraAnyRank rbac.Permission
}

var (
	errVoiceModActorNotMember = errors.New("voice moderation actor is not a member")
	errVoiceModPermission     = errors.New("voice moderation permission denied")
	errVoiceModHierarchy      = errors.New("voice moderation hierarchy denied")
)

// voiceModReadError is a failed step in revalidateVoiceModAuthorityTx, carrying
// the failure_class its 500 logs in place of the call site's class: one class
// per read (membership, rank, target owner, permission), plus
// voice_mod_zero_permission and voice_mod_rank_invalid for a ranked scope or
// scopeServer whose bits or rank cannot be decided.
type voiceModReadError struct {
	class string
	err   error
}

func (e voiceModReadError) Error() string { return e.err.Error() }
func (e voiceModReadError) Unwrap() error { return e.err }

// isVoiceModAuthorityError reports whether err came from
// revalidateVoiceModAuthorityTx: a refusal, or a failed read that
// respondVoiceModAuthorityTxError logs with its own failure_class.
func isVoiceModAuthorityError(err error) bool {
	var read voiceModReadError
	return errors.Is(err, errVoiceModActorNotMember) || errors.Is(err, errVoiceModPermission) ||
		errors.Is(err, errVoiceModHierarchy) || errors.As(err, &read)
}

// revalidateVoiceModAuthorityTx repeats the RBAC decision inside the effect
// transaction. Credential epochs do not change for role or membership changes,
// so the preflight check alone cannot authorize a later mutation. Membership
// comes first for every scope. A ranked scope then ranks the target again and
// sets mod.rank and mod.need (revalidateVoiceModRankTx); the caller decides
// mod.need at the channels the action touches: the session channels, the move
// destination and sources, or the revoke's named channel. scopeServer runs
// revalidateVoiceModServerTx, which also sets mod.rank and mod.need; its
// caller then runs refuseVisibleChannelDenyTx. An unknown scope is an error
// here, never a pass. A self-move does not call it (revalidateMoveActorTx).
func revalidateVoiceModAuthorityTx(
	ctx context.Context, tx *sql.Tx, resolver *rbac.Resolver, mod *voiceModContext, actorID string,
) error {
	if !mod.scope.ranked() && mod.scope != scopeServer {
		return fmt.Errorf("revalidate voice moderation: unsupported scope %d", mod.scope)
	}
	member, err := serverMemberExistsTx(ctx, tx, mod.serverID, actorID)
	if err != nil {
		return voiceModReadError{"voice_mod_membership_read", fmt.Errorf("revalidate voice moderation membership: %w", err)}
	}
	if !member {
		return errVoiceModActorNotMember
	}
	if mod.scope == scopeServer {
		return revalidateVoiceModServerTx(ctx, tx, resolver, mod, actorID)
	}
	return revalidateVoiceModRankTx(ctx, tx, resolver, mod, actorID)
}

// revalidateVoiceModServerTx is scopeServer's step of
// revalidateVoiceModAuthorityTx (§7.2 route table, L10, L13), on tx and
// uncached: the parent at server scope (errVoiceModPermission), then the rank
// step the ranked scopes share (revalidateVoiceModRankTx, which sets mod.rank
// and mod.need and refuses RankSelf), then mod.need at server scope
// (errVoiceModHierarchy, A15). Both tests are hasAllPerms on the server-scope
// value (D-P9). A zero parent or sub is errVoiceModZeroPermission.
func revalidateVoiceModServerTx(
	ctx context.Context, tx *sql.Tx, resolver *rbac.Resolver, mod *voiceModContext, actorID string,
) error {
	if mod.parent == 0 || mod.sub == 0 {
		return voiceModReadError{"voice_mod_zero_permission", errVoiceModZeroPermission}
	}
	perms, err := resolver.ResolveServerPermissionsTx(ctx, tx, mod.serverID, actorID)
	if err != nil {
		if errors.Is(err, rbac.ErrNotMember) {
			return errVoiceModActorNotMember
		}
		return voiceModReadError{"voice_mod_permission_read", fmt.Errorf("revalidate voice moderation permission: %w", err)}
	}
	if !hasAllPerms(perms, mod.parent) {
		return errVoiceModPermission
	}
	if err := revalidateVoiceModRankTx(ctx, tx, resolver, mod, actorID); err != nil {
		return err
	}
	if !hasAllPerms(perms, mod.need) {
		return errVoiceModHierarchy
	}
	return nil
}

// revalidateVoiceModRankTx is the rank step of the ranked scopes and of
// scopeServer (revalidateVoiceModServerTx): VoiceRankTx and voiceNeed on tx, uncached, so
// a rank or an any-rank bit lost after the pool step is seen here. RankSelf is
// errVoiceModHierarchy. A zero parent or sub is errVoiceModZeroPermission. For
// a RankBelow target it also records whether the target owns the server.
func revalidateVoiceModRankTx(
	ctx context.Context, tx *sql.Tx, resolver *rbac.Resolver, mod *voiceModContext, actorID string,
) error {
	if mod.parent == 0 || mod.sub == 0 {
		return voiceModReadError{"voice_mod_zero_permission", errVoiceModZeroPermission}
	}
	rank, err := resolver.VoiceRankTx(ctx, tx, mod.serverID, actorID, mod.targetID)
	if err != nil {
		return voiceModReadError{"voice_mod_rank_read", fmt.Errorf("revalidate voice moderation rank: %w", err)}
	}
	need, err := voiceNeed(rank, mod.parent, mod.sub)
	if err != nil {
		if errors.Is(err, errVoiceModHierarchy) {
			return err
		}
		return voiceModReadError{"voice_mod_rank_invalid", fmt.Errorf("revalidate voice moderation need: %w", err)}
	}
	targetIsOwner := false
	if rank == rbac.RankBelow {
		if targetIsOwner, err = targetIsServerOwnerTx(ctx, tx, mod.serverID, mod.targetID); err != nil {
			return voiceModReadError{"voice_mod_owner_read", fmt.Errorf("revalidate voice moderation target owner: %w", err)}
		}
	}
	mod.rank, mod.need, mod.targetIsOwner = rank, need, targetIsOwner
	return nil
}

// respondVoiceModAuthorityTxError answers revalidateVoiceModAuthorityTx's error: a
// refusal's 403, or a failed read's 500 logged with its failure_class (the
// read's own class, else failureClass) and the call site's logArgs.
func (h *Handler) respondVoiceModAuthorityTxError(c *gin.Context, err error, genericMsg, failureClass string, logArgs ...any) {
	switch {
	case errors.Is(err, errVoiceModActorNotMember):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
	case errors.Is(err, errVoiceModPermission):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
	case errors.Is(err, errVoiceModHierarchy):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgHierarchyViolation})
	default:
		h.log.Error(genericMsg, append([]any{"failure_class", voiceModFailureClass(err, failureClass), "error", err}, logArgs...)...)
		c.JSON(http.StatusInternalServerError, gin.H{"error": genericMsg})
	}
}

// voiceModFailureClass is the failure_class a failed read logs: the read's own
// class, then voice_mod_zero_permission for a bare zero-permission guard from
// any helper, else the call site's fallback.
func voiceModFailureClass(err error, fallback string) string {
	var read voiceModReadError
	if errors.As(err, &read) {
		return read.class
	}
	if errors.Is(err, errVoiceModZeroPermission) {
		return "voice_mod_zero_permission"
	}
	return fallback
}

// guardVoiceModEffectTx establishes the server authority lock before the users
// lock, then verifies the actor against the same committed RBAC state as the
// mutation or external effect that follows (revalidateVoiceModAuthorityTx,
// which sets mod.rank and mod.need for a ranked scope and scopeServer).
func (h *Handler) guardVoiceModEffectTx(c *gin.Context, tx *sql.Tx, mod *voiceModContext, failMsg string) bool {
	if err := rbac.LockServerVisibilityCapture(c.Request.Context(), tx, mod.serverID); err != nil {
		h.log.Error(failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return false
	}
	actorID := c.GetString("user_id")
	if err := credepoch.GuardFamilyTx(c.Request.Context(), tx, actorID, middleware.TokenCredentialEpoch(c)); err != nil {
		h.respondVoiceGuardTxError(c, err, failMsg)
		return false
	}
	if err := revalidateVoiceModAuthorityTx(c.Request.Context(), tx, h.resolver, mod, actorID); err != nil {
		h.respondVoiceModAuthorityTxError(c, err, failMsg, "voice_mod_revalidate")
		return false
	}
	return true
}

// guardServerEnforcementTx is guardVoiceModEffectTx for the persistent
// server mute and deafen and their undo (scopeServer), followed by
// refuseVisibleChannelDenyTx with the route's parent and the rank's need
// (L11). It runs before any write and before ServerUnmute's FOR UPDATE read.
// It returns the visible channels, which the any-rank audit row lists. It
// writes the error response and returns false on a refusal.
func (h *Handler) guardServerEnforcementTx(c *gin.Context, tx *sql.Tx, mod *voiceModContext, failMsg string) ([]string, bool) {
	if !h.guardVoiceModEffectTx(c, tx, mod, failMsg) {
		return nil, false
	}
	visible, err := h.refuseVisibleChannelDenyTx(c.Request.Context(), tx, mod.serverID, c.GetString("user_id"), mod.targetID, mod.parent, mod.need)
	if err != nil {
		h.respondVoiceModAuthorityTxError(c, err, failMsg, "voice_server_channel_authority_read")
		return nil, false
	}
	return visible, true
}

// refuseVisibleChannelDenyTx is the channel step of the persistent server mute
// and deafen and their undo (L11, D-P11). For every voice channel the effect
// reaches (serverEnforcementChannelsTx: the target is in it, is joining it or
// holds a voice session in it; no row lock, U11), it resolves the actor's
// permissions there with resolveActorVoiceModChannelTx. A channel that
// is absent, or on which the actor lacks View Voice Channels, is skipped, so a
// hidden channel never blocks and a refusal never reveals it (D-P12). On a
// visible channel voiceChannelSplit decides (D-P9, A15): without parent it is
// errVoiceModPermission, with parent but without need errVoiceModHierarchy.
// The actor's raw Administrator is read once (actorAdmin) and passes every
// channel. A zero parent or need is errVoiceModZeroPermission. A target in no
// voice channel returns nil, nil: server scope alone decides. visible lists
// those visible channels in serverEnforcementChannelsTx's order.
func (h *Handler) refuseVisibleChannelDenyTx(
	ctx context.Context, tx *sql.Tx, serverID, actorID, targetID string, parent, need rbac.Permission,
) (visible []string, err error) {
	if parent == 0 || need == 0 {
		return nil, errVoiceModZeroPermission
	}
	channelIDs, err := serverEnforcementChannelsTx(ctx, tx, serverID, targetID)
	if err != nil || len(channelIDs) == 0 {
		return nil, err
	}
	actorAdmin, err := actorRawAdministratorTx(ctx, tx, serverID, actorID)
	if err != nil {
		return nil, err
	}
	for _, channelID := range channelIDs {
		perms, present, err := resolveActorVoiceModChannelTx(ctx, tx, h.resolver, serverID, actorID, channelID)
		if err != nil {
			return nil, err
		}
		if !present || !voiceChannelHasAll(perms, rbac.PermViewVoiceChannels, actorAdmin) {
			continue
		}
		if err := voiceChannelSplit(perms, parent, need, actorAdmin); err != nil {
			return nil, err
		}
		visible = append(visible, channelID)
	}
	return visible, nil
}

func canonicalVoiceModParams(c *gin.Context) (string, string, bool) {
	serverID, err := requestid.Param(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return "", "", false
	}
	targetID, err := requestid.Param(c, "userId")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidUserID})
		return "", "", false
	}
	return serverID, targetID, true
}

// checkMembership verifies that userID is a member of serverID.
// Returns false and sends the HTTP error response if the check fails.
func (h *Handler) checkMembership(c *gin.Context, serverID, userID string) bool {
	var exists bool
	if err := h.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID).Scan(&exists); err != nil {
		h.log.Error(errMsgFailedCheckMember, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckMember})
		return false
	}
	if !exists {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
		return false
	}
	return true
}

type serverEnforcementSnapshot struct {
	serverMuted     bool
	serverDeafened  bool
	authorizationID int64
	channelIDs      []string
}

// serverEnforcementSnapshotTx reads the post-mutation moderation state and
// gives it one monotonic control-plane revision before the surrounding
// visibility-locked transaction commits. The media plane rejects older
// snapshots, including one that races a staged A2 promotion.
func serverEnforcementSnapshotTx(
	ctx context.Context, tx *sql.Tx, serverID, targetID string,
) (snapshot serverEnforcementSnapshot, returnErr error) {
	if err := tx.QueryRowContext(ctx, `
		SELECT server_muted, server_deafened
		FROM server_members
		WHERE server_id = $1 AND user_id = $2
	`, serverID, targetID).Scan(&snapshot.serverMuted, &snapshot.serverDeafened); err != nil {
		return serverEnforcementSnapshot{}, fmt.Errorf("read server enforcement state: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT nextval('voice_authorization_revision_seq')`).Scan(&snapshot.authorizationID); err != nil || snapshot.authorizationID <= 0 {
		if err == nil {
			err = errors.New("invalid voice authorization revision")
		}
		return serverEnforcementSnapshot{}, fmt.Errorf("allocate server enforcement revision: %w", err)
	}
	channelIDs, err := serverEnforcementChannelsTx(ctx, tx, serverID, targetID)
	if err != nil {
		return serverEnforcementSnapshot{}, err
	}
	snapshot.channelIDs = channelIDs
	return snapshot, nil
}

// serverEnforcementChannelsTx lists the voice channels of serverID that a
// server mute or deafen of targetID reaches: those the target is in
// (participant rows), is joining (pending admissions, expired ones included)
// or holds a channel voice session in. Participant channels come first, then
// pending, then sessions, each group by channel ID. It takes no row lock.
func serverEnforcementChannelsTx(
	ctx context.Context, tx *sql.Tx, serverID, targetID string,
) (channelIDs []string, returnErr error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT channel_id
		FROM (
			SELECT participant.channel_id, 0 AS source_priority
			FROM voice_participants AS participant
			JOIN channels AS channel ON channel.id = participant.channel_id
			WHERE channel.server_id = $1 AND participant.user_id = $2
			UNION ALL
			SELECT pending.channel_id, 1 AS source_priority
			FROM voice_pending_admissions AS pending
			JOIN channels AS channel ON channel.id = pending.channel_id
			WHERE channel.server_id = $1 AND pending.user_id = $2
			UNION ALL
			SELECT session.room_id AS channel_id, 2 AS source_priority
			FROM voice_enforcement_sessions AS session
			JOIN channels AS channel ON channel.id = session.room_id
			WHERE session.room_kind = 'channel' AND channel.server_id = $1 AND session.user_id = $2
		) AS voice_channels
		GROUP BY channel_id
		ORDER BY MIN(source_priority), channel_id
	`, serverID, targetID)
	if err != nil {
		return nil, fmt.Errorf("discover server enforcement channels: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close server enforcement channel discovery: %w", closeErr))
		}
	}()
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return nil, fmt.Errorf("scan server enforcement channel: %w", err)
		}
		channelIDs = append(channelIDs, channelID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate server enforcement channels: %w", err)
	}
	return channelIDs, nil
}

func firstEnforcementChannel(snapshot serverEnforcementSnapshot) string {
	if len(snapshot.channelIDs) == 0 {
		return ""
	}
	return snapshot.channelIDs[0]
}

// broadcastVoiceStateUpdate sends a voice_state_update WS event to current server
// subscribers who retain permission to view the affected voice channel.
func (h *Handler) broadcastVoiceStateUpdate(serverID, targetID, channelID, action string) {
	serverUUID, serverErr := uuid.Parse(serverID)
	channelUUID, channelErr := uuid.Parse(channelID)
	targetUUID, targetErr := uuid.Parse(targetID)
	if serverErr != nil || channelErr != nil || targetErr != nil {
		return
	}
	h.hub.BroadcastToServerVoiceParticipant(serverUUID, channelUUID, targetUUID, websocket.OutgoingMessage{
		Type: "voice_state_update",
		Data: map[string]interface{}{
			"action":     action,
			"user_id":    targetID,
			"server_id":  serverID,
			"channel_id": channelID,
		},
	})
}

// enforcementParams groups the per-action strings for applyServerEnforcement.
type enforcementParams struct {
	query      string // SQL UPDATE statement
	action     string // action field in the durable command
	wsAction   string // action field in WS broadcast
	successMsg string // HTTP 200 message
	failMsg    string // HTTP 500 / log message
	// auditAction is the action field of the any-rank audit row.
	auditAction string
	// memberAuditAction is the atomic audit_log action recorded in the same transaction.
	memberAuditAction string
	// beforeWrite, when set, runs after guardServerEnforcementTx and before the
	// UPDATE. It writes the response and returns false on a refusal.
	beforeWrite func(c *gin.Context, tx *sql.Tx, mod *voiceModContext, failMsg string) bool
}

// applyServerEnforcement saves policy and its exact enforcement obligations in
// one transaction, then broadcasts the saved policy after confirmed commit and
// writes the any-rank audit row when the actor ranked below the target.
func (h *Handler) applyServerEnforcement(c *gin.Context, ctx *voiceModContext, p enforcementParams) {
	tx, err := h.db.BeginTx(c.Request.Context(), nil)
	if err != nil {
		h.log.Error(p.failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": p.failMsg})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("voice enforcement rollback failed", "error", rbErr)
		}
	}()
	visible, ok := h.guardServerEnforcementTx(c, tx, ctx, p.failMsg)
	if !ok {
		return
	}
	if p.beforeWrite != nil && !p.beforeWrite(c, tx, ctx, p.failMsg) {
		return
	}
	result, err := tx.ExecContext(c.Request.Context(), p.query, ctx.serverID, ctx.targetID)
	if err != nil {
		h.log.Error(p.failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": p.failMsg})
		return
	}
	rowsAffected, raErr := result.RowsAffected()
	if raErr != nil {
		h.log.Error("Failed to check rows affected", "error", raErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": p.failMsg})
		return
	}
	if rowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgTargetNotMember})
		return
	}
	snapshot, err := serverEnforcementSnapshotTx(c.Request.Context(), tx, ctx.serverID, ctx.targetID)
	if err != nil {
		h.log.Error(p.failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": p.failMsg})
		return
	}
	actorID := c.GetString("user_id")
	if err := enqueueServerVoiceSnapshotTx(c.Request.Context(), tx, ctx.serverID, ctx.targetID, actorID, p.action, snapshot); err != nil {
		if respondVoiceCommandQueueFull(c, err) {
			return
		}
		h.log.Error(p.failMsg, "failure_class", "voice_command_enqueue_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": p.failMsg})
		return
	}
	receipt, err := h.audit.LogTx(c.Request.Context(), tx, rbac.AuditLogEntry{
		ServerID:   ctx.serverID,
		ActorID:    &actorID,
		Action:     p.memberAuditAction,
		TargetType: "member",
		TargetID:   &ctx.targetID,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": p.failMsg})
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error(p.failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": p.failMsg})
		return
	}
	receipt.Confirm(c.Request.Context())
	h.broadcastVoiceStateUpdate(ctx.serverID, ctx.targetID, firstEnforcementChannel(snapshot), p.wsAction)
	h.auditVoiceModAnyRank(c.Request.Context(), ctx, actorID, p.auditAction, visible)
	c.JSON(http.StatusOK, gin.H{"message": p.successMsg, "enforcement_status": "queued"})
}

// userLevelAction commits exact session commands before accepting queued work.
// parent is the action's permission and sub its any-rank bit: a target the
// actor reaches needs parent at each visible channel the target has a session
// in, and any other target needs parent and sub there (scopeSession, L2, L10).
// No server-scope permission is required, so a channel-granted parent
// authorizes the session action in that channel. After commit, an action on a
// target the actor ranked below writes the any-rank audit row as "user_" and
// action, listing the kept sessions' channels.
func (h *Handler) userLevelAction(c *gin.Context, parent, sub rbac.Permission, action, successMsg, failMsg string) {
	if targetID, err := requestid.Param(c, "userId"); err == nil && c.GetString("user_id") == targetID {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgCannotTargetSelf})
		return
	}
	ctx := h.authorizeVoiceModWith(c, voiceModPreamble{parent: parent, sub: sub, scope: scopeSession})
	if ctx == nil {
		return
	}
	tx, err := h.db.BeginTx(c.Request.Context(), nil)
	if err != nil {
		h.log.Error(failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("user voice action rollback failed", "error", rbErr)
		}
	}()
	if !h.guardVoiceModEffectTx(c, tx, ctx, failMsg) {
		return
	}

	specs, err := captureServerVoiceCommandSpecsTx(c.Request.Context(), tx, ctx.serverID, ctx.targetID, "user_moderation", action, "")
	if err != nil {
		h.log.Error(failMsg, "failure_class", "voice_command_enqueue_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return
	}
	// Channel scope (voice moderation authority): sessions in channels the
	// actor cannot see are dropped; a visible channel without parent refuses
	// as insufficient, and one with parent but without the rank’s need as
	// hierarchy (A15).
	specs, err = filterAuthorizedSessionSpecsTx(c.Request.Context(), tx, h.resolver, voiceActor{serverID: ctx.serverID, userID: c.GetString("user_id")}, parent, ctx.need, specs)
	if err != nil {
		h.respondVoiceModAuthorityTxError(c, err, failMsg, "voice_session_authority_read")
		return
	}
	if len(specs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTargetNotInVoice})
		return
	}

	if err := enqueueServerVoiceCommandsTx(c.Request.Context(), tx, specs, c.GetString("user_id")); err != nil {
		if respondVoiceCommandQueueFull(c, err) {
			return
		}
		h.log.Error(failMsg, "failure_class", "voice_command_enqueue_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error(failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return
	}

	h.auditVoiceModAnyRank(c.Request.Context(), ctx, c.GetString("user_id"), "user_"+action, specChannelIDs(specs))
	c.JSON(http.StatusAccepted, gin.H{"message": successMsg, "enforcement_status": "queued"})
}

// ServerMute applies a persistent server-level mute to a member.
// POST /servers/:id/voice/:userId/mute
func (h *Handler) ServerMute(c *gin.Context) {
	ctx := h.authorizeVoiceModWith(c, voiceModPreamble{parent: rbac.PermMuteMembers, sub: rbac.PermMuteMembersAnyRank, scope: scopeServer})
	if ctx == nil {
		return
	}
	h.applyServerEnforcement(c, ctx, enforcementParams{
		query:  `UPDATE server_members SET server_muted = true WHERE server_id = $1 AND user_id = $2`,
		action: "mute", wsAction: "server_muted", auditAction: "server_mute", memberAuditAction: "member_server_muted",
		successMsg: "Server mute policy saved; enforcement queued", failMsg: "Failed to mute member",
	})
}

// ServerUnmute removes a persistent server-level mute from a member.
// DELETE /servers/:id/voice/:userId/mute
func (h *Handler) ServerUnmute(c *gin.Context) {
	ctx := h.authorizeVoiceModWith(c, voiceModPreamble{parent: rbac.PermMuteMembers, sub: rbac.PermMuteMembersAnyRank, scope: scopeServer})
	if ctx == nil {
		return
	}
	tx, err := h.db.BeginTx(c.Request.Context(), nil)
	if err != nil {
		h.log.Error("Failed to begin server-unmute transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUnmuteMember})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("server-unmute rollback failed", "error", rbErr)
		}
	}()
	visible, ok := h.guardServerEnforcementTx(c, tx, ctx, errMsgFailedUnmuteMember)
	if !ok {
		return
	}

	// Check if target is server_deafened — cannot unmute without undeafening first
	var serverDeafened bool
	if err := tx.QueryRowContext(c.Request.Context(), `SELECT server_deafened FROM server_members WHERE server_id = $1 AND user_id = $2 FOR UPDATE`,
		ctx.serverID, ctx.targetID).Scan(&serverDeafened); err != nil {
		if err == sql.ErrNoRows {
			c.JSON(http.StatusNotFound, gin.H{"error": errMsgTargetNotMember})
			return
		}
		h.log.Error("Failed to check deafen state", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUnmuteMember})
		return
	}
	if serverDeafened {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Cannot unmute a server-deafened member; undeafen first"})
		return
	}

	// Remove server mute
	if _, err := tx.ExecContext(c.Request.Context(), `UPDATE server_members SET server_muted = false WHERE server_id = $1 AND user_id = $2`,
		ctx.serverID, ctx.targetID); err != nil {
		h.log.Error("Failed to server-unmute member", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUnmuteMember})
		return
	}

	snapshot, err := serverEnforcementSnapshotTx(c.Request.Context(), tx, ctx.serverID, ctx.targetID)
	if err != nil {
		h.log.Error(errMsgFailedUnmuteMember, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUnmuteMember})
		return
	}
	actorID := c.GetString("user_id")
	if err := enqueueServerVoiceSnapshotTx(c.Request.Context(), tx, ctx.serverID, ctx.targetID, actorID, "unmute", snapshot); err != nil {
		if respondVoiceCommandQueueFull(c, err) {
			return
		}
		h.log.Error(errMsgFailedUnmuteMember, "failure_class", "voice_command_enqueue_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUnmuteMember})
		return
	}
	receipt, err := h.audit.LogTx(c.Request.Context(), tx, rbac.AuditLogEntry{
		ServerID:   ctx.serverID,
		ActorID:    &actorID,
		Action:     "member_server_unmuted",
		TargetType: "member",
		TargetID:   &ctx.targetID,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUnmuteMember})
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit server-unmute", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUnmuteMember})
		return
	}
	receipt.Confirm(c.Request.Context())
	h.broadcastVoiceStateUpdate(ctx.serverID, ctx.targetID, firstEnforcementChannel(snapshot), "server_unmuted")
	h.auditVoiceModAnyRank(c.Request.Context(), ctx, actorID, "server_unmute", visible)

	c.JSON(http.StatusOK, gin.H{"message": "Server unmute policy saved; enforcement queued", "enforcement_status": "queued"})
}

// ServerDeafen applies a persistent server-level deafen (implies mute) to a member.
// POST /servers/:id/voice/:userId/deafen
func (h *Handler) ServerDeafen(c *gin.Context) {
	ctx := h.authorizeVoiceModWith(c, voiceModPreamble{parent: rbac.PermDeafenMembers, sub: rbac.PermDeafenMembersAnyRank, scope: scopeServer})
	if ctx == nil {
		return
	}
	h.applyServerEnforcement(c, ctx, enforcementParams{
		query:  `UPDATE server_members SET server_muted = true, server_deafened = true WHERE server_id = $1 AND user_id = $2`,
		action: "deafen", wsAction: "server_deafened", auditAction: "server_deafen", memberAuditAction: "member_server_deafened",
		successMsg: "Server deafen policy saved; enforcement queued", failMsg: "Failed to deafen member",
	})
}

// ServerUndeafen removes a persistent server-level deafen (and mute) from a member.
// DELETE /servers/:id/voice/:userId/deafen
func (h *Handler) ServerUndeafen(c *gin.Context) {
	ctx := h.authorizeVoiceModWith(c, voiceModPreamble{parent: rbac.PermDeafenMembers, sub: rbac.PermDeafenMembersAnyRank, scope: scopeServer})
	if ctx == nil {
		return
	}
	h.applyServerEnforcement(c, ctx, enforcementParams{
		query:  `UPDATE server_members SET server_deafened = false, server_muted = false WHERE server_id = $1 AND user_id = $2`,
		action: "undeafen", wsAction: "server_undeafened", auditAction: "server_undeafen", memberAuditAction: "member_server_undeafened",
		successMsg: "Server undeafen policy saved; enforcement queued", failMsg: "Failed to undeafen member",
		beforeWrite: h.guardUndeafenMuteTx,
	})
}

// guardUndeafenMuteTx is the Mute half of ServerUndeafen. The undeafen also
// clears server_muted, so on a server-muted target the actor needs the Mute
// rule too: revalidateVoiceModServerTx and refuseVisibleChannelDenyTx with
// Mute and Mute any rank. Without it a channel deny of Mute, or a missing Mute
// any-rank bit, is lifted through DELETE /deafen. The row is read FOR NO KEY
// UPDATE, the lock the UPDATE of these non-key columns takes anyway; plain FOR
// UPDATE would also conflict with the member_roles FK's FOR KEY SHARE. A
// refusal is A15's 403 and writes nothing. When the mute pass ranks the
// actor below the target, it adds Mute any rank to mod.extraAnyRank for the
// any-rank audit row.
func (h *Handler) guardUndeafenMuteTx(c *gin.Context, tx *sql.Tx, mod *voiceModContext, failMsg string) bool {
	ctx := c.Request.Context()
	var muted bool
	err := tx.QueryRowContext(ctx, `SELECT server_muted FROM server_members WHERE server_id = $1 AND user_id = $2 FOR NO KEY UPDATE`,
		mod.serverID, mod.targetID).Scan(&muted)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgTargetNotMember})
		return false
	}
	if err != nil {
		h.log.Error(failMsg, "failure_class", "voice_undeafen_mute_read", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return false
	}
	if !muted {
		return true
	}
	actorID := c.GetString("user_id")
	muteMod := *mod
	muteMod.parent, muteMod.sub = rbac.PermMuteMembers, rbac.PermMuteMembersAnyRank
	if err := revalidateVoiceModServerTx(ctx, tx, h.resolver, &muteMod, actorID); err != nil {
		h.respondVoiceModAuthorityTxError(c, err, failMsg, "voice_mod_revalidate")
		return false
	}
	if _, err := h.refuseVisibleChannelDenyTx(ctx, tx, mod.serverID, actorID, mod.targetID, muteMod.parent, muteMod.need); err != nil {
		h.respondVoiceModAuthorityTxError(c, err, failMsg, "voice_server_channel_authority_read")
		return false
	}
	if muteMod.rank == rbac.RankBelow {
		mod.extraAnyRank |= muteMod.sub
	}
	return true
}

// UserMute queues a user-level mute for exact registered voice sessions.
// It changes no persistent moderation policy.
// POST /servers/:id/voice/:userId/user-mute
func (h *Handler) UserMute(c *gin.Context) {
	h.userLevelAction(c, rbac.PermMuteMembers, rbac.PermMuteMembersAnyRank, "mute", "User mute command queued", "Failed to mute user")
}

// UserDeafen queues a user-level deafen for exact registered voice sessions.
// It changes no persistent moderation policy.
// POST /servers/:id/voice/:userId/user-deafen
func (h *Handler) UserDeafen(c *gin.Context) {
	h.userLevelAction(c, rbac.PermDeafenMembers, rbac.PermDeafenMembersAnyRank, "deafen", "User deafen command queued", "Failed to deafen user")
}

// --- Force-disconnect (#487 P3) ---

// ServerDisconnect force-disconnects a member from whatever voice channel they
// are currently in within the server. Like /move and the temp-access revoke,
// disconnect follows the voice-local rank rule (scopeDisconnect, L14): Move Members reaches a target of equal or lower
// rank, and Move Members with "Move any rank" reaches every target; a
// non-owner, non-Administrator actor cannot disconnect themselves. There is
// no server-scope step (#452 D-M6). The pool checks membership, ranks the
// target, then refuses an actor who can hold Move Members on no voice channel
// (insufficient) or, for a target they do not reach, Move Members with its
// any-rank bit on none (hierarchy), all before any transaction or voice-state
// read. Inside the transaction, membership and the rank are repeated and
// filterAuthorizedSessionSpecsTx decides Move Members and the rank's need at
// each session's channel. It also requires an exact registered voice session
// in this server (else 409). The committed command later closes those exact
// transports; the resulting voice.left NATS event drives the composite
// temp-grant cleanup for live sessions. Already disconnected rows are
// finalized here under a fresh credential, rank and channel permission check.
//
// POST /servers/:id/voice/:userId/disconnect
func (h *Handler) ServerDisconnect(c *gin.Context) {
	ctx := h.authorizeVoiceModWith(c, voiceModPreamble{
		parent: rbac.PermMoveMembers, sub: rbac.PermMoveMembersAnyRank, scope: scopeDisconnect,
	})
	if ctx == nil {
		return
	}
	tx, err := h.db.BeginTx(c.Request.Context(), nil)
	if err != nil {
		h.log.Error("disconnect: begin transaction",
			"failure_class", "tx_begin", "error_type", fmt.Sprintf("%T", err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDisconnectMember})
		return
	}
	defer h.rollbackDisconnect(tx, "disconnect: rollback")
	if !h.guardVoiceModEffectTx(c, tx, ctx, errMsgFailedDisconnectMember) {
		return
	}

	specs, err := captureServerVoiceCommandSpecsTx(c.Request.Context(), tx, ctx.serverID, ctx.targetID, "disconnect", "disconnect", "moderator_request")
	if err != nil {
		h.log.Error("disconnect: capture exact sessions", "failure_class", "voice_command_enqueue_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDisconnectMember})
		return
	}
	// Channel scope (#452 D-M6): sessions in
	// channels the actor cannot see are dropped; a visible channel without Move
	// refuses as insufficient, and one with Move but without the required rank permission as
	// hierarchy (A15). This is the Move Members decision.
	actorID := c.GetString("user_id")
	actor := voiceActor{serverID: ctx.serverID, userID: actorID}
	specs, err = filterAuthorizedSessionSpecsTx(c.Request.Context(), tx, h.resolver, actor,
		ctx.parent, ctx.need, specs)
	if err != nil {
		h.respondVoiceModAuthorityTxError(c, err, errMsgFailedDisconnectMember, "voice_disconnect_authority_read")
		return
	}
	softChannelIDs, err := captureAuthorizedSoftDisconnectedChannelsTx(
		c.Request.Context(), tx, h.resolver, actor, ctx.targetID, ctx.parent, ctx.need,
	)
	if err != nil {
		h.respondVoiceModAuthorityTxError(c, err, errMsgFailedDisconnectMember, "voice_disconnect_authority_read")
		return
	}
	if len(specs) == 0 && len(softChannelIDs) == 0 {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTargetNotInVoice})
		return
	}
	// One request can commit active commands and several terminal cleanups.
	// Accumulate only effects whose transaction actually used the rank grant.
	audit := voiceAnyRankAudit{serverID: ctx.serverID, actorID: actorID, targetID: ctx.targetID, action: "disconnect"}
	defer func() {
		if len(audit.channelIDs) > 0 {
			h.auditVoiceAnyRank(c.Request.Context(), audit)
		}
	}()
	if len(specs) == 0 {
		// No live SFU socket remains for a soft-disconnected user; release the
		// read-only transaction before executing the canonical composite terminal
		// transaction per soft-disconnected channel.
		h.rollbackDisconnect(tx, "disconnect: rollback before soft-presence cleanup")
		h.disconnectSoftDisconnectedChannels(c, ctx, actorID, softChannelIDs, &audit)
		return
	}

	if err := enqueueServerVoiceCommandsTx(c.Request.Context(), tx, specs, actorID); err != nil {
		if respondVoiceCommandQueueFull(c, err) {
			return
		}
		h.log.Error("disconnect: enqueue command", "failure_class", "voice_command_enqueue_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDisconnectMember})
		return
	}
	// The authority decision and exact delivery obligations share one commit.
	// A failed or ambiguous commit is not confirmed queue acceptance.
	if err := h.commitVoiceEffectTx(tx); err != nil {
		h.log.Error("disconnect: commit transaction",
			"failure_class", "tx_commit", "error_type", fmt.Sprintf("%T", err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDisconnectMember})
		return
	}
	audit.addCommittedDisconnect(ctx, specChannelIDs(specs))
	if len(softChannelIDs) > 0 {
		h.finalizeSoftDisconnectedChannelsBestEffort(c, ctx, actorID, softChannelIDs, &audit)
	}
	c.JSON(http.StatusAccepted, gin.H{"message": "Disconnect command queued", "enforcement_status": "queued"})
}

func (h *Handler) rollbackDisconnect(tx *sql.Tx, message string) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		h.log.Error(message, "failure_class", "tx_rollback", "error_type", fmt.Sprintf("%T", err))
	}
}

func captureAuthorizedSoftDisconnectedChannelsTx(
	ctx context.Context,
	tx *sql.Tx,
	resolver *rbac.Resolver,
	actor voiceActor, targetID string,
	parent, need rbac.Permission,
) (authorized []uuid.UUID, returnErr error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT vp.channel_id
		FROM voice_participants vp
		INNER JOIN channels c ON c.id = vp.channel_id
		WHERE c.server_id = $1
		  AND c.type = 'voice'
		  AND vp.user_id = $2
		  AND vp.disconnected_at IS NOT NULL
		ORDER BY vp.channel_id
	`, actor.serverID, targetID)
	if err != nil {
		return nil, fmt.Errorf("query soft-disconnected server voice channels: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close soft-disconnected server voice channels: %w", closeErr))
		}
	}()
	var candidates []uuid.UUID
	for rows.Next() {
		var channelID uuid.UUID
		if scanErr := rows.Scan(&channelID); scanErr != nil {
			return nil, fmt.Errorf("scan soft-disconnected server voice channel: %w", scanErr)
		}
		candidates = append(candidates, channelID)
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("iterate soft-disconnected server voice channels: %w", rowsErr)
	}
	actorAdmin, err := actorRawAdministratorTx(ctx, tx, actor.serverID, actor.userID)
	if err != nil {
		return nil, err
	}
	for _, channelID := range candidates {
		perms, present, resolveErr := resolveActorVoiceModChannelTx(ctx, tx, resolver, actor.serverID, actor.userID, channelID.String())
		if resolveErr != nil {
			return nil, resolveErr
		}
		if !present || !voiceChannelHasAll(perms, rbac.PermViewVoiceChannels, actorAdmin) {
			continue
		}
		if err := voiceChannelSplit(perms, parent, need, actorAdmin); err != nil {
			return nil, err
		}
		authorized = append(authorized, channelID)
	}
	return authorized, nil
}

func (h *Handler) disconnectSoftDisconnectedChannels(
	c *gin.Context,
	mod *voiceModContext,
	actorID string,
	channelIDs []uuid.UUID,
	audit *voiceAnyRankAudit,
) {
	serverUUID, err := uuid.Parse(mod.serverID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDisconnectMember})
		return
	}
	targetUUID, err := uuid.Parse(mod.targetID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDisconnectMember})
		return
	}
	reqCtx := c.Request.Context()
	tokenEpoch := middleware.TokenCredentialEpoch(c)
	cleaner := h.softPresenceCleaner()
	removedCount := 0
	for _, channelID := range channelIDs {
		chID := channelID
		decision := *mod
		guard := func(txCtx context.Context, termTx *sql.Tx) error {
			if guardErr := credepoch.GuardFamilyTx(txCtx, termTx, actorID, tokenEpoch); guardErr != nil {
				return guardErr
			}
			if authErr := revalidateVoiceModAuthorityTx(txCtx, termTx, h.resolver, &decision, actorID); authErr != nil {
				return authErr
			}
			return requireActorVoiceChannelPermTx(txCtx, termTx, h.resolver, voiceActor{serverID: mod.serverID, userID: actorID}, chID.String(), decision.parent, decision.need)
		}
		removed, finalizeErr := cleaner.finalizeServerVoiceSoftDisconnectGuarded(
			reqCtx, serverUUID, chID, targetUUID, false, actorID, guard,
		)
		if finalizeErr != nil {
			if errors.Is(finalizeErr, credepoch.ErrEpochMismatch) || errors.Is(finalizeErr, credepoch.ErrBlocked) {
				h.respondVoiceGuardTxError(c, finalizeErr, errMsgFailedDisconnectMember)
				return
			}
			if isVoiceModAuthorityError(finalizeErr) {
				h.respondVoiceModAuthorityTxError(c, finalizeErr, errMsgFailedDisconnectMember, "voice_disconnect_authority_read")
				return
			}
			h.log.Error("disconnect: finalize soft-disconnected member",
				"failure_class", "soft_presence_finalize", "error_type", fmt.Sprintf("%T", finalizeErr))
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDisconnectMember})
			return
		}
		if removed {
			removedCount++
			audit.addCommittedDisconnect(&decision, []string{chID.String()})
		}
	}
	if removedCount == 0 {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTargetNotInVoice})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"message": "Disconnect applied", "enforcement_status": "queued"})
}

func (h *Handler) finalizeSoftDisconnectedChannelsBestEffort(
	c *gin.Context,
	mod *voiceModContext,
	actorID string,
	channelIDs []uuid.UUID,
	audit *voiceAnyRankAudit,
) {
	serverUUID, err := uuid.Parse(mod.serverID)
	if err != nil {
		return
	}
	targetUUID, err := uuid.Parse(mod.targetID)
	if err != nil {
		return
	}
	reqCtx := c.Request.Context()
	tokenEpoch := middleware.TokenCredentialEpoch(c)
	cleaner := h.softPresenceCleaner()
	for _, channelID := range channelIDs {
		chID := channelID
		decision := *mod
		guard := func(txCtx context.Context, termTx *sql.Tx) error {
			if guardErr := credepoch.GuardFamilyTx(txCtx, termTx, actorID, tokenEpoch); guardErr != nil {
				return guardErr
			}
			if authErr := revalidateVoiceModAuthorityTx(txCtx, termTx, h.resolver, &decision, actorID); authErr != nil {
				return authErr
			}
			return requireActorVoiceChannelPermTx(txCtx, termTx, h.resolver, voiceActor{serverID: mod.serverID, userID: actorID}, chID.String(), decision.parent, decision.need)
		}
		if removed, finalizeErr := cleaner.finalizeServerVoiceSoftDisconnectGuarded(
			reqCtx, serverUUID, chID, targetUUID, false, actorID, guard,
		); finalizeErr != nil {
			h.log.Warn("disconnect: supplemental soft-presence cleanup failed",
				"failure_class", "soft_presence_finalize", "error_type", fmt.Sprintf("%T", finalizeErr))
		} else if removed {
			audit.addCommittedDisconnect(&decision, []string{chID.String()})
		}
	}
}

const (
	softPresenceScopeServerChannel = "server_channel"
	softPresenceScopeDMCall        = "dm_call"

	errMsgInvalidDismissRequest = "Invalid soft-presence dismiss request"
	errMsgFailedDismissSoft     = "Failed to dismiss soft-presence"
	maxSoftPresenceDismissBytes = 4 * 1024
)

type dismissSoftPresenceRequest struct {
	Scope          string `json:"scope"`
	ChannelID      string `json:"channel_id"`
	ConversationID string `json:"conversation_id"`
}

type parsedDismissSoftPresenceRequest struct {
	scope          string
	channelID      uuid.UUID
	conversationID uuid.UUID
}

func decodeDismissSoftPresenceBody(body io.Reader) (dismissSoftPresenceRequest, bool, string) {
	var req dismissSoftPresenceRequest
	if body == nil {
		return req, false, ""
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxSoftPresenceDismissBytes+1))
	if err != nil || len(raw) > maxSoftPresenceDismissBytes {
		return req, false, errMsgInvalidDismissRequest
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return req, false, ""
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, false, errMsgInvalidDismissRequest
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return req, false, errMsgInvalidDismissRequest
	}
	return req, true, ""
}

func applyDismissScopeTarget(
	rawID, expectedScope, invalidErr, mismatchErr string,
	parsed *parsedDismissSoftPresenceRequest,
	assign func(uuid.UUID),
) string {
	if rawID == "" {
		return ""
	}
	id, err := uuid.Parse(rawID)
	if err != nil || id == uuid.Nil {
		return invalidErr
	}
	if parsed.scope != "" && parsed.scope != expectedScope {
		return mismatchErr
	}
	parsed.scope = expectedScope
	assign(id)
	return ""
}

func parseDismissSoftPresenceRequest(body io.Reader) (parsedDismissSoftPresenceRequest, string) {
	var parsed parsedDismissSoftPresenceRequest
	req, hasBody, errMsg := decodeDismissSoftPresenceBody(body)
	if errMsg != "" || !hasBody {
		return parsed, errMsg
	}
	if req.Scope != "" && req.Scope != softPresenceScopeServerChannel && req.Scope != softPresenceScopeDMCall {
		return parsed, "Invalid scope"
	}
	if req.ChannelID != "" && req.ConversationID != "" {
		return parsed, "Cannot specify both channel_id and conversation_id"
	}
	parsed.scope = req.Scope
	if msg := applyDismissScopeTarget(
		req.ChannelID, softPresenceScopeServerChannel, errMsgInvalidChannelIDBody, "channel_id does not match scope",
		&parsed, func(id uuid.UUID) { parsed.channelID = id },
	); msg != "" {
		return parsed, msg
	}
	if msg := applyDismissScopeTarget(
		req.ConversationID, softPresenceScopeDMCall, "Invalid conversation_id", "conversation_id does not match scope",
		&parsed, func(id uuid.UUID) { parsed.conversationID = id },
	); msg != "" {
		return parsed, msg
	}
	return parsed, ""
}

type dismissSoftPresenceOutcome struct {
	dismissed      bool
	scope          string
	channelID      uuid.UUID
	conversationID uuid.UUID
}

func (h *Handler) handleDismissFinalizeError(c *gin.Context, logMsg string, err error) {
	if errors.Is(err, credepoch.ErrEpochMismatch) || errors.Is(err, credepoch.ErrBlocked) {
		h.respondVoiceGuardTxError(c, err, errMsgFailedDismissSoft)
		return
	}
	h.log.Error(logMsg, "failure_class", "soft_presence_finalize", "error_type", fmt.Sprintf("%T", err))
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDismissSoft})
}

func (h *Handler) dismissServerSoftPresenceForUser(
	c *gin.Context,
	cleaner *NATSSubscriber,
	userUUID uuid.UUID,
	req parsedDismissSoftPresenceRequest,
	credGuard func(context.Context, *sql.Tx) error,
	outcome *dismissSoftPresenceOutcome,
) bool {
	if req.scope != "" && req.scope != softPresenceScopeServerChannel {
		return true
	}
	candidates, lookupErr := cleaner.findOtherSoftDisconnectedServerVoice(c.Request.Context(), userUUID, uuid.Nil)
	if lookupErr != nil {
		h.log.Error("dismiss soft-presence: server lookup failed",
			"failure_class", "soft_presence_lookup", "error_type", fmt.Sprintf("%T", lookupErr))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDismissSoft})
		return false
	}
	for _, candidate := range candidates {
		if req.channelID != uuid.Nil && candidate.channelID != req.channelID {
			continue
		}
		removed, finalizeErr := cleaner.finalizeServerVoiceSoftDisconnectGuarded(
			c.Request.Context(), candidate.serverID, candidate.channelID, userUUID, false, "", credGuard,
		)
		if finalizeErr != nil {
			h.handleDismissFinalizeError(c, "dismiss soft-presence: server finalize failed", finalizeErr)
			return false
		}
		if removed && !outcome.dismissed {
			outcome.dismissed = true
			outcome.scope = softPresenceScopeServerChannel
			outcome.channelID = candidate.channelID
		}
	}
	return true
}

func (h *Handler) dismissPrivateSoftPresenceForUser(
	c *gin.Context,
	cleaner *NATSSubscriber,
	userUUID uuid.UUID,
	req parsedDismissSoftPresenceRequest,
	credGuard func(context.Context, *sql.Tx) error,
	outcome *dismissSoftPresenceOutcome,
) bool {
	if req.scope != "" && req.scope != softPresenceScopeDMCall {
		return true
	}
	dmCandidates, lookupErr := cleaner.findOtherSoftDisconnectedDMVoice(c.Request.Context(), userUUID, uuid.Nil)
	if lookupErr != nil {
		h.log.Error("dismiss soft-presence: private lookup failed",
			"failure_class", "soft_presence_lookup", "error_type", fmt.Sprintf("%T", lookupErr))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDismissSoft})
		return false
	}
	for _, convID := range dmCandidates {
		if req.conversationID != uuid.Nil && convID != req.conversationID {
			continue
		}
		removed, finalizeErr := cleaner.finalizePrivateVoiceSoftDisconnectGuarded(
			c.Request.Context(), convID, userUUID, false, credGuard,
		)
		if finalizeErr != nil {
			h.handleDismissFinalizeError(c, "dismiss soft-presence: private finalize failed", finalizeErr)
			return false
		}
		if removed && !outcome.dismissed {
			outcome.dismissed = true
			outcome.scope = softPresenceScopeDMCall
			outcome.conversationID = convID
		}
	}
	return true
}

// DismissSoftPresence ejects the authenticated caller's soft-disconnected
// voice participant row (never touching an active session), revoking any held
// temporary SBAC override and rotating channel keys atomically for server VCs.
//
// POST /api/v1/voice/soft-presence/dismiss
func (h *Handler) DismissSoftPresence(c *gin.Context) {
	userID := c.GetString("user_id")
	userUUID, err := uuid.Parse(userID)
	if err != nil || userUUID == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": authRequiredMessage})
		return
	}
	req, errMsg := parseDismissSoftPresenceRequest(c.Request.Body)
	if errMsg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsg})
		return
	}

	tokenEpoch := middleware.TokenCredentialEpoch(c)
	credGuard := func(txCtx context.Context, tx *sql.Tx) error {
		return credepoch.GuardFamilyTx(txCtx, tx, userID, tokenEpoch)
	}
	cleaner := h.softPresenceCleaner()
	var outcome dismissSoftPresenceOutcome
	if !h.dismissServerSoftPresenceForUser(c, cleaner, userUUID, req, credGuard, &outcome) {
		return
	}
	if !h.dismissPrivateSoftPresenceForUser(c, cleaner, userUUID, req, credGuard, &outcome) {
		return
	}
	if !outcome.dismissed {
		c.JSON(http.StatusOK, gin.H{"dismissed": false})
		return
	}
	if outcome.scope == softPresenceScopeServerChannel {
		c.JSON(http.StatusOK, gin.H{
			"dismissed":  true,
			"scope":      softPresenceScopeServerChannel,
			"channel_id": outcome.channelID.String(),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"dismissed":       true,
		"scope":           softPresenceScopeDMCall,
		"conversation_id": outcome.conversationID.String(),
	})
}

// --- Moderator temp-grant revoke (#487 Scope C) ---

const errMsgInvalidChannelIDBody = "Invalid channel_id"

// tempAccessRevokeRequest is the RevokeTempAccess request body.
type tempAccessRevokeRequest struct {
	ChannelID string `json:"channel_id" binding:"required,uuid"`
}

// RevokeTempAccess lets a moderator revoke a move-granted temporary SBAC grant
// while the target is still in the VC (#487 Scope C edge case). It converges on
// the single revokeTemporaryChannelAccess path (delete temp override, purge the
// user's channel_keys + pending requests, rotate the channel CSK,
// force-disconnect the live peer, broadcast channel_access_revoked). It
// follows the voice-local rank rule (scopeRevoke, L14): Move Members reaches a
// target of equal or lower rank, and Move Members with "Move any rank" reaches
// every target; a non-owner, non-Administrator actor cannot revoke their own
// grant. There is no server-scope Move step (#452 D-M6). Before the body is
// parsed the pool checks membership, ranks the target and refuses an actor who
// can hold Move Members on no voice channel (insufficient) or, for a target
// they do not reach, Move Members with its any-rank bit on none (hierarchy).
// preflightRevokeChannelScope then refuses on the actor's cached permissions
// on the named channel. Inside the revoke transaction membership and the rank
// are repeated, and the named channel must be a voice channel of this server
// on which the actor holds VIEW, Move Members and the required rank permission
// (voice moderation authority). A missing, foreign, non-voice or
// inaccessible channel answers the insufficient-permissions 403. If no
// temporary grant exists for (user, channel) the revoke is a no-op and
// returns 200 {revoked:false}.
//
// Unlike a generic channel override delete, this path purposefully deletes only
// the temporary move grant. It runs with the same capture and recheck plan as
// an ordinary override mutation, and cannot delete a permanent row.
func (h *Handler) RevokeTempAccess(c *gin.Context) {
	ctx := h.authorizeVoiceModWith(c, voiceModPreamble{
		parent: rbac.PermMoveMembers, sub: rbac.PermMoveMembersAnyRank, scope: scopeRevoke,
	})
	if ctx == nil {
		return
	}
	var req tempAccessRevokeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelIDBody})
		return
	}
	channelID, err := requestid.Canonical(req.ChannelID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelIDBody})
		return
	}
	req.ChannelID = channelID

	reqCtx := c.Request.Context()

	// The shared transactional delete reports the actual result, avoiding a
	// preflight-to-delete race that could otherwise claim a revoke occurred.
	// The body channel_id is scoped to the path server inside that transaction
	// (cross-server IDOR guard): requireActorVoiceChannelPermTx refuses a channel
	// of another server like any channel the actor cannot moderate. The
	// refuse-only preflight below gives that same 403 before the phase-1
	// presence capture, so a refusal does no work that tracks the occupancy of
	// a channel the actor cannot see; it never grants.
	actorID := c.GetString("user_id")
	if !h.preflightRevokeChannelScope(c, ctx.serverID, actorID, req.ChannelID, rbac.PermMoveMembers, ctx.poolNeed) {
		return
	}
	removed, softTerminalOpID, err := h.tempGrant.revokeTemporaryChannelAccessWithSoftCleanup(
		reqCtx, ctx.serverID, req.ChannelID, ctx.targetID,
		temporaryGrantAuthorization{
			actorID:         actorID,
			credentialEpoch: middleware.TokenCredentialEpoch(c),
			guardCredential: true,
			authority: func(txCtx context.Context, tx *sql.Tx) error {
				// Membership and the rank, which sets ctx.need on this
				// transaction's snapshot.
				if err := revalidateVoiceModAuthorityTx(txCtx, tx, h.resolver, ctx, actorID); err != nil {
					return err
				}
				return requireActorVoiceChannelPermTx(txCtx, tx, h.resolver, voiceActor{serverID: ctx.serverID, userID: actorID}, req.ChannelID,
					rbac.PermMoveMembers, ctx.need)
			},
		},
	)
	if err != nil {
		if errors.Is(err, credepoch.ErrEpochMismatch) || errors.Is(err, credepoch.ErrBlocked) {
			h.respondVoiceGuardTxError(c, err, errMsgFailedRevokeTempAccess)
			return
		}
		if isVoiceModAuthorityError(err) {
			h.respondVoiceModAuthorityTxError(c, err, errMsgFailedRevokeTempAccess, "voice_revoke_authority_read",
				"channel_id", sanitizeLogValue(req.ChannelID), "target_id", sanitizeLogValue(ctx.targetID), "server_id", sanitizeLogValue(ctx.serverID))
			return
		}
		h.log.Error("temp-access revoke", "error", err, "channel_id", req.ChannelID, "target_id", ctx.targetID, "server_id", ctx.serverID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRevokeTempAccess})
		return
	}
	if removed && softTerminalOpID != uuid.Nil {
		channelUUID, chErr := uuid.Parse(req.ChannelID)
		targetUUID, tgtErr := uuid.Parse(ctx.targetID)
		if chErr == nil && tgtErr == nil {
			h.softPresenceCleaner().drainSoftPresenceServerTerminalOutbox(reqCtx, channelUUID, targetUUID, softTerminalOpID)
		}
	}

	// The revoke transaction committed, with or without a grant to remove,
	// and its authority closure set ctx.rank.
	h.auditVoiceModAnyRank(reqCtx, ctx, actorID, "temp_access_revoked", []string{req.ChannelID})
	c.JSON(http.StatusOK, gin.H{"revoked": removed})
}

// --- Move (#487 Scope B) ---

const (
	errMsgInvalidTargetChannel = "Invalid target_channel_id"
	errMsgAlreadyInTarget      = "user is already in the target channel"
	errMsgMovePrep             = "Failed to prepare move"
	errMsgMoveTargetBlocked    = "target cannot access the destination channel due to a permanent permission override"
	auditActionVoiceMoved      = "voice_member_moved"
	auditActionVoiceAnyRank    = "voice_moderation_any_rank"
)

// voiceAuditWriteTimeout bounds a post-commit voice audit write. The write runs
// on a context detached from the request, so a client that disconnects after
// the commit cannot cancel the row.
const voiceAuditWriteTimeout = 5 * time.Second

// moveRequest is the ServerMove request body.
type moveRequest struct {
	TargetChannelID string `json:"target_channel_id" binding:"required,uuid"`
}

// ServerMove relocates a user to another voice channel in the same server (#487
// There is no server-scope Move step (#452 D-M6). Before the body is parsed
// the pool checks membership and, unless this is a self-move, ranks the
// target and refuses an actor who can hold Move Members on no voice channel
// (insufficient) or, for a target they do not reach, Move Members with its
// any-rank bit on none (hierarchy). preflightMoveDestination then refuses on
// the actor's cached destination permissions, with the need the pool
// computed, before any transaction, lock or voice-state read. Inside the
// transaction that commits the move (voice moderation authority)
// membership and the rank are repeated, and the move is decided at both
// channels: VIEW, JOIN, Move Members and the required rank permission at the destination,
// and Move Members and the need at every source channel the actor can see. A
// grant transaction ranks the target again (revalidateVoiceMoveAuthorityTx).
// A self-move needs only membership and the actor's own VIEW and JOIN at the
// destination, takes no rank step, and never writes a temporary grant.
//
// POST /servers/:id/voice/:userId/move  body {target_channel_id}
func (h *Handler) ServerMove(c *gin.Context) {
	actorID := c.GetString("user_id")
	mod := h.authorizeVoiceModWith(c, voiceModPreamble{
		parent: rbac.PermMoveMembers, sub: rbac.PermMoveMembersAnyRank, scope: scopeMove, allowSelf: true,
	})
	if mod == nil {
		return
	}
	serverID, targetID := mod.serverID, mod.targetID

	req, ok := h.parseMoveRequest(c)
	if !ok {
		return
	}
	// A self-move skipped the pool steps and needs no Move Members.
	destNeed := mod.poolNeed
	if mod.self {
		destNeed = 0
	}
	if !h.preflightMoveDestination(c, mod, actorID, req.TargetChannelID, destNeed) {
		return
	}

	tx, err := h.db.BeginTx(c.Request.Context(), nil)
	if err != nil {
		h.log.Error("move: begin credential transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("move: credential transaction rollback", "error", rbErr)
		}
	}()
	if !h.lockServerMoveTx(c, tx, serverID, actorID) {
		return
	}

	decision, ok := h.decideServerMoveTx(c, tx, mod, actorID, req.TargetChannelID)
	if !ok {
		return
	}

	if !decision.needsGrant {
		h.finishNoGrantMove(c, tx, mod, actorID, req.TargetChannelID, decision)
		return
	}

	// A temporary grant has its own visibility/lifecycle mutation transaction and
	// credential fence. Release this read/decision transaction before that nested
	// mutation (preserving users-before-child lock order). A successful grant
	// commit is the final move decision: reset before it is rejected by that
	// transaction; reset after it cannot retroactively cancel the move signal.
	if err := tx.Commit(); err != nil {
		h.log.Error("move: commit pre-grant credential transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return
	}
	if h.beforeTemporaryGrantForTest != nil {
		h.beforeTemporaryGrantForTest()
	}
	grant, ok := h.prepareModeratedMove(c, serverID, actorID, targetID, decision.fromChannelID, req.TargetChannelID)
	if !ok {
		return
	}
	if !h.confirmOrFallbackMoveAudit(c, serverID, actorID, targetID, req.TargetChannelID, decision, grant) {
		return
	}
	h.signalMove(serverID, targetID, decision.fromChannelID, req.TargetChannelID)
	c.JSON(http.StatusOK, gin.H{"moved": true})
}

func (h *Handler) finishNoGrantMove(
	c *gin.Context, tx *sql.Tx, mod *voiceModContext, actorID, targetChannelID string, decision serverMoveDecision,
) {
	serverID, targetID := mod.serverID, mod.targetID
	var receipt rbac.AuditReceipt
	if !mod.self && decision.crossed {
		var auditErr error
		receipt, auditErr = h.auditVoiceMoveTx(c.Request.Context(), tx, voiceMoveAudit{
			serverID: serverID, actorID: actorID, targetID: targetID,
			fromChannelID: decision.fromChannelID, toChannelID: targetChannelID,
			crossed: decision.crossed, temporaryGrant: false, anyRankUsed: decision.anyRankUsed,
		})
		if auditErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
			return
		}
	}
	if err := h.commitVoiceEffectTx(tx); err != nil {
		h.log.Error("move: commit credential transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return
	}
	receipt.Confirm(c.Request.Context())
	h.signalMove(serverID, targetID, decision.fromChannelID, targetChannelID)
	c.JSON(http.StatusOK, gin.H{"moved": true})
}

func (h *Handler) confirmOrFallbackMoveAudit(
	c *gin.Context, serverID, actorID, targetID, targetChannelID string, decision serverMoveDecision, grant moveGrantResult,
) bool {
	if grant.granted {
		grant.auditReceipt.Confirm(c.Request.Context())
		return true
	}
	if !decision.crossed {
		return true
	}
	if err := h.auditVoiceMoveInNewTx(c.Request.Context(), voiceMoveAudit{
		serverID: serverID, actorID: actorID, targetID: targetID,
		fromChannelID: decision.fromChannelID, toChannelID: targetChannelID,
		crossed: decision.crossed, temporaryGrant: false, anyRankUsed: decision.anyRankUsed,
	}); err != nil {
		h.log.Error("move: fallback audit failed", "error", err, "server_id", sanitizeLogValue(serverID), "target_id", sanitizeLogValue(targetID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return false
	}
	return true
}

// lockServerMoveTx takes the server visibility lock and checks the actor's
// credential epoch inside tx, in that order. It writes the error response and
// returns false on failure.
func (h *Handler) lockServerMoveTx(c *gin.Context, tx *sql.Tx, serverID, actorID string) bool {
	if err := rbac.LockServerVisibilityCapture(c.Request.Context(), tx, serverID); err != nil {
		h.log.Error("move: lock server authority", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return false
	}
	// The visibility lock serializes RBAC writers before the users lock is held
	// through the no-grant move decision. That makes reset and the committed
	// decision a single linearization point: reset first yields 401; guard first
	// makes reset wait, then the committed decision may signal the move.
	if err := credepoch.GuardFamilyTx(c.Request.Context(), tx, actorID, middleware.TokenCredentialEpoch(c)); err != nil {
		h.respondVoiceGuardTxError(c, err, errMsgMovePrep)
		return false
	}
	return true
}

// serverMoveDecision is what the ServerMove decision transaction established.
type serverMoveDecision struct {
	// fromChannelID is the first source channel the actor may move the target
	// out of; it is the signal's source and the grant's expected source.
	fromChannelID string
	// needsGrant is true when the target lacks VIEW or JOIN at the
	// destination, so the move must write a temporary grant. Never set for a
	// self-move.
	needsGrant bool
	// crossed is true when the move crosses role hierarchy (or the hierarchy
	// check failed). Never set for a self-move. The move's voice_member_moved
	// row records it as hierarchy_crossed when this transaction commits the
	// move. A written grant's transaction checks the hierarchy again, and its
	// answer is recorded instead.
	crossed bool
	// anyRankUsed is true when the actor ranks below the target, so the move
	// needed "Move any rank" (rank RankBelow). Never set for a self-move. The
	// move's voice_member_moved row records it as any_rank_used (D-P21) when
	// this transaction commits the move. A written grant's transaction ranks
	// the target again, and its rank is recorded instead.
	anyRankUsed bool
}

// decideServerMoveTx runs the move decision inside tx, after the visibility
// lock and credential guard: the actor's membership and, unless a self-move,
// the target's rank (which sets mod.rank and mod.need), the destination, the
// source channels, and (unless a self-move) whether a temporary grant is
// needed and whether the actor may confer it. The destination is decided
// before findVoiceChannelsTx reads any voice state. It writes
// the HTTP error response and returns false on any refusal.
func (h *Handler) decideServerMoveTx(
	c *gin.Context, tx *sql.Tx, mod *voiceModContext, actorID, destID string,
) (serverMoveDecision, bool) {
	ctx := c.Request.Context()
	if err := h.revalidateServerMoveActorTx(ctx, tx, mod, actorID); err != nil {
		h.respondVoiceModAuthorityTxError(c, err, errMsgMovePrep, "voice_move_actor_read")
		return serverMoveDecision{}, false
	}
	// The destination is resolved once for the actor; the grant check below
	// reads the same result. A self-move needs no Move Members (need 0).
	destNeed := mod.need
	if mod.self {
		destNeed = 0
	}
	destPerms, actorAdmin, err := authorizeMoveDestinationTx(ctx, tx, h.resolver, voiceActor{serverID: mod.serverID, userID: actorID}, destID, mod.self, destNeed)
	if err != nil {
		h.respondVoiceModAuthorityTxError(c, err, errMsgMovePrep, "voice_move_destination_read")
		return serverMoveDecision{}, false
	}
	sources, err := findVoiceChannelsTx(ctx, tx, mod.serverID, mod.targetID)
	if err != nil {
		h.log.Error("move: find current voice channel", "error", err, "server_id", mod.serverID, "target_id", mod.targetID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return serverMoveDecision{}, false
	}
	if !mod.self {
		// A source the actor cannot see is dropped, so a target only in hidden
		// channels reads exactly like a target not in voice.
		if sources, err = authorizeMoveSourcesTx(ctx, tx, h.resolver, mod.serverID, actorID, mod.need, sources); err != nil {
			h.respondVoiceModAuthorityTxError(c, err, errMsgMovePrep, "voice_move_source_read")
			return serverMoveDecision{}, false
		}
	}
	if len(sources) == 0 {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTargetNotInVoice})
		return serverMoveDecision{}, false
	}
	if slices.Contains(sources, destID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgAlreadyInTarget})
		return serverMoveDecision{}, false
	}
	decision := serverMoveDecision{fromChannelID: sources[0]}
	if mod.self {
		return decision, true
	}

	decision.crossed = moveCrossesHierarchyTx(ctx, tx, h.resolver, mod.serverID, actorID, mod.targetID)
	decision.anyRankUsed = mod.rank == rbac.RankBelow
	targetPerms, err := h.resolver.ResolveChannelPermissionsTx(ctx, tx, mod.serverID, mod.targetID, destID)
	if err != nil {
		if errors.Is(err, rbac.ErrChannelNotInServer) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
			return serverMoveDecision{}, false
		}
		h.log.Error("move: target join-permission check", "error", err, "target_id", sanitizeLogValue(mod.targetID), "target_channel_id", sanitizeLogValue(destID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return serverMoveDecision{}, false
	}
	decision.needsGrant = !hasAllPerms(targetPerms, rbac.PermViewVoiceChannels|rbac.PermJoinVoice)
	// A mover may only confer what they hold: a grant writes tempGrantAllow.
	if decision.needsGrant && !voiceChannelHasAll(destPerms, tempGrantAllow, actorAdmin) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return serverMoveDecision{}, false
	}
	return decision, true
}

// moveCrossesHierarchyTx reports whether a move of targetID by actorID crosses
// role hierarchy on tx's snapshot: the strict CheckHierarchyTx refuses it, or
// the check fails. The move's voice_member_moved row records it as
// hierarchy_crossed. No authorization decision reads it. The decision
// transaction and the grant transaction both call it, so the row records the
// answer of the transaction that committed the move.
func moveCrossesHierarchyTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, targetID string) bool {
	return r.CheckHierarchyTx(ctx, tx, serverID, actorID, targetID) != nil
}

// revalidateServerMoveActorTx repeats the move preamble in the decision
// transaction: membership alone for a self-move (revalidateMoveActorTx), and
// membership and the target's rank for any other move
// (revalidateVoiceModAuthorityTx, which sets mod.rank and mod.need).
func (h *Handler) revalidateServerMoveActorTx(ctx context.Context, tx *sql.Tx, mod *voiceModContext, actorID string) error {
	if mod.self {
		return revalidateMoveActorTx(ctx, tx, mod.serverID, actorID)
	}
	return revalidateVoiceModAuthorityTx(ctx, tx, h.resolver, mod, actorID)
}

func serverMemberExistsTx(ctx context.Context, tx *sql.Tx, serverID, userID string) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`, serverID, userID).Scan(&exists)
	return exists, err
}

// voiceChannelInServerQuery reports whether channel $1 is a voice channel of
// server $2.
const voiceChannelInServerQuery = `SELECT EXISTS(SELECT 1 FROM channels WHERE id = $1 AND server_id = $2 AND type = 'voice')`

func isVoiceChannelInServerTx(ctx context.Context, tx *sql.Tx, channelID, serverID string) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx,
		voiceChannelInServerQuery,
		channelID, serverID).Scan(&exists)
	return exists, err
}

func (h *Handler) commitVoiceEffectTx(tx *sql.Tx) error {
	if h.commitVoiceEffectTxForTest != nil {
		return h.commitVoiceEffectTxForTest(tx)
	}
	return tx.Commit()
}

// parseMoveRequest canonicalizes the validated target channel ID.
func (h *Handler) parseMoveRequest(c *gin.Context) (moveRequest, bool) {
	var req moveRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidTargetChannel})
		return req, false
	}
	var err error
	req.TargetChannelID, err = requestid.Canonical(req.TargetChannelID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidTargetChannel})
		return req, false
	}
	return req, true
}

// moveGrantResult is what prepareModeratedMove's grant transaction
// established. granted reports whether it wrote a temporary grant.
// anyRankUsed and crossed are set only with granted. That transaction
// committed the move, so its answers decide the move row's any_rank_used
// (it ranked the actor below the target) and hierarchy_crossed
// (moveCrossesHierarchyTx).
type moveGrantResult struct {
	granted, anyRankUsed, crossed bool
	auditReceipt                  rbac.AuditReceipt
}

// prepareModeratedMove prepares any temporary destination access before
// signaling and returns what its grant transaction established. It writes the
// error response and returns ok=false on a failed permission check, a failed
// grant, or when a permanent override prevents the grant from conferring both
// required voice bits. Self-moves never reach here.
func (h *Handler) prepareModeratedMove(c *gin.Context, serverID, actorID, targetID, sourceChannelID, targetChannelID string) (grant moveGrantResult, ok bool) {
	reqCtx := c.Request.Context()

	// GRANT BEFORE SIGNAL (ordering load-bearing — the client's subsequent
	// AuthorizeJoin requires BOTH PermViewVoiceChannels and PermJoinVoice per the
	// CV-CAN-006 dual-bit gate). Only grant if the target cannot already join the
	// destination with BOTH bits (avoids polluting overrides for users who already
	// have role-based access). Checking JoinVoice alone would skip the grant for a
	// target who inherits JoinVoice but is denied ViewVoice, then AuthorizeJoin
	// would reject the moved client. grantTemporaryChannelAccess never downgrades a
	// permanent grant, and the temp mask (tempGrantAllow) supplies both required
	// bits (VIEW|CONNECT|SPEAK).
	perms, permErr := h.resolver.ResolveEffectivePermissionsUncached(reqCtx, serverID, targetID, targetChannelID)
	if permErr != nil {
		// A destination deleted since the decision transaction is a channel the
		// actor can no longer move anyone into: the same 403 as no access.
		if errors.Is(permErr, rbac.ErrChannelNotInServer) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
			return moveGrantResult{}, false
		}
		h.log.Error("move: target join-permission check", "error", permErr, "target_id", sanitizeLogValue(targetID), "target_channel_id", sanitizeLogValue(targetChannelID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return moveGrantResult{}, false
	}
	if hasAllPerms(perms, rbac.PermViewVoiceChannels|rbac.PermJoinVoice) {
		return moveGrantResult{}, true
	}
	// grantRank and grantCrossed are the grant transaction's rank of the target
	// and its hierarchy check. The closure sets them inside that transaction,
	// and they are read only after it commits.
	var grantRank rbac.VoiceRank
	var grantCrossed bool
	var auditReceipt rbac.AuditReceipt
	granted, grantErr := h.tempGrant.grantTemporaryChannelAccessWithCredential(
		reqCtx, serverID, targetChannelID, targetID,
		temporaryGrantAuthorization{
			actorID:                 actorID,
			credentialEpoch:         middleware.TokenCredentialEpoch(c),
			expectedSourceChannelID: sourceChannelID,
			guardCredential:         true,
			authority: func(txCtx context.Context, tx *sql.Tx) error {
				rank, err := revalidateVoiceMoveAuthorityTx(txCtx, tx, h.resolver, voiceActor{serverID: serverID, userID: actorID}, targetID, sourceChannelID, targetChannelID)
				if err != nil {
					return err
				}
				grantRank = rank
				grantCrossed = moveCrossesHierarchyTx(txCtx, tx, h.resolver, serverID, actorID, targetID)
				return nil
			},
			afterInsert: func(txCtx context.Context, tx *sql.Tx) error {
				receipt, err := h.auditVoiceMoveTx(txCtx, tx, voiceMoveAudit{
					serverID: serverID, actorID: actorID, targetID: targetID,
					fromChannelID: sourceChannelID, toChannelID: targetChannelID,
					crossed: grantCrossed, temporaryGrant: true, anyRankUsed: grantRank == rbac.RankBelow,
				})
				if err != nil {
					return err
				}
				auditReceipt = receipt
				return nil
			},
		},
	)
	if grantErr != nil {
		if errors.Is(grantErr, credepoch.ErrEpochMismatch) || errors.Is(grantErr, credepoch.ErrBlocked) {
			h.respondVoiceGuardTxError(c, grantErr, errMsgMovePrep)
			return moveGrantResult{}, false
		}
		if errors.Is(grantErr, errTemporaryGrantSourceChanged) {
			c.JSON(http.StatusConflict, gin.H{"error": errMsgTargetNotInVoice})
			return moveGrantResult{}, false
		}
		if errors.Is(grantErr, rbac.ErrOverrideTargetLimit) {
			collection.LimitError(c, "channel_overrides", rbac.OverrideTargetLimit)
			return moveGrantResult{}, false
		}
		if isVoiceModAuthorityError(grantErr) {
			h.respondVoiceModAuthorityTxError(c, grantErr, errMsgMovePrep, "voice_move_grant_read",
				"target_id", sanitizeLogValue(targetID), "target_channel_id", sanitizeLogValue(targetChannelID), "server_id", sanitizeLogValue(serverID))
			return moveGrantResult{}, false
		}
		h.log.Error("move: temp grant", "error", grantErr, "target_id", sanitizeLogValue(targetID), "target_channel_id", sanitizeLogValue(targetChannelID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgMovePrep})
		return moveGrantResult{}, false
	}
	// A permanent user override makes the locked upsert a no-op. The preflight
	// already established that the target lacks at least one required voice bit,
	// so fail closed rather than signal a move that AuthorizeJoin will refuse.
	if !granted {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgMoveTargetBlocked})
		return moveGrantResult{}, false
	}

	return moveGrantResult{granted: true, anyRankUsed: grantRank == rbac.RankBelow, crossed: grantCrossed, auditReceipt: auditReceipt}, true
}

// signalMove directs the moved client to leave+rejoin (D2 client-cooperative).
// The voice.left/voice.joined NATS events then refresh every sidebar.
func (h *Handler) signalMove(serverID, targetID, fromChannelID, targetChannelID string) {
	targetUUID, parseErr := uuid.Parse(targetID)
	if parseErr != nil {
		h.log.Error("move: invalid target UUID for directed broadcast", "error", parseErr, "target_id", targetID)
		return
	}
	if h.beforeVoiceEffectForTest != nil {
		h.beforeVoiceEffectForTest()
	}
	h.hub.BroadcastToUser(targetUUID, websocket.OutgoingMessage{
		Type: "voice_move",
		Data: map[string]interface{}{
			"user_id":         targetID,
			"from_channel_id": fromChannelID,
			"to_channel_id":   targetChannelID,
			"server_id":       serverID,
		},
	})
}

// auditVoiceMove writes one voice_member_moved audit_log entry when a move
// crosses role hierarchy or wrote a temporary grant. It always records all three
// flags. crossed and anyRankUsed come from the transaction that committed the
// move: the grant transaction when it wrote a grant, else the decision
// transaction. crossed is moveCrossesHierarchyTx in that transaction (a failed
// hierarchy check counts as crossed). A direct move that needed "Move any
// rank" ranks the actor below the target, which the strict hierarchy also
// refuses, so it is crossed. A grant move always writes this row (D-P21),
// whatever crossed and anyRankUsed say. The write runs on a detached
// context bounded by voiceAuditWriteTimeout. Best-effort: a failed audit write
// is logged but does NOT block the already-committed move. Self-moves never
// reach here.
type voiceMoveAudit struct {
	serverID, actorID, targetID string
	fromChannelID, toChannelID  string
	crossed, temporaryGrant     bool
	anyRankUsed                 bool
}

func (h *Handler) auditVoiceMoveTx(ctx context.Context, tx *sql.Tx, m voiceMoveAudit) (rbac.AuditReceipt, error) {
	if !m.crossed && !m.temporaryGrant {
		return rbac.AuditReceipt{}, nil
	}
	actor := m.actorID
	target := m.targetID
	return h.audit.LogTx(ctx, tx, rbac.AuditLogEntry{
		ServerID:   m.serverID,
		ActorID:    &actor,
		Action:     auditActionVoiceMoved,
		TargetType: "member",
		TargetID:   &target,
		Metadata: map[string]interface{}{
			"from_channel_id":   m.fromChannelID,
			"to_channel_id":     m.toChannelID,
			"hierarchy_crossed": m.crossed,
			"temporary_grant":   m.temporaryGrant,
			"any_rank_used":     m.anyRankUsed,
		},
	})
}

func (h *Handler) auditVoiceMoveInNewTx(ctx context.Context, m voiceMoveAudit) error {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("move: audit tx rollback failed", "error", rbErr)
		}
	}()
	receipt, err := h.auditVoiceMoveTx(ctx, tx, m)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	receipt.Confirm(ctx)
	return nil
}

// voiceAnyRankAudit is one voice_moderation_any_rank row (voice any-rank L16,
// D-P21): a committed moderation action on a target the actor ranks below,
// which needed the route's any-rank bit. action names the route.
// channelIDs lists only channels the actor can see: the kept sessions'
// channels, the server routes' visible channels, or the revoke's named
// channel. They may come in any order, and auditVoiceAnyRank stores each once
// in channel id order. permission is every any-rank bit the action needed, which
// auditMetadataForStorage writes as one decimal string.
type voiceAnyRankAudit struct {
	serverID, actorID, targetID, action string
	channelIDs                          []string
	targetIsOwner                       bool
	permission                          rbac.Permission
}

// auditVoiceAnyRank writes one voice_moderation_any_rank row after a confirmed
// commit, on a detached context bounded by voiceAuditWriteTimeout. Best-effort:
// a failed write logs a fixed message and never changes the response. It
// returns at once when no audit writer is wired.
func (h *Handler) auditVoiceAnyRank(ctx context.Context, m voiceAnyRankAudit) {
	if h.audit == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), voiceAuditWriteTimeout)
	defer cancel()
	actor := m.actorID
	target := m.targetID
	// The row lists each channel once, in channel id order, whatever order the
	// caller found them in. Sorting a copy leaves the caller's slice unchanged.
	channelIDs := slices.Compact(slices.Sorted(slices.Values(m.channelIDs)))
	if channelIDs == nil {
		channelIDs = []string{}
	}
	if err := h.audit.Log(ctx, m.serverID, &actor, auditActionVoiceAnyRank, "member", &target, map[string]interface{}{
		"action":          m.action,
		"channel_ids":     channelIDs,
		"target_is_owner": m.targetIsOwner,
		"permission":      m.permission,
	}); err != nil {
		h.log.Error("voice any-rank audit log failed", "failure_class", "voice_any_rank_audit_write",
			"server_id", m.serverID, "target_id", m.targetID)
	}
}

// auditVoiceModAnyRank writes the any-rank row for a committed action when its
// transaction ranked the actor below the target (I12). It reads mod.rank,
// mod.sub, mod.extraAnyRank and mod.targetIsOwner as that transaction set
// them. Any other rank writes nothing.
func (h *Handler) auditVoiceModAnyRank(ctx context.Context, mod *voiceModContext, actorID, action string, channelIDs []string) {
	if mod.rank != rbac.RankBelow {
		return
	}
	h.auditVoiceAnyRank(ctx, voiceAnyRankAudit{
		serverID: mod.serverID, actorID: actorID, targetID: mod.targetID, action: action,
		channelIDs: channelIDs, targetIsOwner: mod.targetIsOwner, permission: mod.sub | mod.extraAnyRank,
	})
}

// addCommittedDisconnect combines the independently committed parts of one request.
func (a *voiceAnyRankAudit) addCommittedDisconnect(decision *voiceModContext, channelIDs []string) {
	if decision.rank == rbac.RankBelow {
		a.channelIDs = append(a.channelIDs, channelIDs...)
		a.permission |= decision.sub | decision.extraAnyRank
		a.targetIsOwner = a.targetIsOwner || decision.targetIsOwner
	}
}

// specChannelIDs lists the distinct channel IDs of specs in their order.
func specChannelIDs(specs []voicecommand.CommandSpec) []string {
	ids := make([]string, 0, len(specs))
	for _, spec := range specs {
		if spec.ChannelID != nil && !slices.Contains(ids, *spec.ChannelID) {
			ids = append(ids, *spec.ChannelID)
		}
	}
	return ids
}

// preflightRevokeChannelScope is a refuse-only, non-authoritative pool check
// that runs before the revoke's phase-1 presence capture and audience fence.
// A channel that is not a voice channel of this server, or on which the actor
// lacks VIEW or parent, gets the insufficient-permissions 403, and one on
// which the actor holds VIEW and parent but not need gets the hierarchy 403:
// the same answers the in-transaction requireActorVoiceChannelPermTx gives,
// so a refusal costs the same whatever the channel's occupancy. need is the
// pool's rank need (voiceModContext.poolNeed). A lookup error falls through to
// that transaction, which stays the decision; this check can only save work,
// never grant it.
func (h *Handler) preflightRevokeChannelScope(c *gin.Context, serverID, actorID, channelID string, parent, need rbac.Permission) bool {
	reqCtx := c.Request.Context()
	var isVoice bool
	if err := h.db.QueryRowContext(reqCtx,
		voiceChannelInServerQuery,
		channelID, serverID).Scan(&isVoice); err != nil {
		return true
	}
	if !isVoice {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	perms, err := h.resolver.GetEffectivePermissions(reqCtx, serverID, actorID, channelID)
	if err != nil {
		if errors.Is(err, rbac.ErrChannelNotInServer) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
			return false
		}
		return true
	}
	if !h.poolHasVoiceModPerms(reqCtx, perms, serverID, actorID, channelID, rbac.PermViewVoiceChannels|parent) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	// A need equal to the parent was tested above.
	if need != parent && !h.poolHasVoiceModPerms(reqCtx, perms, serverID, actorID, channelID, rbac.PermViewVoiceChannels|need) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgHierarchyViolation})
		return false
	}
	return true
}

// preflightMoveDestination is ServerMove's refuse-only, non-authoritative pool
// check, run after the body is parsed and before BeginTx (#452 D-M6). With no
// server-scope Move step, it keeps an actor who cannot move anyone into the
// destination out of the visibility lock and every voice-state read. It reads
// the actor's cached permissions on the destination and requires VIEW and
// JOIN, plus Move Members unless this is a self-move, else the
// insufficient-permissions 403; then need, the pool's rank need
// (voiceModContext.poolNeed, 0 for a self-move), else the hierarchy 403. A
// destination that is not a voice channel of this server (a text channel, a
// missing channel or a channel of another server) gets the same 403 the
// transaction gives. A failed type read moves on to the permission read, and
// a failed permission read falls through to authorizeMoveDestinationTx, which
// stays the decision: this check can only save work, never grant it.
func (h *Handler) preflightMoveDestination(c *gin.Context, mod *voiceModContext, actorID, destID string, need rbac.Permission) bool {
	reqCtx := c.Request.Context()
	var isVoice bool
	if err := h.db.QueryRowContext(reqCtx, voiceChannelInServerQuery, destID, mod.serverID).Scan(&isVoice); err == nil && !isVoice {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	perms, err := h.resolver.GetEffectivePermissions(reqCtx, mod.serverID, actorID, destID)
	if err != nil {
		if errors.Is(err, rbac.ErrChannelNotInServer) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
			return false
		}
		return true
	}
	required := moveDestinationRequired(mod.self)
	// A self-move uses the same destination access as joining the channel.
	// Only moving another member requires moderation authority.
	admit := hasAllPerms(perms, required)
	if !mod.self {
		admit = h.poolHasVoiceModPerms(reqCtx, perms, mod.serverID, actorID, destID, required)
	}
	if !admit {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	// A need inside required (0, or Move Members alone) was tested above.
	if withNeed := required | need; withNeed != required &&
		!h.poolHasVoiceModPerms(reqCtx, perms, mod.serverID, actorID, destID, withNeed) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgHierarchyViolation})
		return false
	}
	return true
}
