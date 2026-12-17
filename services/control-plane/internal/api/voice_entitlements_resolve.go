//nolint:revive // "api" is the established package name shared with router.go.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/mediaproof"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	voiceEntitlementsResolveTimestampHeader = "X-Concord-Voice-Entitlements-Timestamp"
	voiceEntitlementsResolveProofHeader     = "X-Concord-Voice-Entitlements-Proof"
	voiceEntitlementsResolveProofContext    = "concord/voice-entitlements-resolve/v1"
	voiceEntitlementsResolveProofVersion    = "v1"
	voiceEntitlementsResolveMaxBodyBytes    = 4 << 10
	voiceEntitlementsResolveMaxChannelIDs   = 16
)

type voiceEntitlementsResolveHandler struct {
	db           *sql.DB
	hmacKey      []byte
	instanceType string
}

type voiceEntitlementsResolveRequest struct {
	UserID     string   `json:"user_id"`
	ChannelIDs []string `json:"channel_ids"`
}

type voiceEntitlementsResolveResponse struct {
	UserTier            string                                   `json:"user_tier"`
	EntitlementVersion  string                                   `json:"entitlement_version"`
	BaseEntitlements    entitlements.MediaEntitlements           `json:"base_entitlements"`
	ChannelEntitlements map[string]entitlements.MediaEntitlements `json:"channel_entitlements"`
}

func newVoiceEntitlementsResolveHandler(db *sql.DB, jwtSecret, instanceType string) *voiceEntitlementsResolveHandler {
	return &voiceEntitlementsResolveHandler{
		db:           db,
		hmacKey:      mediaproof.DeriveKey(jwtSecret, voiceEntitlementsResolveProofContext),
		instanceType: instanceType,
	}
}

// Resolve handles POST /api/v1/internal/voice/entitlements/resolve.
// Authenticated by an HMAC proof bound to method, URI, node boot ID, and body
// SHA-256; bypasses the Redis user-tier cache so media-plane nodes always
// observe committed Postgres entitlement state.
func (h *voiceEntitlementsResolveHandler) Resolve(c *gin.Context) {
	if h == nil || h.db == nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, voiceEntitlementsResolveMaxBodyBytes+1))
	if err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	if len(body) > voiceEntitlementsResolveMaxBodyBytes {
		c.Status(http.StatusRequestEntityTooLarge)
		return
	}

	nodeBootID := c.GetHeader("X-Concord-Voice-Enforcement-Node-Boot-ID")
	parsedBootID, bootErr := uuid.Parse(nodeBootID)
	bodyDigest := sha256.Sum256(body)
	if bootErr != nil || parsedBootID == uuid.Nil || parsedBootID.String() != nodeBootID || !mediaproof.Verify(
		h.hmacKey,
		c.GetHeader(voiceEntitlementsResolveProofHeader),
		voiceEntitlementsResolveProofVersion,
		c.GetHeader(voiceEntitlementsResolveTimestampHeader),
		c.Request.Method,
		c.Request.URL.RequestURI(),
		nodeBootID,
		fmt.Sprintf("%x", bodyDigest),
	) {
		c.Status(http.StatusUnauthorized)
		return
	}

	req, err := decodeVoiceEntitlementsResolveRequest(body)
	if err != nil {
		c.Status(http.StatusBadRequest)
		return
	}

	ctx := c.Request.Context()
	userID, err := parseCanonicalUUID(req.UserID)
	if err != nil {
		c.Status(http.StatusBadRequest)
		return
	}

	channelIDs, err := parseCanonicalChannelIDs(req.ChannelIDs)
	if err != nil {
		c.Status(http.StatusBadRequest)
		return
	}

	var entitlementVersion int64
	if err := h.db.QueryRowContext(ctx, `SELECT entitlement_version FROM users WHERE id = $1`, userID).Scan(&entitlementVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.Status(http.StatusNotFound)
			return
		}
		c.Status(http.StatusServiceUnavailable)
		return
	}

	userTier, err := h.resolveFreshUserTier(ctx, userID)
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}

	base := entitlements.MediaFor(userTier)
	channelMap, err := h.resolveChannelEntitlements(ctx, userTier, channelIDs)
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}

	c.JSON(http.StatusOK, voiceEntitlementsResolveResponse{
		UserTier:            userTier,
		EntitlementVersion:  strconv.FormatInt(entitlementVersion, 10),
		BaseEntitlements:    base,
		ChannelEntitlements: channelMap,
	})
}

func decodeVoiceEntitlementsResolveRequest(body []byte) (voiceEntitlementsResolveRequest, error) {
	var req voiceEntitlementsResolveRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return voiceEntitlementsResolveRequest{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return voiceEntitlementsResolveRequest{}, errors.New("trailing json token")
	}
	return req, nil
}

func parseCanonicalUUID(raw string) (uuid.UUID, error) {
	parsed, err := uuid.Parse(raw)
	if err != nil || parsed == uuid.Nil || parsed.String() != raw {
		return uuid.Nil, errors.New("invalid canonical uuid")
	}
	return parsed, nil
}

func parseCanonicalChannelIDs(rawIDs []string) ([]uuid.UUID, error) {
	if len(rawIDs) > voiceEntitlementsResolveMaxChannelIDs {
		return nil, errors.New("too many channel ids")
	}
	seen := make(map[uuid.UUID]struct{}, len(rawIDs))
	out := make([]uuid.UUID, 0, len(rawIDs))
	for _, raw := range rawIDs {
		parsed, err := parseCanonicalUUID(raw)
		if err != nil {
			return nil, err
		}
		if _, exists := seen[parsed]; exists {
			continue
		}
		seen[parsed] = struct{}{}
		out = append(out, parsed)
	}
	return out, nil
}

func (h *voiceEntitlementsResolveHandler) resolveFreshUserTier(ctx context.Context, userID uuid.UUID) (string, error) {
	if config.IsSelfHostedInstance(h.instanceType) {
		return entitlements.TierPremium, nil
	}
	return entitlements.ResolveTierChecked(ctx, h.db, userID.String())
}

func (h *voiceEntitlementsResolveHandler) resolveChannelEntitlements(
	ctx context.Context,
	userTier string,
	channelIDs []uuid.UUID,
) (map[string]entitlements.MediaEntitlements, error) {
	out := make(map[string]entitlements.MediaEntitlements, len(channelIDs))
	for _, chID := range channelIDs {
		var serverID uuid.UUID
		var audioQualityTier string
		err := h.db.QueryRowContext(
			ctx,
			`SELECT server_id, COALESCE(audio_quality_tier, '') FROM channels WHERE id = $1`,
			chID,
		).Scan(&serverID, &audioQualityTier)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		serverTier := entitlements.TierSelfHost
		if !config.IsSelfHostedInstance(h.instanceType) {
			serverTier, err = entitlements.ResolveServerTierChecked(ctx, h.db, serverID.String())
			if err != nil {
				return nil, err
			}
		}
		out[chID.String()] = entitlements.MediaForChannel(userTier, serverTier, audioQualityTier)
	}
	return out, nil
}
