package directory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/channels"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/contentfilter"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/invites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

var (
	errDirectoryForbidden = errors.New("directory: insufficient permissions")
	errDirectoryDelisted  = errors.New("directory: server has been delisted")
	errAutoNSFWLocked     = errors.New("directory: cannot clear is_nsfw while 1/3 or more channels are NSFW")
	errDirectoryNotListed = errors.New("directory: server is not currently listed")
)

const (
	errMsgInvalidServerID = "Invalid server ID"
	errMsgServerNotFound  = "Server not found"
)

type validatedUpsert struct {
	isListed        bool
	description     string
	primaryLanguage string
	tags            []string
	keywords        []string
	isAdultsOnly    bool
	isNSFW          *bool
}

// GetServerDirectory handles GET /api/v1/servers/:id/directory.
func (h *Handler) GetServerDirectory(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")
	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	ctx := c.Request.Context()
	hasPerm, err := h.resolver.HasPermission(ctx, serverID, userID, "", rbac.PermManageServer)
	if err != nil {
		h.log.Error("Failed to check directory permissions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch directory settings"})
		return
	}
	if !hasPerm {
		h.respondManageError(c, manageDirectoryDenial(ctx, h.db, serverID, userID))
		return
	}

	cfg, err := h.readServerDirectoryConfig(ctx, serverID)
	if errors.Is(err, mfaenforce.ErrServerNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgServerNotFound})
		return
	}
	if err != nil {
		h.log.Error("Failed to load directory config", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch directory settings"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"directory": cfg})
}

func (h *Handler) readServerDirectoryConfig(ctx context.Context, serverID string) (ServerDirectoryConfig, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ServerDirectoryConfig{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM servers WHERE id = $1)`, serverID).Scan(&exists); err != nil {
		return ServerDirectoryConfig{}, err
	}
	if !exists {
		return ServerDirectoryConfig{}, mfaenforce.ErrServerNotFound
	}

	ratio, err := channels.ComputeServerNSFWRatioTx(ctx, tx, serverID)
	if err != nil {
		return ServerDirectoryConfig{}, err
	}

	cfg := ServerDirectoryConfig{
		ServerID:        serverID,
		PrimaryLanguage: "en",
		Tags:            []string{},
		Keywords:        []string{},
		AutoNSFW:        ratio.AutoNSFW,
		EffectiveNSFW:   ratio.AutoNSFW,
	}

	var tags, keywords pq.StringArray
	var updatedAt time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT is_listed, description, primary_language, tags, keywords,
		       is_adults_only, is_nsfw, auto_nsfw, effective_nsfw,
		       listed_at, delisted_at, delisted_reason, updated_at
		FROM server_directory_listings
		WHERE server_id = $1
	`, serverID).Scan(
		&cfg.IsListed, &cfg.Description, &cfg.PrimaryLanguage, &tags, &keywords,
		&cfg.IsAdultsOnly, &cfg.IsNSFW, &cfg.AutoNSFW, &cfg.EffectiveNSFW,
		&cfg.ListedAt, &cfg.DelistedAt, &cfg.DelistedReason, &updatedAt,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ServerDirectoryConfig{}, err
	}
	if err == nil {
		cfg.Tags = []string(tags)
		cfg.Keywords = []string(keywords)
		cfg.UpdatedAt = &updatedAt
	}

	var inviteCode string
	invErr := tx.QueryRowContext(ctx, `
		SELECT code FROM server_invites
		WHERE server_id = $1 AND is_directory_invite = TRUE AND is_revoked = FALSE
	`, serverID).Scan(&inviteCode)
	if invErr == nil {
		cfg.InviteCode = &inviteCode
	} else if !errors.Is(invErr, sql.ErrNoRows) {
		return ServerDirectoryConfig{}, invErr
	}
	return cfg, nil
}

// UpsertServerDirectory handles PUT /api/v1/servers/:id/directory.
func (h *Handler) UpsertServerDirectory(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	var req UpsertDirectoryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	validated, err := validateUpsertRequest(req)
	if err != nil {
		writeValidationOrBadRequest(c, err)
		return
	}

	var out ServerDirectoryConfig
	err = h.runManageGateTx(c, serverID, serverUUID, userID, stepup.PurposeServerDirectoryUpdate, req.MFACode,
		func(ctx context.Context, tx *sql.Tx, meta serverListingMeta) error {
			var txErr error
			out, txErr = upsertDirectoryListingTx(ctx, tx, serverID, meta, validated)
			return txErr
		},
	)
	if err != nil {
		h.respondManageError(c, err)
		return
	}

	h.log.Info("Server directory updated", "server_id", serverID, "is_listed", out.IsListed)
	c.JSON(http.StatusOK, gin.H{"directory": out})
}

// DeleteServerDirectory handles DELETE /api/v1/servers/:id/directory.
func (h *Handler) DeleteServerDirectory(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	stepUp, stepErr := stepup.ReadOptionalStepUp(c)
	if stepErr != nil {
		stepErr.Write(c)
		return
	}

	err = h.runManageGateTx(c, serverID, serverUUID, userID, stepup.PurposeServerDirectoryDelete, stepUp.MFACode,
		func(ctx context.Context, tx *sql.Tx, _ serverListingMeta) error {
			if _, txErr := tx.ExecContext(ctx, `
				UPDATE server_directory_listings
				SET is_listed = FALSE, listed_at = NULL, updated_at = NOW()
				WHERE server_id = $1
			`, serverID); txErr != nil {
				return fmt.Errorf("unlist server directory: %w", txErr)
			}
			return revokeActiveDirectoryInvitesTx(ctx, tx, serverID)
		},
	)
	if err != nil {
		h.respondManageError(c, err)
		return
	}

	h.log.Info("Server directory unlisted", "server_id", serverID)
	c.JSON(http.StatusOK, gin.H{"message": "Server removed from directory"})
}

// RotateDirectoryInvite handles POST /api/v1/servers/:id/directory/rotate-invite.
func (h *Handler) RotateDirectoryInvite(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	stepUp, stepErr := stepup.ReadOptionalStepUp(c)
	if stepErr != nil {
		stepErr.Write(c)
		return
	}

	var newCode string
	err = h.runManageGateTx(c, serverID, serverUUID, userID, stepup.PurposeServerDirectoryRotateInvite, stepUp.MFACode,
		func(ctx context.Context, tx *sql.Tx, _ serverListingMeta) error {
			var isListed bool
			var delistedAt *time.Time
			scanErr := tx.QueryRowContext(ctx, `
				SELECT is_listed, delisted_at
				FROM server_directory_listings
				WHERE server_id = $1
				FOR UPDATE
			`, serverID).Scan(&isListed, &delistedAt)
			if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
				return fmt.Errorf("read directory listing for rotate: %w", scanErr)
			}
			if !isListed { // also covers a missing row
				return errDirectoryNotListed
			}
			if delistedAt != nil {
				return errDirectoryDelisted
			}
			if revErr := revokeActiveDirectoryInvitesTx(ctx, tx, serverID); revErr != nil {
				return revErr
			}
			var mintErr error
			newCode, mintErr = mintDirectoryInviteTx(ctx, tx, serverID)
			return mintErr
		},
	)
	if err != nil {
		h.respondManageError(c, err)
		return
	}

	h.log.Info("Server directory invite rotated", "server_id", serverID)
	c.JSON(http.StatusOK, gin.H{"invite_code": newCode})
}

func validateUpsertRequest(req UpsertDirectoryRequest) (validatedUpsert, error) {
	// Pre-transaction validation always runs structural checks and Tier-1/2
	// slur/profanity filtering. Tier-3 reserved-term checks run inside the
	// mutation transaction after reading server_reserved_term_allowlist.
	preOpts := contentfilter.CheckOptions{SkipReservedTerms: true}
	desc, err := ValidateDescriptionWithOptions(req.Description, preOpts)
	if err != nil {
		return validatedUpsert{}, err
	}
	lang, err := ValidateLanguage(req.PrimaryLanguage)
	if err != nil {
		return validatedUpsert{}, err
	}
	tags, err := ValidateTags(req.Tags, req.IsListed)
	if err != nil {
		return validatedUpsert{}, err
	}
	keywords, err := ValidateKeywordsWithOptions(req.Keywords, preOpts)
	if err != nil {
		return validatedUpsert{}, err
	}
	return validatedUpsert{
		isListed:        req.IsListed,
		description:     desc,
		primaryLanguage: lang,
		tags:            tags,
		keywords:        keywords,
		isAdultsOnly:    req.IsAdultsOnly,
		isNSFW:          req.IsNSFW,
	}, nil
}

type serverListingMeta struct {
	name               string
	tagText            string
	allowTag           bool
	reservedTermExempt bool
}

func (h *Handler) runManageGateTx(
	c *gin.Context,
	serverID string,
	serverUUID uuid.UUID,
	userID string,
	purpose stepup.Purpose,
	mfaCode string,
	fn func(ctx context.Context, tx *sql.Tx, meta serverListingMeta) error,
) error {
	ctx := c.Request.Context()
	hasPerm, err := h.resolver.HasPermission(ctx, serverID, userID, "", rbac.PermManageServer)
	if err != nil {
		return fmt.Errorf("check manage server permission: %w", err)
	}
	if !hasPerm {
		return manageDirectoryDenial(ctx, h.db, serverID, userID)
	}

	allowTag := h.serverAllowsTag(ctx, serverID)

	budget := stepup.DangerousActionBudget(h.redis)
	charged, e := stepup.ChargeAttempt(ctx, budget, userID, mfaCode)
	if e != nil {
		return e
	}

	store := stepup.NewGraceStore(h.redis)
	var grace stepup.GraceRead
	if actor, parseErr := uuid.Parse(userID); parseErr == nil {
		grace = store.Read(ctx, stepup.GraceActorFromContext(c, actor),
			stepup.DangerousActionGraceScope(serverUUID, int64(rbac.PermManageServer)))
	}

	var outcome mfaenforce.Outcome
	err = mfaenforce.WithGateTx(ctx, h.db, mfaenforce.GateSpec{
		ServerID: serverID, ActorID: userID,
		UserLock: stepup.LockForShare, ServerLock: mfaenforce.ServerForNoKeyUpdate,
		TokenEpoch: middleware.TokenCredentialEpoch(c),
	}, func(tx *sql.Tx, g mfaenforce.Gate) error {
		if authErr := h.authorizeManageServerTx(ctx, tx, serverID, userID); authErr != nil {
			return authErr
		}
		var stepErr *stepup.Error
		outcome, stepErr = mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
			Verifier: h.mfaVerifier, ActorID: userID, Purpose: purpose, Code: mfaCode, Grace: grace,
		}, true)
		if stepErr != nil {
			return stepErr
		}
		meta := serverListingMeta{allowTag: allowTag}
		if nameErr := tx.QueryRowContext(ctx,
			`SELECT s.name, COALESCE(s.tag_text, ''), EXISTS(SELECT 1 FROM server_reserved_term_allowlist srta WHERE srta.server_id = s.id)
			 FROM servers s WHERE s.id = $1`,
			serverID,
		).Scan(&meta.name, &meta.tagText, &meta.reservedTermExempt); nameErr != nil {
			return fmt.Errorf("read server name: %w", nameErr)
		}
		return fn(ctx, tx, meta)
	})
	if err != nil {
		if rErr := stepup.RefundIfBusy(ctx, err, charged); rErr != nil {
			h.log.Warn("Could not refund step-up attempt after busy verification", "error", rErr)
		}
		return err
	}
	mfaenforce.Settle(ctx, h.log, outcome, budget, store, grace, userID)
	return nil
}

func (h *Handler) authorizeManageServerTx(ctx context.Context, tx *sql.Tx, serverID, userID string) error {
	perms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, userID)
	if err != nil && !errors.Is(err, rbac.ErrNotMember) {
		return fmt.Errorf("resolve server permissions: %w", err)
	}
	if err == nil && perms.Has(rbac.PermManageServer) {
		return nil
	}
	return manageDirectoryDenial(ctx, tx, serverID, userID)
}

func manageDirectoryDenial(ctx context.Context, q stepup.RowQuerier, serverID, userID string) error {
	if e := rbac.EnrollmentDenial(ctx, q, serverID, "", userID, rbac.PermManageServer); e != nil {
		return e
	}
	return errDirectoryForbidden
}

func validateListedServerMetadata(in validatedUpsert, meta serverListingMeta) error {
	opts := contentfilter.CheckOptions{SkipReservedTerms: meta.reservedTermExempt}
	if _, err := ValidateDescriptionWithOptions(in.description, opts); err != nil {
		return err
	}
	if _, err := ValidateKeywordsWithOptions(in.keywords, opts); err != nil {
		return err
	}
	if !in.isListed {
		return nil
	}
	if err := ValidateListingServerNameWithOptions(meta.name, opts); err != nil {
		return err
	}
	if !meta.allowTag {
		return nil
	}
	return ValidateListingServerTag(meta.tagText)
}

func upsertDirectoryListingTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	meta serverListingMeta,
	in validatedUpsert,
) (ServerDirectoryConfig, error) {
	if err := validateListedServerMetadata(in, meta); err != nil {
		return ServerDirectoryConfig{}, err
	}
	if err := lockDirectoryNSFWRatioTx(ctx, tx, serverID); err != nil {
		return ServerDirectoryConfig{}, err
	}
	var existingListed bool
	var existingNSFW bool
	var existingListedAt, delistedAt *time.Time
	var delistedReason *string

	err := tx.QueryRowContext(ctx, `
		SELECT is_listed, is_nsfw, listed_at, delisted_at, delisted_reason
		FROM server_directory_listings
		WHERE server_id = $1
		FOR UPDATE
	`, serverID).Scan(&existingListed, &existingNSFW, &existingListedAt, &delistedAt, &delistedReason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ServerDirectoryConfig{}, fmt.Errorf("lock directory listing: %w", err)
	}
	if in.isListed && delistedAt != nil {
		return ServerDirectoryConfig{}, errDirectoryDelisted
	}

	ratio, err := channels.ComputeServerNSFWRatioTx(ctx, tx, serverID)
	if err != nil {
		return ServerDirectoryConfig{}, err
	}

	isNSFW := resolveNextDirectoryNSFW(existingNSFW, in.isNSFW)
	if ratio.AutoNSFW && in.isNSFW != nil && !*in.isNSFW {
		return ServerDirectoryConfig{}, errAutoNSFWLocked
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE servers SET description = NULLIF($2, ''), updated_at = NOW()
		WHERE id = $1
	`, serverID, in.description); err != nil {
		return ServerDirectoryConfig{}, fmt.Errorf("update server description: %w", err)
	}

	listedAt := resolveNextListedAt(in.isListed, existingListed, existingListedAt)
	searchText := BuildSearchText(meta.name, in.description, in.tags, in.keywords)

	var out ServerDirectoryConfig
	var tagsOut, keywordsOut pq.StringArray
	var updatedAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO server_directory_listings (
			server_id, is_listed, description, primary_language, tags, keywords,
			is_adults_only, is_nsfw, auto_nsfw, search_document, listed_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, to_tsvector('simple', $10), $11, NOW()
		)
		ON CONFLICT (server_id) DO UPDATE SET
			is_listed        = EXCLUDED.is_listed,
			description      = EXCLUDED.description,
			primary_language = EXCLUDED.primary_language,
			tags             = EXCLUDED.tags,
			keywords         = EXCLUDED.keywords,
			is_adults_only   = EXCLUDED.is_adults_only,
			is_nsfw          = EXCLUDED.is_nsfw,
			auto_nsfw        = EXCLUDED.auto_nsfw,
			search_document  = EXCLUDED.search_document,
			listed_at        = EXCLUDED.listed_at,
			updated_at       = NOW()
		RETURNING server_id, is_listed, description, primary_language, tags, keywords,
		          is_adults_only, is_nsfw, auto_nsfw, effective_nsfw,
		          listed_at, delisted_at, delisted_reason, updated_at
	`,
		serverID, in.isListed, in.description, in.primaryLanguage,
		pq.Array(in.tags), pq.Array(in.keywords),
		in.isAdultsOnly, isNSFW, ratio.AutoNSFW, searchText, listedAt,
	).Scan(
		&out.ServerID, &out.IsListed, &out.Description, &out.PrimaryLanguage, &tagsOut, &keywordsOut,
		&out.IsAdultsOnly, &out.IsNSFW, &out.AutoNSFW, &out.EffectiveNSFW,
		&out.ListedAt, &out.DelistedAt, &out.DelistedReason, &updatedAt,
	)
	if err != nil {
		return ServerDirectoryConfig{}, fmt.Errorf("upsert directory listing: %w", err)
	}
	out.Tags = []string(tagsOut)
	out.Keywords = []string(keywordsOut)
	out.UpdatedAt = &updatedAt

	code, err := syncDirectoryInviteTx(ctx, tx, serverID, out.IsListed)
	if err != nil {
		return ServerDirectoryConfig{}, err
	}
	out.InviteCode = code
	return out, nil
}

func resolveNextDirectoryNSFW(existing bool, req *bool) bool {
	if req != nil {
		return *req
	}
	return existing
}

func resolveNextListedAt(wantListed, wasListed bool, existing *time.Time) *time.Time {
	if !wantListed {
		return nil
	}
	if wasListed && existing != nil {
		return existing
	}
	now := time.Now().UTC()
	return &now
}

func syncDirectoryInviteTx(ctx context.Context, tx *sql.Tx, serverID string, isListed bool) (*string, error) {
	if !isListed {
		if err := revokeActiveDirectoryInvitesTx(ctx, tx, serverID); err != nil {
			return nil, err
		}
		return nil, nil
	}

	var existingCode string
	err := tx.QueryRowContext(ctx, `
		SELECT code FROM server_invites
		WHERE server_id = $1 AND is_directory_invite = TRUE AND is_revoked = FALSE
		FOR UPDATE
	`, serverID).Scan(&existingCode)
	if err == nil {
		return &existingCode, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("lookup active directory invite: %w", err)
	}

	newCode, err := mintDirectoryInviteTx(ctx, tx, serverID)
	if err != nil {
		return nil, err
	}
	return &newCode, nil
}

func revokeActiveDirectoryInvitesTx(ctx context.Context, tx *sql.Tx, serverID string) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_invites
		SET is_revoked = TRUE
		WHERE server_id = $1 AND is_directory_invite = TRUE AND is_revoked = FALSE
	`, serverID); err != nil {
		return fmt.Errorf("revoke active directory invites: %w", err)
	}
	return nil
}

func mintDirectoryInviteTx(ctx context.Context, tx *sql.Tx, serverID string) (string, error) {
	for attempt := 0; attempt < 5; attempt++ {
		code, err := invites.GenerateCode()
		if err != nil {
			return "", fmt.Errorf("generate directory invite code: %w", err)
		}
		var locked bool
		if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('concord.vanity_invite.slug:' || LOWER($1::text), 0))`, code).Scan(&locked); err != nil {
			return "", fmt.Errorf("lock directory invite code: %w", err)
		}
		if !locked {
			continue
		}
		var inserted string
		err = tx.QueryRowContext(ctx, `
			INSERT INTO server_invites (id, server_id, code, created_by, max_uses, expires_at, is_directory_invite, created_at)
			SELECT $1, $2, $3::text, NULL, NULL, NULL, TRUE, NOW()
			WHERE NOT EXISTS (SELECT 1 FROM server_vanity_invites WHERE slug = LOWER($3::text))
			  AND NOT EXISTS (SELECT 1 FROM server_vanity_invite_holdbacks WHERE slug = LOWER($3::text) AND held_until > NOW())
			ON CONFLICT (code) DO NOTHING
			RETURNING code
		`, uuid.NewString(), serverID, code).Scan(&inserted)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("insert directory invite: %w", err)
		}
		return inserted, nil
	}
	return "", errors.New("exhausted directory invite code generation retries")
}

func writeValidationOrBadRequest(c *gin.Context, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		c.JSON(http.StatusBadRequest, gin.H{"error": ve.Message, "code": ve.Code})
		return
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
}

func (h *Handler) respondManageError(c *gin.Context, err error) {
	if respondManageSentinel(c, err) {
		return
	}
	if mfaenforce.IsGateError(err) {
		mfaenforce.WriteError(c, h.log, err, func(ctx *gin.Context) {
			ctx.JSON(http.StatusNotFound, gin.H{"error": errMsgServerNotFound})
		})
		return
	}
	h.log.Error("Directory management error", "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update directory settings"})
}

func respondManageSentinel(c *gin.Context, err error) bool {
	var ve *ValidationError
	if errors.As(err, &ve) {
		c.JSON(http.StatusBadRequest, gin.H{"error": ve.Message, "code": ve.Code})
		return true
	}
	switch {
	case errors.Is(err, errDirectoryForbidden):
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
	case errors.Is(err, errDirectoryDelisted):
		c.JSON(http.StatusForbidden, gin.H{
			"error": "This server has been delisted from the Airspace directory",
			"code":  "directory_delisted",
		})
	case errors.Is(err, errAutoNSFWLocked):
		c.JSON(http.StatusConflict, gin.H{
			"error": "NSFW cannot be cleared while 1/3 or more channels are marked NSFW",
			"code":  "auto_nsfw_locked",
		})
	case errors.Is(err, errDirectoryNotListed):
		c.JSON(http.StatusConflict, gin.H{
			"error": "Server is not currently listed in the Airspace directory",
			"code":  "not_listed",
		})
	case errors.Is(err, mfaenforce.ErrServerNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgServerNotFound})
	case errors.Is(err, rbac.ErrNotMember):
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
	case errors.Is(err, credepoch.ErrEpochMismatch), errors.Is(err, credepoch.ErrBlocked):
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
	default:
		return false
	}
	return true
}
