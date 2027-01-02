package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/contentfilter"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servertag"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/vanityinvite"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"golang.org/x/text/unicode/norm"
)

const (
	defaultDirectorySearchLimit = 25
	maxDirectorySearchLimit     = 50
	maxDirectorySearchRunes     = 100
	minDirectoryReasonRunes     = 5
	maxDirectoryReasonRunes     = 500
	directoryAuditSourceRef     = "admin_portal"
	msgDirectoryServiceDown     = "service_unavailable"
	msgDirectoryInvalidReq      = "invalid_request"
	msgDirectoryStepUpReq       = "stepup_required"
	msgDirectoryStepUpFail      = "stepup_failed"
	msgDirectoryNotFound        = "server_not_found"
	detailServerID              = "server_id"
	tagWearerCleanupTimeout     = 5 * time.Second
)

var errDirectoryServerNotFound = errors.New("admin directory: server not found")

type directoryServerView struct {
	ServerID             string   `json:"server_id"`
	ServerName           string   `json:"server_name"`
	MemberCount          int      `json:"member_count"`
	IsListed             bool     `json:"is_listed"`
	IsDelisted           bool     `json:"is_delisted"`
	EffectiveNSFW        bool     `json:"effective_nsfw"`
	IsAdultsOnly         bool     `json:"is_adults_only"`
	PrimaryLanguage      string   `json:"primary_language"`
	Tags                 []string `json:"tags"`
	Keywords             []string `json:"keywords"`
	Description          string   `json:"description"`
	ListedAt             *string  `json:"listed_at"`
	DelistedAt           *string  `json:"delisted_at"`
	DelistedReason       *string  `json:"delisted_reason"`
	UpdatedAt            *string  `json:"updated_at"`
	IsBrandAllowlisted   bool     `json:"is_brand_allowlisted"`
	BrandAllowlistReason *string  `json:"brand_allowlist_reason"`
	BrandAllowlistedAt   *string  `json:"brand_allowlisted_at"`
}

type directoryStepUpRequest struct {
	Action   string `json:"action"`
	ServerID string `json:"server_id"`
}

type directoryDelistRequest struct {
	Reason string            `json:"reason"`
	StepUp *adminStepUpProof `json:"stepup"`
}

type directoryReinstateRequest struct {
	Reason string            `json:"reason,omitempty"`
	StepUp *adminStepUpProof `json:"stepup"`
}

type directoryAllowlistGrantRequest struct {
	Reason string            `json:"reason"`
	StepUp *adminStepUpProof `json:"stepup"`
}

type directoryAllowlistRevokeRequest struct {
	Reason string            `json:"reason,omitempty"`
	StepUp *adminStepUpProof `json:"stepup"`
}

type directoryAllowlistRevokeOutcome struct {
	unlisted      bool
	vanityCleared bool
	tagCleared    bool
}

type directoryListQuery struct {
	q      string
	status string
	limit  int
}

func parseDirectoryListQuery(c *gin.Context) (directoryListQuery, bool) {
	q := strings.TrimSpace(norm.NFC.String(c.Query("q")))
	if utf8.RuneCountInString(q) > maxDirectorySearchRunes || hasDirectoryControlRune(q, false) {
		return directoryListQuery{}, false
	}

	status := strings.TrimSpace(c.Query("status"))
	switch status {
	case "", "all":
		status = "all"
	case "listed", "delisted", "unlisted", "allowlisted":
	default:
		return directoryListQuery{}, false
	}

	limit := defaultDirectorySearchLimit
	if rawLimit := strings.TrimSpace(c.Query("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > maxDirectorySearchLimit {
			return directoryListQuery{}, false
		}
		limit = n
	}

	return directoryListQuery{q: q, status: status, limit: limit}, true
}

func hasDirectoryControlRune(s string, allowWhitespace bool) bool {
	for _, r := range s {
		if allowWhitespace && (r == '\n' || r == '\t') {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func escapeILIKEPattern(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	return strings.ReplaceAll(s, `_`, `\_`)
}

func formatOptionalUTC(t sql.NullTime) *string {
	if !t.Valid {
		return nil
	}
	formatted := t.Time.UTC().Format(time.RFC3339Nano)
	return &formatted
}

func formatOptionalString(s sql.NullString) *string {
	if !s.Valid {
		return nil
	}
	val := s.String
	return &val
}

// DirectoryListServers handles GET /admin/api/v1/directory/servers.
// It returns Airspace listing, reactive moderation, and reserved-term allowlist state.
func (h *Handler) DirectoryListServers(c *gin.Context) {
	if h.db == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
		return
	}
	params, ok := parseDirectoryListQuery(c)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}

	querySQL, args := buildDirectoryListSQL(params)
	rows, err := h.db.QueryContext(c.Request.Context(), querySQL, args...)
	if err != nil {
		h.log.Error("admin directory list failed", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
		return
	}
	defer func() { _ = rows.Close() }()

	servers := make([]directoryServerView, 0)
	for rows.Next() {
		item, scanErr := scanDirectoryServerRow(rows)
		if scanErr != nil {
			h.log.Error("admin directory scan failed", "error", scanErr)
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
			return
		}
		servers = append(servers, item)
	}
	if err := rows.Err(); err != nil {
		h.log.Error("admin directory rows failed", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
		return
	}

	c.JSON(http.StatusOK, gin.H{"servers": servers})
}

func buildDirectoryListSQL(params directoryListQuery) (string, []any) {
	var clauses []string
	var args []any

	if params.q != "" {
		likePattern := "%" + escapeILIKEPattern(params.q) + "%"
		args = append(args, likePattern)
		likeArg := len(args)
		if parsed, err := uuid.Parse(params.q); err == nil {
			args = append(args, parsed.String())
			uuidArg := len(args)
			clauses = append(clauses, fmt.Sprintf("(s.id = $%d OR s.name ILIKE $%d ESCAPE '\\')", uuidArg, likeArg))
		} else {
			clauses = append(clauses, fmt.Sprintf("s.name ILIKE $%d ESCAPE '\\'", likeArg))
		}
	}

	switch params.status {
	case "listed":
		clauses = append(clauses, "COALESCE(sdl.is_listed, FALSE) = TRUE AND sdl.delisted_at IS NULL")
	case "delisted":
		clauses = append(clauses, "sdl.delisted_at IS NOT NULL")
	case "unlisted":
		clauses = append(clauses, "COALESCE(sdl.is_listed, FALSE) = FALSE AND sdl.delisted_at IS NULL")
		if params.q == "" {
			clauses = append(clauses, "sdl.server_id IS NOT NULL")
		}
	case "allowlisted":
		clauses = append(clauses, "srta.server_id IS NOT NULL")
	default:
		if params.q == "" {
			clauses = append(clauses, "(sdl.server_id IS NOT NULL OR srta.server_id IS NOT NULL)")
		}
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = "WHERE " + strings.Join(clauses, " AND ")
	}
	args = append(args, params.limit)
	limitArg := len(args)

	querySQL := fmt.Sprintf(`
		SELECT
			s.id::text,
			s.name,
			(SELECT COUNT(*) FROM server_members sm WHERE sm.server_id = s.id),
			COALESCE(sdl.is_listed, FALSE),
			(sdl.delisted_at IS NOT NULL),
			COALESCE(sdl.effective_nsfw, FALSE),
			COALESCE(sdl.is_adults_only, FALSE),
			COALESCE(sdl.primary_language, 'en'),
			COALESCE(sdl.tags, '{}'::text[]),
			COALESCE(sdl.keywords, '{}'::text[]),
			COALESCE(sdl.description, ''),
			sdl.listed_at,
			sdl.delisted_at,
			sdl.delisted_reason,
			sdl.updated_at,
			(srta.server_id IS NOT NULL),
			srta.reason,
			srta.updated_at
		FROM servers s
		LEFT JOIN server_directory_listings sdl ON sdl.server_id = s.id
		LEFT JOIN server_reserved_term_allowlist srta ON srta.server_id = s.id
		%s
		ORDER BY COALESCE(sdl.delisted_at, srta.updated_at, sdl.listed_at, sdl.updated_at, s.created_at) DESC, s.id ASC
		LIMIT $%d
	`, whereSQL, limitArg)

	return querySQL, args
}

func scanDirectoryServerRow(rows *sql.Rows) (directoryServerView, error) {
	var item directoryServerView
	var tags pq.StringArray
	var keywords pq.StringArray
	var listedAt sql.NullTime
	var delistedAt sql.NullTime
	var delistedReason sql.NullString
	var updatedAt sql.NullTime
	var allowlistReason sql.NullString
	var allowlistedAt sql.NullTime

	err := rows.Scan(
		&item.ServerID,
		&item.ServerName,
		&item.MemberCount,
		&item.IsListed,
		&item.IsDelisted,
		&item.EffectiveNSFW,
		&item.IsAdultsOnly,
		&item.PrimaryLanguage,
		&tags,
		&keywords,
		&item.Description,
		&listedAt,
		&delistedAt,
		&delistedReason,
		&updatedAt,
		&item.IsBrandAllowlisted,
		&allowlistReason,
		&allowlistedAt,
	)
	if err != nil {
		return directoryServerView{}, err
	}
	item.Tags = []string(tags)
	if item.Tags == nil {
		item.Tags = []string{}
	}
	item.Keywords = []string(keywords)
	if item.Keywords == nil {
		item.Keywords = []string{}
	}
	item.ListedAt = formatOptionalUTC(listedAt)
	item.DelistedAt = formatOptionalUTC(delistedAt)
	item.DelistedReason = formatOptionalString(delistedReason)
	item.UpdatedAt = formatOptionalUTC(updatedAt)
	item.BrandAllowlistReason = formatOptionalString(allowlistReason)
	item.BrandAllowlistedAt = formatOptionalUTC(allowlistedAt)
	return item, nil
}

// DirectoryStepUpBegin handles POST /admin/api/v1/directory/stepup.
func (h *Handler) DirectoryStepUpBegin(c *gin.Context) {
	if h.db == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
		return
	}
	var req directoryStepUpRequest
	if decodeStrict(c, &req, maxAdminStepUpBeginBody) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	parsedID, err := uuid.Parse(strings.TrimSpace(req.ServerID))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	serverID := parsedID.String()

	var stepUpAction string
	var eventType string
	switch req.Action {
	case "delist":
		stepUpAction = actionDirectoryDelist
		eventType = EventDirectoryServerDelisted
	case "reinstate":
		stepUpAction = actionDirectoryReinstate
		eventType = EventDirectoryServerReinstated
	case "allowlist_grant":
		stepUpAction = actionDirectoryAllowlistGrant
		eventType = EventDirectoryAllowlistGranted
	case "allowlist_revoke":
		stepUpAction = actionDirectoryAllowlistRevoke
		eventType = EventDirectoryAllowlistRevoked
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}

	adminID := c.GetString(adminIDContextKey)
	h.beginAdminStepUpForTarget(c, stepUpAction, serverID, func(ctx context.Context, result, reason string) {
		h.auditDirectoryAction(ctx, adminID, serverID, eventType, result, reason)
	})
}

func validateDirectoryModerationReason(raw string, required bool) (string, string, string) {
	cleaned := strings.TrimSpace(norm.NFC.String(raw))
	if cleaned == "" {
		if required {
			return "", "reason_required", "A reason is required"
		}
		return "", "", ""
	}
	runes := utf8.RuneCountInString(cleaned)
	if required && runes < minDirectoryReasonRunes {
		return "", "reason_too_short", fmt.Sprintf("Reason must be at least %d characters", minDirectoryReasonRunes)
	}
	if runes > maxDirectoryReasonRunes {
		return "", "reason_too_long", fmt.Sprintf("Reason must be at most %d characters", maxDirectoryReasonRunes)
	}
	if hasDirectoryControlRune(cleaned, true) {
		return "", "invalid_reason", "Reason contains disallowed control characters"
	}
	return cleaned, "", ""
}

type directoryModerationActor struct {
	adminID    string
	sessionGen int64
	hasGen     bool
	credID     []byte
}

func directoryActorFromContext(c *gin.Context, credID []byte) directoryModerationActor {
	sessionGen, hasGen := c.Get(adminSessionGenerationContextKey)
	gen, genOK := sessionGen.(int64)
	return directoryModerationActor{
		adminID:    c.GetString(adminIDContextKey),
		sessionGen: gen,
		hasGen:     hasGen && genOK,
		credID:     credID,
	}
}

func (h *Handler) lockDirectoryServerForModerationTx(ctx context.Context, tx *sql.Tx, actor directoryModerationActor, serverID, op string) error {
	_, _, err := h.lockDirectoryServerWithMetaTx(ctx, tx, actor, serverID, op)
	return err
}

func (h *Handler) lockDirectoryServerWithMetaTx(ctx context.Context, tx *sql.Tx, actor directoryModerationActor, serverID, op string) (serverName, tagText string, err error) {
	if h.repo != nil && actor.hasGen {
		if rErr := h.repo.RecheckActingAdminTx(ctx, tx, actor.adminID, actor.sessionGen, actor.credID); rErr != nil {
			return "", "", rErr
		}
	}
	qErr := tx.QueryRowContext(
		ctx,
		`SELECT name, COALESCE(tag_text, '') FROM servers WHERE id = $1 FOR NO KEY UPDATE`,
		serverID,
	).Scan(&serverName, &tagText)
	if errors.Is(qErr, sql.ErrNoRows) {
		return "", "", errDirectoryServerNotFound
	}
	if qErr != nil {
		return "", "", fmt.Errorf("lock server for %s: %w", op, qErr)
	}
	return serverName, tagText, nil
}

func (h *Handler) delistDirectoryServerTx(ctx context.Context, tx *sql.Tx, actor directoryModerationActor, serverID, reason string) (time.Time, error) {
	var delistedAt time.Time
	if err := h.lockDirectoryServerForModerationTx(ctx, tx, actor, serverID, "delist"); err != nil {
		return delistedAt, err
	}
	if qErr := tx.QueryRowContext(ctx, `
		INSERT INTO server_directory_listings (
			server_id, is_listed, listed_at, delisted_at, delisted_reason, updated_at
		) VALUES ($1, FALSE, NULL, NOW(), $2, NOW())
		ON CONFLICT (server_id) DO UPDATE SET
			is_listed       = FALSE,
			listed_at       = NULL,
			delisted_at     = NOW(),
			delisted_reason = EXCLUDED.delisted_reason,
			updated_at      = NOW()
		RETURNING delisted_at
	`, serverID, reason).Scan(&delistedAt); qErr != nil {
		return delistedAt, fmt.Errorf("delist directory listing: %w", qErr)
	}
	if _, qErr := tx.ExecContext(ctx, `
		UPDATE server_invites
		SET is_revoked = TRUE
		WHERE server_id = $1 AND is_directory_invite = TRUE AND is_revoked = FALSE
	`, serverID); qErr != nil {
		return delistedAt, fmt.Errorf("revoke active directory invites: %w", qErr)
	}
	return delistedAt, nil
}

func (h *Handler) reinstateDirectoryServerTx(ctx context.Context, tx *sql.Tx, actor directoryModerationActor, serverID string) error {
	if err := h.lockDirectoryServerForModerationTx(ctx, tx, actor, serverID, "reinstate"); err != nil {
		return err
	}
	if _, qErr := tx.ExecContext(ctx, `
		UPDATE server_directory_listings
		SET delisted_at = NULL, delisted_reason = NULL, updated_at = NOW()
		WHERE server_id = $1
	`, serverID); qErr != nil {
		return fmt.Errorf("reinstate directory listing: %w", qErr)
	}
	return nil
}

func (h *Handler) grantDirectoryAllowlistTx(ctx context.Context, tx *sql.Tx, actor directoryModerationActor, serverID, reason string) (time.Time, error) {
	var updatedAt time.Time
	if err := h.lockDirectoryServerForModerationTx(ctx, tx, actor, serverID, "allowlist_grant"); err != nil {
		return updatedAt, err
	}
	if qErr := tx.QueryRowContext(ctx, `
		INSERT INTO server_reserved_term_allowlist (
			server_id, reason, granted_by, created_at, updated_at
		) VALUES ($1, $2, $3, NOW(), NOW())
		ON CONFLICT (server_id) DO UPDATE SET
			reason     = EXCLUDED.reason,
			granted_by = EXCLUDED.granted_by,
			updated_at = NOW()
		RETURNING updated_at
	`, serverID, reason, actor.adminID).Scan(&updatedAt); qErr != nil {
		return updatedAt, fmt.Errorf("grant reserved term allowlist: %w", qErr)
	}
	return updatedAt, nil
}

func (h *Handler) revokeDirectoryAllowlistTx(ctx context.Context, tx *sql.Tx, actor directoryModerationActor, serverID string) (directoryAllowlistRevokeOutcome, error) {
	var out directoryAllowlistRevokeOutcome
	// Canonical lock order: servers -> server_directory_listings -> server_invites -> server_vanity_invites.
	serverName, tagText, err := h.lockDirectoryServerWithMetaTx(ctx, tx, actor, serverID, "allowlist_revoke")
	if err != nil {
		return out, err
	}

	if _, qErr := tx.ExecContext(ctx, `DELETE FROM server_reserved_term_allowlist WHERE server_id = $1`, serverID); qErr != nil {
		return out, fmt.Errorf("delete reserved term allowlist: %w", qErr)
	}

	unlisted, err := scrubReservedDirectoryListingTx(ctx, tx, serverID, serverName)
	if err != nil {
		return out, err
	}
	out.unlisted = unlisted

	vanityCleared, err := scrubReservedVanityInviteTx(ctx, tx, serverID)
	if err != nil {
		return out, err
	}
	out.vanityCleared = vanityCleared

	if tagText != "" && servertag.IsReservedText(tagText) {
		if _, qErr := tx.ExecContext(ctx, `
			UPDATE servers
			SET tag_text = NULL, tag_icon = NULL, tag_color = NULL, updated_at = NOW()
			WHERE id = $1
		`, serverID); qErr != nil {
			return out, fmt.Errorf("clear reserved server tag: %w", qErr)
		}
		out.tagCleared = true
	}

	return out, nil
}

func scrubReservedDirectoryListingTx(ctx context.Context, tx *sql.Tx, serverID, serverName string) (bool, error) {
	var isListed bool
	var desc string
	var keywords pq.StringArray
	qErr := tx.QueryRowContext(ctx, `
		SELECT is_listed, description, keywords
		FROM server_directory_listings
		WHERE server_id = $1
		FOR UPDATE
	`, serverID).Scan(&isListed, &desc, &keywords)
	if errors.Is(qErr, sql.ErrNoRows) || (qErr == nil && !isListed) {
		return false, nil
	}
	if qErr != nil {
		return false, fmt.Errorf("lock directory listing for allowlist revoke: %w", qErr)
	}
	if !listingFailsStrictReserved(serverName, desc, keywords) {
		return false, nil
	}
	if _, uErr := tx.ExecContext(ctx, `
		UPDATE server_directory_listings
		SET is_listed = FALSE, listed_at = NULL, updated_at = NOW()
		WHERE server_id = $1
	`, serverID); uErr != nil {
		return false, fmt.Errorf("unlist server after allowlist revoke: %w", uErr)
	}
	if _, uErr := tx.ExecContext(ctx, `
		UPDATE server_invites
		SET is_revoked = TRUE
		WHERE server_id = $1 AND is_directory_invite = TRUE AND is_revoked = FALSE
	`, serverID); uErr != nil {
		return false, fmt.Errorf("revoke directory invites after allowlist revoke: %w", uErr)
	}
	return true, nil
}

func listingFailsStrictReserved(serverName, desc string, keywords []string) bool {
	if contentfilter.CheckDirectoryName(serverName) != nil {
		return true
	}
	if contentfilter.CheckDirectoryDescription(desc) != nil {
		return true
	}
	for _, kw := range keywords {
		if contentfilter.CheckDirectoryKeyword(kw) != nil {
			return true
		}
	}
	return false
}

func scrubReservedVanityInviteTx(ctx context.Context, tx *sql.Tx, serverID string) (bool, error) {
	var slug sql.NullString
	qErr := tx.QueryRowContext(ctx, `
		SELECT slug FROM server_vanity_invites WHERE server_id = $1 FOR UPDATE
	`, serverID).Scan(&slug)
	if errors.Is(qErr, sql.ErrNoRows) || (qErr == nil && (!slug.Valid || slug.String == "")) {
		return false, nil
	}
	if qErr != nil {
		return false, fmt.Errorf("lock vanity invite for allowlist revoke: %w", qErr)
	}
	if _, valErr := vanityinvite.ValidateSlug(slug.String); valErr == nil {
		return false, nil
	}
	if _, uErr := tx.ExecContext(ctx, `
		UPDATE server_vanity_invites
		SET slug = NULL, use_count = 0, grace_expires_at = NULL, updated_at = NOW()
		WHERE server_id = $1
	`, serverID); uErr != nil {
		return false, fmt.Errorf("clear reserved vanity invite: %w", uErr)
	}
	return true, nil
}

func (h *Handler) clearRevokedTagWearersPostCommit(ctx context.Context, serverID string) {
	// Runs outside the revoke transaction so users is never locked after servers.
	// The NOT EXISTS fence avoids clearing wearers if a compliant tag was set concurrently.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tagWearerCleanupTimeout)
	defer cancel()
	if _, err := h.db.ExecContext(cleanupCtx, `
		UPDATE users
		SET badge_server_id = NULL
		WHERE badge_server_id = $1
		  AND NOT EXISTS (
			SELECT 1 FROM servers s WHERE s.id = $1 AND s.tag_text IS NOT NULL
		  )
	`, serverID); err != nil {
		h.log.Warn("admin allowlist revoke tag wearer cleanup failed", detailServerID, serverID, "error", err)
	}
}

func (h *Handler) writeDirectoryModerationError(c *gin.Context, adminID, serverID, eventType, logMsg string, err error) {
	ctx := c.Request.Context()
	switch {
	case errors.Is(err, ErrAdminAuthenticationStateChanged):
		h.auditDirectoryAction(ctx, adminID, serverID, eventType, AuditDenied, msgDirectoryStepUpFail)
		c.JSON(http.StatusForbidden, gin.H{"error": msgDirectoryStepUpFail})
	case errors.Is(err, errDirectoryServerNotFound):
		h.auditDirectoryAction(ctx, adminID, serverID, eventType, AuditFailure, msgDirectoryNotFound)
		c.JSON(http.StatusNotFound, gin.H{"error": msgDirectoryNotFound})
	default:
		h.log.Error(logMsg, detailServerID, serverID, "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
	}
}

// DirectoryDelistServer handles POST /admin/api/v1/directory/servers/:id/delist.
func (h *Handler) DirectoryDelistServer(c *gin.Context) {
	parsedID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	serverID := parsedID.String()

	var req directoryDelistRequest
	if decodeStrict(c, &req, maxServerActionBody) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	reason, errCode, _ := validateDirectoryModerationReason(req.Reason, true)
	if errCode != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errCode})
		return
	}
	if h.db == nil || h.audit == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
		return
	}

	credID, ok := h.requireDirectoryStepUp(c, serverID, actionDirectoryDelist, EventDirectoryServerDelisted, req.StepUp)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	actor := directoryActorFromContext(c, credID)
	ev := AuditEvent{
		AdminID:   &actor.adminID,
		Actor:     actor.adminID,
		EventType: EventDirectoryServerDelisted,
		Result:    AuditSuccess,
		SourceRef: directoryAuditSourceRef,
		Detail: map[string]any{
			detailServerID: serverID,
			"reason":       reason,
			"stepup":       true,
		},
	}

	var delistedAt time.Time
	err = h.audit.WriteWith(ctx, ev, func(tx *sql.Tx, _ *AuditEvent) error {
		var txErr error
		delistedAt, txErr = h.delistDirectoryServerTx(ctx, tx, actor, serverID, reason)
		return txErr
	})
	if err != nil {
		h.writeDirectoryModerationError(c, actor.adminID, serverID, EventDirectoryServerDelisted, "admin directory delist failed", err)
		return
	}

	h.log.Info("admin directory server delisted", detailServerID, serverID, "admin_id", actor.adminID)
	c.JSON(http.StatusOK, gin.H{
		detailServerID:    serverID,
		"is_listed":       false,
		"delisted_at":     delistedAt.UTC().Format(time.RFC3339Nano),
		"delisted_reason": reason,
	})
}

// DirectoryReinstateServer handles POST /admin/api/v1/directory/servers/:id/reinstate.
func (h *Handler) DirectoryReinstateServer(c *gin.Context) {
	parsedID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	serverID := parsedID.String()

	var req directoryReinstateRequest
	if decodeStrict(c, &req, maxServerActionBody) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	reason, errCode, _ := validateDirectoryModerationReason(req.Reason, false)
	if errCode != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errCode})
		return
	}
	if h.db == nil || h.audit == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
		return
	}

	credID, ok := h.requireDirectoryStepUp(c, serverID, actionDirectoryReinstate, EventDirectoryServerReinstated, req.StepUp)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	actor := directoryActorFromContext(c, credID)
	detail := map[string]any{
		detailServerID: serverID,
		"stepup":       true,
	}
	if reason != "" {
		detail["reason"] = reason
	}
	ev := AuditEvent{
		AdminID:   &actor.adminID,
		Actor:     actor.adminID,
		EventType: EventDirectoryServerReinstated,
		Result:    AuditSuccess,
		SourceRef: directoryAuditSourceRef,
		Detail:    detail,
	}

	err = h.audit.WriteWith(ctx, ev, func(tx *sql.Tx, _ *AuditEvent) error {
		return h.reinstateDirectoryServerTx(ctx, tx, actor, serverID)
	})
	if err != nil {
		h.writeDirectoryModerationError(c, actor.adminID, serverID, EventDirectoryServerReinstated, "admin directory reinstate failed", err)
		return
	}

	h.log.Info("admin directory server reinstated", detailServerID, serverID, "admin_id", actor.adminID)
	c.JSON(http.StatusOK, gin.H{
		detailServerID: serverID,
		"reinstated":   true,
	})
}

// DirectoryAllowlistGrant handles POST /admin/api/v1/directory/servers/:id/allowlist.
func (h *Handler) DirectoryAllowlistGrant(c *gin.Context) {
	parsedID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	serverID := parsedID.String()

	var req directoryAllowlistGrantRequest
	if decodeStrict(c, &req, maxServerActionBody) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	reason, errCode, _ := validateDirectoryModerationReason(req.Reason, true)
	if errCode != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errCode})
		return
	}
	if h.db == nil || h.audit == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
		return
	}

	credID, ok := h.requireDirectoryStepUp(c, serverID, actionDirectoryAllowlistGrant, EventDirectoryAllowlistGranted, req.StepUp)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	actor := directoryActorFromContext(c, credID)
	ev := AuditEvent{
		AdminID:   &actor.adminID,
		Actor:     actor.adminID,
		EventType: EventDirectoryAllowlistGranted,
		Result:    AuditSuccess,
		SourceRef: directoryAuditSourceRef,
		Detail: map[string]any{
			detailServerID: serverID,
			"reason":       reason,
			"stepup":       true,
		},
	}

	var updatedAt time.Time
	err = h.audit.WriteWith(ctx, ev, func(tx *sql.Tx, _ *AuditEvent) error {
		var txErr error
		updatedAt, txErr = h.grantDirectoryAllowlistTx(ctx, tx, actor, serverID, reason)
		return txErr
	})
	if err != nil {
		h.writeDirectoryModerationError(c, actor.adminID, serverID, EventDirectoryAllowlistGranted, "admin directory allowlist grant failed", err)
		return
	}

	h.log.Info("admin directory allowlist granted", detailServerID, serverID, "admin_id", actor.adminID)
	c.JSON(http.StatusOK, gin.H{
		detailServerID:           serverID,
		"is_brand_allowlisted":   true,
		"brand_allowlist_reason": reason,
		"brand_allowlisted_at":   updatedAt.UTC().Format(time.RFC3339Nano),
	})
}

// DirectoryAllowlistRevoke handles POST /admin/api/v1/directory/servers/:id/allowlist/revoke.
func (h *Handler) DirectoryAllowlistRevoke(c *gin.Context) {
	parsedID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	serverID := parsedID.String()

	var req directoryAllowlistRevokeRequest
	if decodeStrict(c, &req, maxServerActionBody) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": msgDirectoryInvalidReq})
		return
	}
	reason, errCode, _ := validateDirectoryModerationReason(req.Reason, false)
	if errCode != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errCode})
		return
	}
	if h.db == nil || h.audit == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": msgDirectoryServiceDown})
		return
	}

	credID, ok := h.requireDirectoryStepUp(c, serverID, actionDirectoryAllowlistRevoke, EventDirectoryAllowlistRevoked, req.StepUp)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	actor := directoryActorFromContext(c, credID)
	detail := map[string]any{
		detailServerID: serverID,
		"stepup":       true,
	}
	if reason != "" {
		detail["reason"] = reason
	}
	ev := AuditEvent{
		AdminID:   &actor.adminID,
		Actor:     actor.adminID,
		EventType: EventDirectoryAllowlistRevoked,
		Result:    AuditSuccess,
		SourceRef: directoryAuditSourceRef,
		Detail:    detail,
	}

	var outcome directoryAllowlistRevokeOutcome
	err = h.audit.WriteWith(ctx, ev, func(tx *sql.Tx, event *AuditEvent) error {
		var txErr error
		outcome, txErr = h.revokeDirectoryAllowlistTx(ctx, tx, actor, serverID)
		if txErr != nil {
			return txErr
		}
		event.Detail["unlisted"] = outcome.unlisted
		event.Detail["vanity_cleared"] = outcome.vanityCleared
		event.Detail["tag_cleared"] = outcome.tagCleared
		return nil
	})
	if err != nil {
		h.writeDirectoryModerationError(c, actor.adminID, serverID, EventDirectoryAllowlistRevoked, "admin directory allowlist revoke failed", err)
		return
	}

	if outcome.tagCleared {
		h.clearRevokedTagWearersPostCommit(ctx, serverID)
	}

	h.log.Info("admin directory allowlist revoked", detailServerID, serverID, "admin_id", actor.adminID,
		"unlisted", outcome.unlisted, "vanity_cleared", outcome.vanityCleared, "tag_cleared", outcome.tagCleared)
	c.JSON(http.StatusOK, gin.H{
		detailServerID:   serverID,
		"revoked":        true,
		"unlisted":       outcome.unlisted,
		"vanity_cleared": outcome.vanityCleared,
		"tag_cleared":    outcome.tagCleared,
	})
}

func (h *Handler) requireDirectoryStepUp(c *gin.Context, serverID, action, eventType string, proof *adminStepUpProof) ([]byte, bool) {
	ctx := c.Request.Context()
	adminID := c.GetString(adminIDContextKey)
	adminSession := c.GetString(adminSessionContextKey)
	if proof == nil {
		h.auditDirectoryAction(ctx, adminID, serverID, eventType, AuditDenied, msgDirectoryStepUpReq)
		c.JSON(http.StatusForbidden, gin.H{"error": msgDirectoryStepUpReq})
		return nil, false
	}
	credID, ok, reason, err := h.redeemAdminStepUpForTarget(ctx, adminID, adminSession, action, serverID, proof.Handle, proof.Assertion)
	switch {
	case err != nil:
		h.log.Error("admin directory step-up unavailable", "error", err)
		h.auditDirectoryAction(ctx, adminID, serverID, eventType, AuditFailure, reason)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": reasonStepUpUnavailable})
		return nil, false
	case !ok:
		h.auditDirectoryAction(ctx, adminID, serverID, eventType, AuditDenied, reason)
		c.JSON(http.StatusForbidden, gin.H{"error": msgDirectoryStepUpFail})
		return nil, false
	default:
		return credID, true
	}
}

func (h *Handler) auditDirectoryAction(ctx context.Context, adminID, serverID, eventType, result, reason string) {
	if h.audit == nil {
		return
	}
	detail := map[string]any{detailServerID: serverID}
	if reason != "" {
		detail["reason"] = reason
	}
	var adminPtr *string
	if adminID != "" {
		id := adminID
		adminPtr = &id
	}
	h.writeAudit(ctx, AuditEvent{
		AdminID:   adminPtr,
		Actor:     adminID,
		EventType: eventType,
		Result:    result,
		SourceRef: directoryAuditSourceRef,
		Detail:    detail,
	})
}
