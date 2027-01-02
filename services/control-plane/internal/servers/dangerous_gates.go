package servers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/contentfilter"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servertag"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

// The dangerous-action gates on UpdateServer and DeleteServer (#3454). On a
// server that enforces MFA on dangerous actions, both ask the actor for an
// inline factor under the gate's locks; on one that does not, a request with
// no mfa_code is answered exactly as before. See mfaenforce's dangerous.go for
// the sequence each follows.

// errMsgUpdateServerForbidden is UpdateServer's generic 403 body, unchanged.
const errMsgUpdateServerForbidden = "insufficient permissions"

var errOwnerOnlySetting = errors.New("owner only setting")

// errUpdateServerForbidden is UpdateServer's ManageServer denial that no
// inline factor would lift.
var errUpdateServerForbidden = errors.New("servers: not permitted to update the server")

// manageServerDenial answers a ManageServer denial on q, the querier the
// denial came from (RS5, A-11): the enrollment refusal when an inline factor
// would lift it, otherwise errUpdateServerForbidden. Call it only after the
// denial (I7).
func manageServerDenial(ctx context.Context, q stepup.RowQuerier, serverID, userID string) error {
	if e := rbac.EnrollmentDenial(ctx, q, serverID, "", userID, rbac.PermManageServer); e != nil {
		return e
	}
	return errUpdateServerForbidden
}

type serverUpdateInput struct {
	serverID          string
	serverUUID        uuid.UUID
	userID            string
	req               UpdateServerRequest
	iconURLProvided   bool
	iconURL           *string
	bannerURLProvided bool
	bannerURL         *string
	parsedTag         parsedServerTag
	serverTier        string
	allowServerTag    bool
}

type serverTagTierError struct {
	currentTier string
}

func (e *serverTagTierError) Error() string {
	return "servers: server tags require Mach 2 or higher"
}

type serverUpdateResult struct {
	server            models.Server
	prevTag           servertag.RawTag
	returnedTag       servertag.RawTag
	mediaKeysToDelete []string
}

func resolveEffectiveServerTagTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	parsed parsedServerTag,
	serverTier string,
	allowServerTag bool,
) (parsedServerTag, servertag.RawTag, error) {
	if parsed.action == serverTagAbsent {
		return parsed, servertag.RawTag{}, nil
	}
	var existingText, existingIcon, existingColor sql.NullString
	err := tx.QueryRowContext(
		ctx,
		`SELECT tag_text, tag_icon, tag_color FROM servers WHERE id = $1`,
		serverID,
	).Scan(&existingText, &existingIcon, &existingColor)
	if errors.Is(err, sql.ErrNoRows) {
		return parsedServerTag{}, servertag.RawTag{}, mfaenforce.ErrServerNotFound
	}
	if err != nil {
		return parsedServerTag{}, servertag.RawTag{}, fmt.Errorf("read existing server tag: %w", err)
	}
	prevTag := servertag.RawTag{
		ServerID: serverID,
		Text:     existingText,
		Icon:     existingIcon,
		Color:    existingColor,
	}
	if parsed.action == serverTagSet && !servertag.EqualNormalized(existingText, existingIcon, existingColor, parsed.tag) {
		var reservedExempt bool
		if qErr := tx.QueryRowContext(
			ctx,
			`SELECT EXISTS(SELECT 1 FROM server_reserved_term_allowlist WHERE server_id = $1)`,
			serverID,
		).Scan(&reservedExempt); qErr != nil {
			return parsedServerTag{}, servertag.RawTag{}, fmt.Errorf("read reserved term allowlist: %w", qErr)
		}
		if !reservedExempt && servertag.IsReservedText(parsed.tag.Text) {
			return parsedServerTag{}, servertag.RawTag{}, &servertag.ValidationError{
				Code:    servertag.CodeReservedText,
				Message: "This server tag text is reserved",
			}
		}
	}
	if parsed.action != serverTagSet || allowServerTag {
		return parsed, prevTag, nil
	}
	if servertag.EqualNormalized(existingText, existingIcon, existingColor, parsed.tag) {
		return parsedServerTag{action: serverTagAbsent}, prevTag, nil
	}
	return parsedServerTag{}, servertag.RawTag{}, &serverTagTierError{currentTier: serverTier}
}

// updateServerGated runs UpdateServer's write in a gate transaction (#3454 §4):
// the budget charge and the grace pre-read before it (A-9); in it, LockGateTx
// (users FOR SHARE, then servers FOR NO KEY UPDATE, the lock the UPDATE takes
// anyway), the ManageServer check under those locks, Require on every edit,
// the server-tag tier/re-send check, then the UPDATE; after the commit, Settle.
func (h *Handler) updateServerGated(
	c *gin.Context, in serverUpdateInput,
) (serverUpdateResult, error) {
	ctx := c.Request.Context()
	budget := stepup.DangerousActionBudget(h.redis)
	charged, e := stepup.ChargeAttempt(ctx, budget, in.userID, in.req.MFACode)
	if e != nil {
		return serverUpdateResult{}, e
	}
	store := stepup.NewGraceStore(h.redis)
	var grace stepup.GraceRead
	if actor, err := uuid.Parse(in.userID); err == nil { // a zero read covers nothing: the actor is prompted
		grace = store.Read(ctx, stepup.GraceActorFromContext(c, actor),
			stepup.DangerousActionGraceScope(in.serverUUID, int64(rbac.PermManageServer)))
	}

	result := serverUpdateResult{server: models.Server{ID: in.serverID}}
	var outcome mfaenforce.Outcome
	err := mfaenforce.WithGateTx(ctx, h.db, mfaenforce.GateSpec{
		ServerID: in.serverID, ActorID: in.userID,
		UserLock: stepup.LockForShare, ServerLock: mfaenforce.ServerForNoKeyUpdate,
		TokenEpoch: middleware.TokenCredentialEpoch(c),
	}, func(tx *sql.Tx, g mfaenforce.Gate) error {
		var txErr error
		outcome, txErr = h.applyServerUpdateTx(ctx, tx, g, grace, in, &result)
		return txErr
	})
	if err != nil {
		h.refundBusyCharge(ctx, err, charged) // the transaction has rolled back
		return serverUpdateResult{}, err
	}
	mfaenforce.Settle(ctx, h.log, outcome, budget, store, grace, in.userID)
	return result, nil
}

func (h *Handler) applyServerUpdateTx(
	ctx context.Context,
	tx *sql.Tx,
	g mfaenforce.Gate,
	grace stepup.GraceRead,
	in serverUpdateInput,
	result *serverUpdateResult,
) (outcome mfaenforce.Outcome, err error) {
	if err = h.authorizeManageServerTx(ctx, tx, in.serverID, in.userID); err != nil {
		return outcome, err
	}
	if err = checkOwnerOnlySettingsTx(ctx, tx, in.serverID, in.userID, g.OwnerID, in.req); err != nil {
		return outcome, err
	}
	outcome, e := mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
		Verifier: h.mfaVerifier, ActorID: in.userID, Purpose: stepup.PurposeServerUpdate, Code: in.req.MFACode, Grace: grace,
	}, true)
	if e != nil {
		return outcome, e
	}
	effectiveTag, prevTag, err := resolveEffectiveServerTagTx(ctx, tx, in.serverID, in.parsedTag, in.serverTier, in.allowServerTag)
	if err != nil {
		return outcome, err
	}
	args, mediaKeys := buildUpdateArgs(
		in.serverID, in.req, in.iconURLProvided, in.iconURL, in.bannerURLProvided, in.bannerURL, effectiveTag,
	)

	var tagText, tagIcon, tagColor sql.NullString
	err = tx.QueryRowContext(ctx, updateServerSQL, args...).Scan(
		&result.server.Name, &result.server.IconURL, &result.server.BannerURL, &result.server.OwnerID,
		&result.server.AllowEmbeddedContent, &result.server.CreatedAt, &result.server.UpdatedAt,
		&tagText, &tagIcon, &tagColor, &result.server.AllowRoleSubscriptionManagement, &result.server.AllowAfterburner,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return outcome, mfaenforce.ErrServerNotFound // unreachable under the gate's lock; answered as a vanished server
	}
	if err != nil {
		return outcome, fmt.Errorf("update server: %w", err)
	}
	if err = maybeDisableAfterburnerPoolsTx(ctx, tx, in.serverID, in.req.AllowAfterburner); err != nil {
		return outcome, err
	}
	if err = h.syncDirectorySearch(ctx, tx, in.serverID, result.server.Name, in.allowServerTag); err != nil {
		return outcome, err
	}
	result.prevTag = prevTag
	result.mediaKeysToDelete = mediaKeys
	result.returnedTag = servertag.RawTag{
		ServerID: in.serverID,
		Text:     tagText,
		Icon:     tagIcon,
		Color:    tagColor,
	}
	return outcome, nil
}

func checkOwnerOnlySettingsTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, ownerID string, req UpdateServerRequest,
) error {
	if ownerID == userID || (req.AllowRoleSubscriptionManagement == nil && req.AllowAfterburner == nil) {
		return nil
	}
	var curRoleSub, curAllowAB bool
	if err := tx.QueryRowContext(ctx,
		`SELECT allow_role_subscription_management, allow_afterburner FROM servers WHERE id = $1`,
		serverID,
	).Scan(&curRoleSub, &curAllowAB); err != nil {
		return fmt.Errorf("read owner-only server settings: %w", err)
	}
	if (req.AllowRoleSubscriptionManagement != nil && *req.AllowRoleSubscriptionManagement != curRoleSub) ||
		(req.AllowAfterburner != nil && *req.AllowAfterburner != curAllowAB) {
		return errOwnerOnlySetting
	}
	return nil
}

func maybeDisableAfterburnerPoolsTx(ctx context.Context, tx *sql.Tx, serverID string, allowAfterburner *bool) error {
	if allowAfterburner == nil || *allowAfterburner {
		return nil
	}
	return disableAfterburnerPoolsTx(ctx, tx, serverID)
}

func disableAfterburnerPoolsTx(ctx context.Context, tx *sql.Tx, serverID string) error {
	if _, err := tx.ExecContext(ctx, `
		WITH canceled_pools AS (
			UPDATE afterburner_pools
			SET state = 'canceled',
				dissolve_reason = 'afterburner_disabled',
				updated_at = NOW()
			WHERE server_id = $1 AND state = 'pledging'
			RETURNING id
		)
		UPDATE afterburner_pledges
		SET state = 'canceled', updated_at = NOW()
		WHERE pool_id IN (SELECT id FROM canceled_pools)
		  AND state IN ('setup_pending', 'pledged')
	`, serverID); err != nil {
		return fmt.Errorf("cancel pledging afterburner pools: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pools
		SET dissolve_at_cycle_end = TRUE,
			dissolve_reason = 'afterburner_disabled',
			updated_at = NOW()
		WHERE server_id = $1 AND state IN ('activating', 'active') AND dissolve_at_cycle_end = FALSE
	`, serverID); err != nil {
		return fmt.Errorf("mark active afterburner pools dissolving: %w", err)
	}
	return nil
}

func (h *Handler) syncDirectorySearch(ctx context.Context, tx *sql.Tx, serverID, serverName string, allowServerTag bool) error {
	if h.directorySearchSyncHook == nil {
		return nil
	}
	if err := h.directorySearchSyncHook(ctx, tx, serverID, serverName, allowServerTag); err != nil {
		return fmt.Errorf("sync directory search document: %w", err)
	}
	return nil
}

// authorizeManageServerTx is UpdateServer's ManageServer check under the gate's
// locks, on tx, mirroring the pooled HasPermission check (I7). A member who
// lost the bit, or their membership, since that check gets manageServerDenial
// on tx.
func (h *Handler) authorizeManageServerTx(ctx context.Context, tx *sql.Tx, serverID, userID string) error {
	perms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, userID)
	if err != nil && !errors.Is(err, rbac.ErrNotMember) {
		return fmt.Errorf("resolve server permissions: %w", err)
	}
	if err == nil && perms.Has(rbac.PermManageServer) {
		return nil
	}
	return manageServerDenial(ctx, tx, serverID, userID)
}

// respondUpdateServerError answers a refused or failed update: the route's
// own denial first, then the gate's refusals, then the route's own 500.
func (h *Handler) respondUpdateServerError(c *gin.Context, err error) {
	if errors.Is(err, errUpdateServerForbidden) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgUpdateServerForbidden})
		return
	}
	if errors.Is(err, errOwnerOnlySetting) {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "Only the server owner can change this setting",
			"code":  "owner_only_setting",
		})
		return
	}
	var tierErr *serverTagTierError
	if errors.As(err, &tierErr) {
		c.JSON(http.StatusForbidden, gin.H{
			"error":         "Server tags require Mach 2 or higher",
			"code":          "server_tag_mach2",
			"required_tier": entitlements.TierMach2,
			"current_tier":  tierErr.currentTier,
		})
		return
	}
	var tagErr *servertag.ValidationError
	if errors.As(err, &tagErr) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": tagErr.Message,
			"code":  tagErr.Code,
		})
		return
	}
	var cfErr *contentfilter.ViolationError
	if errors.As(err, &cfErr) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": cfErr.Message,
			"code":  cfErr.Code,
		})
		return
	}
	if h.respondGateError(c, err) {
		return
	}
	h.log.Error("Failed to update server", "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdate})
}

// gateServerDeleteTx is the deletion's dangerous-action gate (#3454 §4), in
// place of the servers FOR UPDATE it replaces: LockGateTx re-takes the
// actor's users row, already held FOR NO KEY UPDATE by lockServerDeleteUsers,
// then locks the servers row FOR UPDATE for the DELETE. The owner check reads
// Gate.OwnerID under that lock, and Require runs for every deletion under
// stepup.PurposeServerDelete, with no grace: the purpose is always fresh.
//
// RS5 has only its owner arm here (§14.1). A non-owner's refusal is an
// identity check no factor lifts, and an unenrolled owner on an enforcing
// server reaches Require, whose refusal is the enrollment one.
func (h *Handler) gateServerDeleteTx(
	ctx context.Context, tx *sql.Tx, serverID, userID string, confirm serverDeleteConfirm,
) (mfaenforce.Outcome, error) {
	g, err := mfaenforce.LockGateTx(ctx, tx, serverID, userID,
		stepup.LockForNoKeyUpdate, mfaenforce.ServerForUpdate, confirm.tokenEpoch)
	if errors.Is(err, mfaenforce.ErrServerNotFound) {
		return mfaenforce.Unconfirmed, errServerDeleteNotFound
	}
	if err != nil {
		return mfaenforce.Unconfirmed, err
	}
	if g.OwnerID != userID {
		return mfaenforce.Unconfirmed, errServerDeleteNotOwner
	}
	outcome, e := mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
		Verifier: h.mfaVerifier, ActorID: userID, Purpose: stepup.PurposeServerDelete, Code: confirm.mfaCode,
	}, true)
	if e != nil {
		return mfaenforce.Unconfirmed, e
	}
	return outcome, nil
}

// refundBusyCharge returns the attempt a request charged to budget when err is
// a busy backup-code check (stepup.IsBusy): the code was never judged, so it
// must not cost one (#164). Any other error keeps its charge. Call it only
// after the request's transaction has ended, since it is a Redis call (A-2,
// A-9). A failed refund leaves the counter high, which fails toward more
// limiting, so it is logged and the request is answered as it would be.
func (h *Handler) refundBusyCharge(ctx context.Context, err error, charged stepup.Charged) {
	if rErr := stepup.RefundIfBusy(ctx, err, charged); rErr != nil {
		h.log.Warn("Could not refund a step-up attempt after a busy verification", "error", rErr)
	}
}

// respondGateError answers err through mfaenforce.WriteError when the gate
// produced it (a lock conflict, a *stepup.Error, or a server that vanished
// under the gate, answered with this package's 404) and reports whether it
// did. Anything else is the route's own failure, answered with the route's
// own 500 body: WriteError's generic one would change it.
func (h *Handler) respondGateError(c *gin.Context, err error) bool {
	if !mfaenforce.IsGateError(err) {
		return false
	}
	mfaenforce.WriteError(c, h.log, err, writeServerNotFound)
	return true
}

func writeServerNotFound(c *gin.Context) {
	c.JSON(http.StatusNotFound, gin.H{"error": errMsgServerNotFound})
}
