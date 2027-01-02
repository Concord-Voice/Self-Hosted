package users

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountguard"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

const errMsgCredentialUpgrade = "Failed to upgrade the account" // #nosec G101 -- message text, not a credential.

// credentialUpgradeBodyCap holds the five largest allowed blobs and the keys.
const credentialUpgradeBodyCap = 4*presenceOverrideMaxEncryptedDataBytes + linkPreviewPolicyMaxEncryptedDataBytes + 64<<10

var (
	errUpgradeDone     = errors.New("credential upgrade already completed")
	errUpgradeConflict = errors.New("ticket completed another upgrade")
	errUpgradeRefused  = errors.New("upgrade ticket is invalid, expired or out of date")
)

type credentialUpgradeBlob struct {
	ExpectedVersion string `json:"expected_version"`
	EncryptedData   string `json:"encrypted_data"`
}

func (b credentialUpgradeBlob) rotation() (*changePasswordDomainRotation, error) {
	version, err := splitcredential.ParseVersion(b.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	// The version columns are INTEGER, so no stored one is higher.
	if version > math.MaxInt32 {
		return nil, splitcredential.ErrInvalid
	}
	return &changePasswordDomainRotation{ExpectedVersion: int(version), EncryptedData: b.EncryptedData}, nil
}

type credentialUpgradeRequest struct {
	Ticket             string                `json:"ticket" binding:"required"`
	AccountID          string                `json:"account_id" binding:"required"`
	Descriptor         string                `json:"credential_descriptor" binding:"required"`
	Auth               string                `json:"auth" binding:"required"`
	WrappedPrivateKey  string                `json:"wrapped_private_key" binding:"required"`
	Preferences        credentialUpgradeBlob `json:"preferences"`
	SavedGifs          credentialUpgradeBlob `json:"saved_gifs"`
	FriendOrganization credentialUpgradeBlob `json:"friend_organization"`
	LinkPreviewPolicy  credentialUpgradeBlob `json:"link_preview_policy"`
	PresenceOverrides  credentialUpgradeBlob `json:"presence_overrides"`
	UpgradeProof       string                `json:"upgrade_proof" binding:"required"`
}

// credentialUpgrade is a parsed submission.
type credentialUpgrade struct {
	ticket, digest [32]byte
	proof          []byte
	accountID      uuid.UUID
	descriptor     string
	auth           string
	wrappedKey     []byte
	domains        *changePasswordSyncDomains
	presence       *changePasswordPresenceOverride

	realm        string
	passwordHash string
	marker       []byte
}

// parse checks every value's form. The realm and the generation are compared
// later, with the stored ones.
func (r *credentialUpgradeRequest) parse() (credentialUpgrade, error) {
	var u credentialUpgrade
	b64 := base64.StdEncoding.Strict()
	ticket, err := b64.DecodeString(r.Ticket)
	if err != nil || len(ticket) != 32 {
		return u, splitcredential.ErrInvalid
	}
	u.ticket = splitcredential.TicketDigest(ticket)
	if u.proof, err = b64.DecodeString(r.UpgradeProof); err != nil {
		return u, splitcredential.ErrInvalid
	}
	// The upgrade overwrites the only copy under the password, so a value that
	// cannot be a nonce, a key and a tag is refused.
	u.wrappedKey, err = b64.DecodeString(r.WrappedPrivateKey)
	if err != nil || len(u.wrappedKey) <= 28 || len(u.wrappedKey) > auth.MaxWrappedPrivateKeyDecoded {
		return u, splitcredential.ErrInvalid
	}
	if u.accountID, err = uuid.Parse(r.AccountID); err != nil || u.accountID.String() != r.AccountID {
		return u, splitcredential.ErrInvalid
	}
	if !splitcredential.ValidAuth(r.Auth) {
		return u, splitcredential.ErrInvalid
	}
	u.auth, u.descriptor = r.Auth, r.Descriptor

	u.domains = &changePasswordSyncDomains{}
	presence := &changePasswordDomainRotation{}
	for _, d := range []struct {
		blob credentialUpgradeBlob
		into **changePasswordDomainRotation
	}{
		{r.Preferences, &u.domains.Preferences},
		{r.SavedGifs, &u.domains.SavedGifs},
		{r.FriendOrganization, &u.domains.FriendOrganization},
		{r.LinkPreviewPolicy, &u.domains.LinkPreviewPolicy},
		{r.PresenceOverrides, &presence},
	} {
		if *d.into, err = d.blob.rotation(); err != nil {
			return u, err
		}
	}
	u.presence = &changePasswordPresenceOverride{EncryptedData: presence.EncryptedData, ExpectedVersion: presence.ExpectedVersion}
	if validateChangePasswordSyncDomains(u.domains) != nil || validateChangePasswordPresenceOverride(u.presence) != nil {
		return u, splitcredential.ErrInvalid
	}
	u.digest, err = splitcredential.Submission{
		AccountID: r.AccountID, Descriptor: r.Descriptor, Auth: r.Auth, WrappedPrivateKey: r.WrappedPrivateKey,
		Blobs: [5]splitcredential.Blob{
			{Version: r.Preferences.ExpectedVersion, Data: r.Preferences.EncryptedData},
			{Version: r.SavedGifs.ExpectedVersion, Data: r.SavedGifs.EncryptedData},
			{Version: r.FriendOrganization.ExpectedVersion, Data: r.FriendOrganization.EncryptedData},
			{Version: r.LinkPreviewPolicy.ExpectedVersion, Data: r.LinkPreviewPolicy.EncryptedData},
			{Version: r.PresenceOverrides.ExpectedVersion, Data: r.PresenceOverrides.EncryptedData},
		},
	}.Digest()
	return u, err
}

// CredentialUpgrade moves a legacy account to the split credential. The ticket
// and the proof of its private key authorize it, so the route takes no session.
func (h *Handler) CredentialUpgrade(c *gin.Context) {
	ctx := c.Request.Context()
	if h.credentials == nil {
		h.respondCredentialUpgradeError(c, errors.New("credential server not wired"))
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, credentialUpgradeBodyCap)
	var req credentialUpgradeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.respondCredentialUpgradeError(c, splitcredential.ErrInvalid)
		return
	}
	upgrade, err := req.parse()
	if err != nil {
		h.respondCredentialUpgradeError(c, splitcredential.ErrInvalid)
		return
	}
	realm, keys, err := h.credentials.CredentialKeys(ctx)
	if err != nil {
		h.respondCredentialUpgradeError(c, err)
		return
	}
	upgrade.realm, upgrade.marker = realm, keys.ReplayMarker(upgrade.digest)

	// Refused here, a void ticket costs no password hash and does not hold up
	// the account's sessions. The transaction checks it again under the locks.
	userID, _, ticketErr := upgrade.checkTicket(ctx, h.db, upgradeTicketQuery)
	if !keys.VerifyUpgradeProof(upgrade.proof, upgrade.ticket, upgrade.digest) {
		ticketErr = errUpgradeRefused
	}
	if ticketErr != nil {
		h.respondCredentialUpgradeError(c, ticketErr)
		return
	}
	if upgrade.passwordHash, err = auth.HashPassword(upgrade.auth); err != nil {
		h.respondCredentialUpgradeError(c, errors.New("hash the new credential"))
		return
	}

	fenceOp, ok := h.beginCredentialFence(c, userID.String(), errMsgCredentialUpgrade)
	if !ok {
		return
	}
	owners, err := h.executeCredentialUpgrade(ctx, userID, &upgrade, fenceOp)
	settleCredentialFence(ctx, fenceOp, err)
	if err == nil || errors.Is(err, errCommitAmbiguous) {
		h.closeCredentialFamilies(ctx, owners)
	}
	if err != nil {
		h.respondCredentialUpgradeError(c, err)
		return
	}
	h.log.Info("Account upgraded to the split credential", "user_id", userID)
	c.JSON(http.StatusOK, gin.H{"status": "completed"})
}

// executeCredentialUpgrade checks everything the ticket is bound to again and
// commits the upgrade. Its lock and write order is that of
// executePasswordChange; the ticket and the key binding follow the users row.
func (h *Handler) executeCredentialUpgrade(ctx context.Context, userID uuid.UUID, u *credentialUpgrade, fenceOp *credepoch.Op) ([]loginfamily.DeliveryOwner, error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin transaction: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback transaction", "error", rbErr)
		}
	}()

	userAuthority, err := lockCredentialUserTx(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	_, accountKey, err := u.checkTicket(ctx, tx, upgradeTicketQuery+` FOR UPDATE OF t`)
	if err != nil {
		return nil, err
	}
	// After the ticket checks, so a split account answers not_legacy first.
	descriptor, err := splitcredential.ParseDescriptor(u.descriptor, u.realm)
	if err != nil {
		return nil, err
	}
	salt := descriptor.Salt[:]
	if err := keystatus.RefuseIfPendingTx(ctx, tx, userID.String()); err != nil {
		return nil, err
	}

	owners, err := rotateCredentialFamiliesTx(ctx, tx, userID, userAuthority, fenceOp)
	if err != nil {
		return nil, err
	}
	versions, err := rotateAllPasswordSyncDomains(ctx, tx, userID, u.domains)
	if err != nil {
		return nil, err
	}
	if _, err := rotatePasswordPresenceOverride(ctx, tx, userID, u.presence); err != nil {
		return nil, err
	}
	if err := rotateLinkPreviewPolicy(ctx, tx, userID, u.domains, versions); err != nil {
		return nil, err
	}
	if err := rotateConnectionVault(ctx, tx, userID, u.domains, versions); err != nil {
		return nil, err
	}
	if err := accountguard.KeepPasswordAgeTx(ctx, tx, userID, func() error {
		return splitcredential.WriteTx(ctx, tx, userID, splitcredential.Change{
			Descriptor: u.descriptor, AccountKeyGeneration: accountKey, PasswordHash: u.passwordHash,
			KeyDerivationAlg: splitcredential.Protocol, KeyDerivationSalt: salt, FromLegacy: true,
		})
	}); err != nil {
		return nil, err
	}
	for _, write := range []struct {
		name, query string
		args        []any
	}{
		{"private key", `UPDATE user_keys SET wrapped_private_key = $1, key_derivation_salt = $2,
			key_derivation_alg = $3, updated_at = NOW() WHERE user_id = $4`,
			[]any{u.wrappedKey, salt, splitcredential.Protocol, userID}},
		{"refresh tokens", `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
			[]any{userID}},
		{"ticket", `UPDATE credential_upgrade_tickets SET replay_marker = $1 WHERE ticket_digest = $2`,
			[]any{u.marker, u.ticket[:]}},
	} {
		if _, err := tx.ExecContext(ctx, write.query, write.args...); err != nil {
			return nil, fmt.Errorf("write the upgraded %s: %w", write.name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return owners, errors.Join(errCommitAmbiguous, err)
	}
	return owners, nil
}

const upgradeTicketQuery = `
	SELECT t.user_id, t.replay_marker, u.credential_protocol = '` + splitcredential.Protocol + `',
	       t.expires_at > clock_timestamp() AND NOT u.disabled
	       AND t.credential_epoch IS NOT DISTINCT FROM u.credential_epoch
	       AND t.mfa_enabled_at IS NOT DISTINCT FROM u.mfa_enabled_at,
	       t.account_key_generation
	FROM credential_upgrade_tickets t JOIN users u ON u.id = t.user_id
	WHERE t.ticket_digest = $1`

// checkTicket compares the ticket with its account. It returns the account and
// the account-key generation that the ticket was issued for.
func (u *credentialUpgrade) checkTicket(ctx context.Context, q splitcredential.Querier, query string) (uuid.UUID, int64, error) {
	var userID uuid.UUID
	var marker []byte
	var split, current bool
	var accountKey int64
	err := q.QueryRowContext(ctx, query, u.ticket[:]).Scan(&userID, &marker, &split, &current, &accountKey)
	if errors.Is(err, sql.ErrNoRows) {
		return userID, 0, errUpgradeRefused
	}
	if err != nil {
		return userID, 0, fmt.Errorf("read upgrade ticket: %w", err)
	}
	switch {
	case marker != nil && bytes.Equal(marker, u.marker):
		return userID, 0, errUpgradeDone
	case marker != nil:
		return userID, 0, errUpgradeConflict
	case split:
		return userID, 0, splitcredential.ErrNotLegacy
	case !current || u.accountID != userID:
		return userID, 0, errUpgradeRefused
	}
	return userID, accountKey, nil
}

// respondCredentialUpgradeError maps an upgrade failure to its answer. A
// refusal never says which part of the ticket no longer matches.
func (h *Handler) respondCredentialUpgradeError(c *gin.Context, err error) {
	var reauth *stepUpReauthenticationError
	switch {
	case errors.Is(err, errUpgradeDone):
		c.JSON(http.StatusOK, gin.H{"status": "completed"})
	case errors.Is(err, errUpgradeConflict):
		c.JSON(http.StatusConflict, gin.H{"code": "upgrade_conflict", "error": "This upgrade was already completed with other details. Sign in again."})
	case errors.Is(err, splitcredential.ErrNotLegacy):
		c.JSON(http.StatusConflict, gin.H{"code": "not_legacy", "error": "This account is already upgraded. Sign in again."})
	// The account is gone: the same answer as for its ticket, which went with it.
	case errors.Is(err, errUpgradeRefused), errors.As(err, &reauth):
		c.JSON(http.StatusUnauthorized, gin.H{"code": "upgrade_refused", "error": "This upgrade is no longer valid. Sign in again."})
	case errors.Is(err, keystatus.ErrPending):
		c.JSON(http.StatusConflict, gin.H{"code": "key_enrollment_pending", "error": "A key enrollment is still in progress. Try again later."})
	default:
		h.respondCredentialWriteError(c, err, errMsgCredentialUpgrade)
	}
}

// CredentialUpgradeTicket gives a signed-in legacy account the ticket that a
// sign-in by legacy proof gets. A session alone does not get it: the legacy
// proof and MFA come first, and nothing about the keys is sent before both pass.
func (h *Handler) CredentialUpgradeTicket(c *gin.Context) {
	userID, ok := enrollmentSession(c)
	if !ok {
		return
	}
	uid, err := uuid.Parse(userID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return
	}
	var req struct {
		LegacyProof string `json:"legacy_proof" binding:"required"`
		Nonce       string `json:"nonce" binding:"required"`
		MFACode     string `json:"mfa_code"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, auth.MaxSignInBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "legacy_proof and nonce are required"})
		return
	}
	if h.credentials == nil {
		h.respondCredentialUpgradeError(c, errors.New("credential server not wired"))
		return
	}
	ctx := c.Request.Context()
	if err := h.credentials.VerifyAccountLegacyProof(ctx, uid.String(), req.LegacyProof, req.Nonce); err != nil {
		if !h.refuseWrongSecret(c, err, securityevent.AuthLegacyProof) {
			h.respondCredentialUpgradeError(c, err)
		}
		return
	}
	charge, ok := h.chargeDangerousMFA(c, uid.String(), req.MFACode)
	if !ok {
		return
	}
	offer, mfaVerified, err := h.issueCredentialUpgradeTicket(ctx, uid, middleware.TokenCredentialEpoch(c), req.MFACode, charge.Made())
	if err != nil {
		if h.answerBusyStepUp(c, err, charge) {
			return
		}
		var reauth *stepUpReauthenticationError
		switch {
		case errors.As(err, &reauth):
			c.JSON(reauth.status, reauth.body)
		case errors.Is(err, credepoch.ErrEpochMismatch), errors.Is(err, credepoch.ErrBlocked):
			c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		default:
			h.respondCredentialUpgradeError(c, err)
		}
		return
	}
	if mfaVerified {
		h.clearDangerousMFA(c, uid.String())
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"credential_upgrade": offer})
}

func (h *Handler) issueCredentialUpgradeTicket(ctx context.Context, userID uuid.UUID, epoch, mfaCode string, mfaCharged bool) (splitcredential.Offer, bool, error) {
	fail := func(err error) (splitcredential.Offer, bool, error) { return splitcredential.Offer{}, false, err }
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return fail(fmt.Errorf("begin transaction: %w", err))
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback transaction", "error", rbErr)
		}
	}()
	if _, err := lockCredentialUserTx(ctx, tx, userID); err != nil {
		return fail(err)
	}
	// Every password change moves the epoch, so this also holds the proof to
	// the hash that it was checked against.
	if err := credepoch.GuardFamilyTx(ctx, tx, userID.String(), epoch); err != nil {
		return fail(err)
	}
	verified, status, body, cause := h.verifyMFAWithLockedUser(ctx, tx, userID.String(), stepup.PurposeCredentialUpgrade, mfaCode, mfaCharged)
	if status != 0 {
		return fail(&stepUpReauthenticationError{status: status, body: body, cause: cause})
	}
	offer, err := h.credentials.IssueUpgradeTicketTx(ctx, tx, userID.String())
	if err != nil {
		return fail(err)
	}
	if err := tx.Commit(); err != nil {
		return fail(fmt.Errorf("commit upgrade ticket: %w", err))
	}
	return offer, verified != "", nil
}
