package mfa

// Consumer coverage for the WebAuthn inline-token purpose binding (#3453
// RS11). Tokens come from a real ceremony (ipMintInlineToken), never from a
// seeded key, so these tests do not depend on how a token is stored.
//
// Levels: the fifteen MFA-settings consumers are driven at the HANDLER; the
// twenty-eight consumers outside this package are driven through the entry point each
// calls with the real verifier (stepup.VerifyMFAFactor/Tx, mfaenforce.ConfirmTx,
// or VerifyCode/VerifyCodeTx directly), because their handlers live in packages
// this one cannot import.

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

// ipOtherPurpose is a purpose that is not p, for minting a foreign token.
func ipOtherPurpose(p stepup.Purpose) stepup.Purpose {
	if p == stepup.PurposeBackupEmailSet {
		return stepup.PurposeTOTPSetup
	}
	return stepup.PurposeBackupEmailSet
}

// ipRequireStillValidFor proves a refused token was not consumed: its own
// purpose still accepts it (which spends it).
func ipRequireStillValidFor(t *testing.T, h *Handler, userID string, purpose stepup.Purpose, token string) {
	t.Helper()
	ok, err := h.VerifyCode(context.Background(), userID, purpose, token)
	require.NoError(t, err)
	require.True(t, ok, "a token refused by another consumer must survive for its own purpose %q", purpose)
}

type unavailablePhoneDelivery struct{}

func (unavailablePhoneDelivery) Start(context.Context, phoneverify.StartRequest) (phoneverify.Verification, error) {
	return phoneverify.Verification{}, phoneverify.ErrUnavailable
}

func (unavailablePhoneDelivery) Check(context.Context, phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	return phoneverify.CheckResult{}, phoneverify.ErrUnavailable
}

func TestInlinePurpose_EveryMFASettingsConsumer(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	rdb := iuNewTestRedis(t)
	h := sfWebAuthnHandler(t, db, rdb, kr)
	phoneHandler := sfWebAuthnHandler(t, db, rdb, kr)
	phoneHandler.SetPhoneOperations(&PhoneOperations{db: db, keyring: kr, limits: rdb,
		phone: config.PhoneMFAConfig{Enabled: true}, provider: unavailablePhoneDelivery{}, generationID: "test"})

	key := base64.StdEncoding.EncodeToString([]byte("ip-overwrite-recovery-key-32-byt"))
	salt := base64.StdEncoding.EncodeToString([]byte("ip-overwrite-salt-16"))
	routes := []struct {
		purpose  stepup.Purpose
		method   string
		body     string // %[1]q = password, %[2]q = mfa code
		param    string
		paramFor func(t *testing.T, userID string) string
		prepare  func(t *testing.T, userID string)
		handler  func(*gin.Context)
	}{
		{purpose: stepup.PurposeTOTPSetup, method: http.MethodPost, body: `{"password":%[1]q,"mfa_code":%[2]q}`, handler: h.TOTPSetup},
		{purpose: stepup.PurposeTOTPRotate, method: http.MethodPost, body: `{"password":%[1]q,"mfa_code":%[2]q,"method":"webauthn"}`, handler: h.TOTPRotateBegin,
			prepare: func(t *testing.T, userID string) { iuEnrollTOTP(t, db, kr, userID) }},
		{purpose: stepup.PurposeTOTPDisable, method: http.MethodPost, body: `{"password":%[1]q,"code":%[2]q}`, handler: h.TOTPDisable,
			prepare: func(t *testing.T, userID string) { iuEnrollTOTP(t, db, kr, userID) }},
		{purpose: stepup.PurposeWebAuthnDelete, method: http.MethodDelete, body: `{"password":%[1]q,"mfa_code":%[2]q}`, handler: h.WebAuthnDeleteCredential,
			prepare: func(t *testing.T, userID string) { iuEnrollTOTP(t, db, kr, userID) },
			paramFor: func(t *testing.T, userID string) string {
				return iuWebAuthnCredentialID(t, db, userID)
			}},
		{purpose: stepup.PurposeWebAuthnRegister, method: http.MethodPost, body: `{"password":%[1]q,"mfa_code":%[2]q,"credential_name":"k","credential_type":"hardware"}`, handler: h.WebAuthnRegisterBegin},
		{purpose: stepup.PurposeRecoveryOnlySet, method: http.MethodPut, body: `{"password":%[1]q,"mfa_code":%[2]q,"methods":[]}`, handler: h.SetRecoveryOnly},
		{purpose: stepup.PurposeRecoveryHardenedSet, method: http.MethodPut, body: `{"password":%[1]q,"mfa_code":%[2]q,"enabled":true}`, handler: h.SetRecoveryHardened},
		{purpose: stepup.PurposeEmailSmsSetup, method: http.MethodPost, body: `{"password":%[1]q,"mfa_code":%[2]q,"methods":["email"]}`, handler: h.EmailSmsSetup},
		{purpose: stepup.PurposeEmailSmsDisable, method: http.MethodPost, body: `{"password":%[1]q,"mfa_code":%[2]q}`, handler: h.EmailSmsDisable},
		{purpose: stepup.PurposePhoneEnrollment, method: http.MethodPost, body: `{"password":%[1]q,"mfa_code":%[2]q,"phone":"+12025550178","route":"text","consent_version":"test","consented":true}`, handler: phoneHandler.PhoneEnrollmentStart},
		{purpose: stepup.PurposePhoneDisable, method: http.MethodPost, body: `{"password":%[1]q,"mfa_code":%[2]q}`, handler: phoneHandler.PhoneDisable},
		{purpose: stepup.PurposeBackupEmailSet, method: http.MethodPut, body: `{"email":"ip@example.test","password":%[1]q,"mfa_code":%[2]q}`, handler: h.SetBackupEmail},
		{purpose: stepup.PurposeRecoveryKeyReplace, method: http.MethodPut,
			body:    `{"recovery_wrapped_private_key":"` + key + `","recovery_key_salt":"` + salt + `","password":%[1]q,"mfa_code":%[2]q}`,
			handler: h.StoreRecoveryKey,
			prepare: func(t *testing.T, userID string) {
				iuSeedRecoveryKey(t, db, userID, []byte("ip-seed-recovery-key-32-bytes-xx"), []byte("ip-seed-salt-16b"))
			}},
		{purpose: stepup.PurposeRecoveryKeyRemove, method: http.MethodDelete, body: `{"password":%[1]q,"mfa_code":%[2]q}`, handler: h.DeleteRecoveryKey},
		{purpose: stepup.PurposeTrustedDeviceDesignate, method: http.MethodPost, body: `{"password":%[1]q,"mfa_code":%[2]q,"device_name":"d"}`, handler: h.DesignateTrustedDevice},
		{purpose: stepup.PurposeTrustedDeviceRemove, method: http.MethodDelete, body: `{"password":%[1]q,"mfa_code":%[2]q}`, param: "00000000-0000-0000-0000-000000000000", handler: h.RemoveTrustedDevice},
		{purpose: stepup.PurposeRecoveryCircleUpsert, method: http.MethodPut, body: `{"password":%[1]q,"mfa_code":%[2]q,"threshold_k":2,"total_shares_n":3,"shares":[]}`, handler: h.UpsertRecoveryCircle},
		{purpose: stepup.PurposeRecoveryCircleDelete, method: http.MethodDelete, body: `{"password":%[1]q,"mfa_code":%[2]q}`, handler: h.DeleteRecoveryCircle},
	}
	require.Len(t, routes, 18, "every MFA-settings consumer, including factor removal and TOTP rotation")

	for _, r := range routes {
		t.Run(string(r.purpose), func(t *testing.T) {
			userID := iuCreateUser(t, db, iuPassword)
			auth := sfNewAuthenticator(t, db, userID)
			if r.prepare != nil {
				r.prepare(t, userID)
			}
			drive := func(token string) (int, map[string]interface{}) {
				c, w := iuGinContext(r.method, "/api/v1/mfa/x", fmt.Sprintf(r.body, iuPassword, token), userID, "")
				param := r.param
				if r.paramFor != nil {
					param = r.paramFor(t, userID)
				}
				if param != "" {
					c.Params = gin.Params{{Key: "id", Value: param}}
				}
				r.handler(c)
				c.Writer.WriteHeaderNow()
				if w.Code == http.StatusNoContent {
					return w.Code, nil
				}
				return w.Code, iuBody(t, w)
			}

			other := ipOtherPurpose(r.purpose)
			foreign := ipMintInlineToken(t, h, rdb, auth, userID, string(other))
			status, body := drive(foreign)
			assert.Equal(t, http.StatusForbidden, status, "a token minted for %q must be refused: %v", other, body)
			assert.Equal(t, stepup.ErrMsgInvalidMFACode, body["error"], "the refusal must read exactly like an invalid code")
			ipRequireStillValidFor(t, h, userID, other, foreign)

			own := ipMintInlineToken(t, h, rdb, auth, userID, string(r.purpose))
			status, body = drive(own)
			assert.NotEqual(t, stepup.ErrMsgInvalidMFACode, body["error"], "its own purpose's token must pass the gate: %d %v", status, body)
			spent, err := h.VerifyCode(context.Background(), userID, r.purpose, own)
			require.NoError(t, err)
			assert.False(t, spent, "the consumer must have claimed its own purpose's token")
		})
	}
}

// TestInlinePurpose_EveryOtherConsumerPurpose drives the fifteen consumers outside
// internal/mfa through the exact entry point each calls.
func TestInlinePurpose_EveryOtherConsumerPurpose(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	rdb := iuNewTestRedis(t)
	h := sfWebAuthnHandler(t, db, rdb, kr)
	ctx := context.Background()
	methods := []string{"webauthn"}

	// verify reports whether code was accepted for purpose, through the entry
	// point the consumer uses. A refusal must be the invalid-code 403.
	type entry func(t *testing.T, userID string, purpose stepup.Purpose, code string) bool
	stepupErr := func(t *testing.T, e *stepup.Error) bool {
		t.Helper()
		if e == nil {
			return true
		}
		require.Equal(t, http.StatusForbidden, e.Status)
		require.Equal(t, stepup.ErrMsgInvalidMFACode, e.Body["error"])
		return false
	}
	inTx := func(t *testing.T, fn func(tx *sql.Tx) bool) bool {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		require.NoError(t, err)
		ok := fn(tx)
		require.NoError(t, tx.Commit())
		return ok
	}
	pool := func(t *testing.T, userID string, purpose stepup.Purpose, code string) bool {
		ok, err := h.VerifyCode(ctx, userID, purpose, code)
		require.NoError(t, err)
		return ok
	}
	poolTx := func(t *testing.T, userID string, purpose stepup.Purpose, code string) bool {
		return inTx(t, func(tx *sql.Tx) bool {
			ok, err := h.VerifyCodeTx(ctx, tx, userID, purpose, code)
			require.NoError(t, err)
			return ok
		})
	}
	factor := func(t *testing.T, userID string, purpose stepup.Purpose, code string) bool {
		return stepupErr(t, stepup.VerifyMFAFactor(ctx, h, userID, purpose, code, methods))
	}
	factorTx := func(t *testing.T, userID string, purpose stepup.Purpose, code string) bool {
		return inTx(t, func(tx *sql.Tx) bool {
			return stepupErr(t, stepup.VerifyMFAFactorTx(ctx, tx, h, userID, purpose, code, methods))
		})
	}
	confirm := func(t *testing.T, userID string, purpose stepup.Purpose, code string) bool {
		subj := stepup.Subject{MFAEnabled: true, MFAMethods: methods}
		return inTx(t, func(tx *sql.Tx) bool {
			return stepupErr(t, mfaenforce.ConfirmTx(ctx, tx, subj, h, userID, purpose, code))
		})
	}

	for _, c := range []struct {
		purpose stepup.Purpose
		level   string
		verify  entry
	}{
		{stepup.PurposePasswordChange, "VerifyCodeTx (users.ChangePassword via verifyStepUpWithLockedUser)", poolTx},
		{stepup.PurposePasswordChangeSecondary, "VerifyCodeWithMethodTx (users.ChangePassword secondary MFA)", poolTx},
		{stepup.PurposePasswordForgotSupplemental, "VerifyCodeWithMethodTx (users.ChangePassword forgot_password supplemental MFA)", poolTx},
		{stepup.PurposePrimaryEmailChange, "stepup.VerifyMFAFactorTx (mfa.ChangePrimaryEmailBegin primary MFA)", factorTx},
		{stepup.PurposePrimaryEmailChangeSecondary, "VerifyCodeWithMethodTx (mfa.ChangePrimaryEmailBegin secondary MFA)", poolTx},
		{stepup.PurposeE2EEKeyReset, "VerifyCodeTx (users.ReplaceMyKeys via verifyStepUpWithLockedUser)", poolTx},
		{stepup.PurposeCredentialUpgrade, "VerifyCodeTx (users.CredentialUpgradeTicket via verifyMFAWithLockedUser)", poolTx},
		{stepup.PurposePurgeFenceDisable, "stepup.VerifyMFAFactorTx (users.gatePurgeFenceDisable)", factorTx},
		{stepup.PurposeSessionRevoke, "VerifyCode (sessions.authenticateForRevoke)", pool},
		{stepup.PurposeSessionsRevokeAll, "VerifyCode (sessions.authenticateForRevoke)", pool},
		{stepup.PurposeRevocationModeSet, "VerifyCode (sessions.authenticateForRevoke)", pool},
		{stepup.PurposeOwnershipTransfer, "VerifyCode (ownership.verifyMFA)", pool},
		{stepup.PurposeOwnershipTransferConfirm, "stepup.VerifyMFAFactorTx (ownership.verifyOwnershipConfirmProofTx)", factorTx},
		{stepup.PurposeOwnershipReverse, "VerifyCode (ownership.verifyMFA)", pool},
		{stepup.PurposeDMPurge, "stepup.VerifyMFAFactor (dm.verifyPurgeStepUp)", factor},
		{stepup.PurposeDMClear, "stepup.VerifyMFAFactorTx (dm.verifyClearStepUp)", factorTx},
		{stepup.PurposeDMExpiration, "stepup.VerifyMFAFactorTx (dm.UpdateExpiration)", factorTx},
		{stepup.PurposeDMGroupDelete, "stepup.VerifyMFAFactorTx (dm.DeleteGroup)", factorTx},
		{stepup.PurposeServerMFAEnforcementOff, "mfaenforce.ConfirmTx (servers toggle OFF)", confirm},
		{stepup.PurposeMessageDelete, "mfaenforce.ConfirmTx (messages channel delete soft-lock, via admitDeleteTx's confirmServerRuleTx)", confirm},
		{stepup.PurposeMessageEdit, "mfaenforce.ConfirmTx (messages channel edit soft-lock, via admitDeleteTx's confirmServerRuleTx)", confirm},
		{stepup.PurposeDMMessageDelete, "stepup.VerifyMFAFactorTx (dm message delete, via the Clear seam)", factorTx},
		{stepup.PurposeDMMessageEdit, "stepup.VerifyMFAFactorTx (dm message edit, via the Clear seam)", factorTx},
		{stepup.PurposeChannelPurge, "mfaenforce.ConfirmTx (messages channel purge: self-purge soft-lock and the D1 gate, via admitDeleteTx's confirmServerRuleTx)", confirm},
		{stepup.PurposeServerPurge, "mfaenforce.ConfirmTx (messages server purge: self-purge soft-lock and the D1 gate, via admitDeleteTx's confirmServerRuleTx)", confirm},
		// #3454's dangerous-action gates: every one reaches the verifier
		// through mfaenforce.Require, which calls ConfirmTx under the gate.
		{stepup.PurposeServerUpdate, "mfaenforce.ConfirmTx (servers.UpdateServer, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerDelete, "mfaenforce.ConfirmTx (servers.DeleteServer, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerIconUpload, "mfaenforce.ConfirmTx (media server icon upload, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerBannerUpload, "mfaenforce.ConfirmTx (media server banner upload, via mfaenforce.Require)", confirm},
		{stepup.PurposeChannelDelete, "mfaenforce.ConfirmTx (channels.DeleteChannel, via mfaenforce.Require)", confirm},
		{stepup.PurposeChannelExpirationShorten, "mfaenforce.ConfirmTx (channels expiration shorten, via mfaenforce.Require)", confirm},
		{stepup.PurposeMemberBan, "mfaenforce.ConfirmTx (members ban, via mfaenforce.Require)", confirm},
		{stepup.PurposeMemberKickPurge, "mfaenforce.ConfirmTx (members kick with purge, via mfaenforce.Require)", confirm},
		{stepup.PurposeRoleCreate, "mfaenforce.ConfirmTx (rbac.CreateRole, via mfaenforce.Require)", confirm},
		{stepup.PurposeRoleUpdate, "mfaenforce.ConfirmTx (rbac.UpdateRole, via mfaenforce.Require)", confirm},
		{stepup.PurposeRoleDelete, "mfaenforce.ConfirmTx (rbac.DeleteRole, via mfaenforce.Require)", confirm},
		{stepup.PurposeChannelOverrideUpsert, "mfaenforce.ConfirmTx (rbac channel override upsert, via mfaenforce.Require)", confirm},
		{stepup.PurposeCategoryOverrideUpsert, "mfaenforce.ConfirmTx (rbac category override upsert, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerBillingCheckout, "mfaenforce.ConfirmTx (billing.ServerCheckoutSession, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerBillingCancel, "mfaenforce.ConfirmTx (billing.ServerCancelSubscription, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerVanityInviteSet, "mfaenforce.ConfirmTx (invites.PutVanityInvite, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerVanityInviteDelete, "mfaenforce.ConfirmTx (invites.DeleteVanityInvite, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerDirectoryUpdate, "mfaenforce.ConfirmTx (directory.UpsertServerDirectory, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerDirectoryDelete, "mfaenforce.ConfirmTx (directory.DeleteServerDirectory, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerDirectoryRotateInvite, "mfaenforce.ConfirmTx (directory.RotateDirectoryInvite, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerAfterburnerPoolCreate, "mfaenforce.ConfirmTx (billing.CreateAfterburnerPool, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerAfterburnerPoolCancel, "mfaenforce.ConfirmTx (billing.CancelAfterburnerPool, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerEmojiCreate, "mfaenforce.ConfirmTx (emojis.CreateEmoji, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerEmojiUpdate, "mfaenforce.ConfirmTx (emojis.UpdateEmoji, via mfaenforce.Require)", confirm},
		{stepup.PurposeServerEmojiDelete, "mfaenforce.ConfirmTx (emojis.DeleteEmoji, via mfaenforce.Require)", confirm},
	} {
		t.Run(string(c.purpose), func(t *testing.T) {
			userID := iuCreateUser(t, db, iuPassword)
			auth := sfNewAuthenticator(t, db, userID)

			other := ipOtherPurpose(c.purpose)
			foreign := ipMintInlineToken(t, h, rdb, auth, userID, string(other))
			assert.False(t, c.verify(t, userID, c.purpose, foreign), "%s must refuse a token minted for %q", c.level, other)
			ipRequireStillValidFor(t, h, userID, other, foreign)

			own := ipMintInlineToken(t, h, rdb, auth, userID, string(c.purpose))
			assert.True(t, c.verify(t, userID, c.purpose, own), "%s must accept its own purpose's token", c.level)
			assert.False(t, c.verify(t, userID, c.purpose, own), "and only once")
		})
	}
}

// Every consumer purpose is covered by one of the two tables above. These
// tables drive each purpose at its verify entry point, so they cannot see a
// route passing another route's purpose: that is pinned at the handler, as in
// internal/users/key_reset_inline_purpose_test.go.
func TestInlinePurpose_TablesCoverTheClosedSet(t *testing.T) {
	require.Len(t, stepup.Purposes(), 18+53)
}

// TestInlinePurpose_ProductionVerifierCallerCensus makes a new verifier caller
// an explicit review decision. Direct calls are the only places an inline MFA
// token or code can be spent, so silently adding one can bypass the shared
// attempt budget even when its purpose binding is correct.
//
// The census covers the raw verifiers AND the shared seams that wrap them
// (stepup.VerifyOwnRuleTx, mfaenforce.ConfirmTx, RequireConfirmationTx and
// Require): an earlier census matched only the raw names, so a caller of a
// wrapper was invisible, and DM clear history verified codes with no budget
// at all. Every entry names either the functions that own its admission or,
// for a shared seam, why it owns none.
func TestInlinePurpose_ProductionVerifierCallerCensus(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	internal := filepath.Dir(wd)
	sites, packages := censusVerifierCallers(t, internal)

	// owners: each must reach, through its own package's call graph, both the
	// verifier call's function and a budget charge (stepup.Charge/ChargeAttempt or a
	// Budget's Consume/ConsumeAttempt). That is "a charge in the same function or in its
	// handler", checked per function rather than per file. seam: a shared
	// verifier whose own callers are census entries, so the charge belongs to
	// them.
	type entry struct {
		owners []string
		seam   string
		// ownerDir names the package holding owners when they charge and
		// verify through calls into the site's package, as the erasure
		// handler does through the account service.
		ownerDir string
	}
	want := map[string]entry{
		"billing/server_handlers.go:enforceServerBillingMFA:Require":                     {owners: []string{"ServerCheckoutSession", "ServerCancelSubscription"}},
		"invites/vanity.go:putVanityInviteTx:Require":                                    {owners: []string{"PutVanityInvite"}},
		"invites/vanity.go:deleteVanityInviteTx:Require":                                 {owners: []string{"DeleteVanityInvite"}},
		"directory/manage.go:runManageGateTx:Require":                                    {owners: []string{"UpsertServerDirectory", "DeleteServerDirectory", "RotateDirectoryInvite"}},
		"dm/expiration.go:verifyDMExpirationStepUpTx:VerifyOwnRuleTx":                    {owners: []string{"UpdateExpiration"}},
		"dm/group_handlers.go:verifyDMGroupDeleteStepUpTx:VerifyOwnRuleTx":               {owners: []string{"DeleteGroup"}},
		"dm/message_delete_softlock.go:confirmDMOwnRuleTx:VerifyOwnRuleTx":               {owners: []string{"confirmDMMessageDelete", "updateDMMessageUnderSoftLock"}},
		"dm/purge.go:verifyPurgeStepUpWithMFA:VerifyMFAFactor":                           {owners: []string{"verifyPurgeStepUpWithMFA"}},
		"dm/visibility.go:verifyClearStepUp:VerifyOwnRuleTx":                             {owners: []string{"ClearConversation"}},
		"emojis/mutations.go:createEmojiTx:Require":                                      {owners: []string{"CreateEmoji"}},
		"emojis/mutations.go:updateEmojiTx:Require":                                      {owners: []string{"UpdateEmoji"}},
		"emojis/mutations.go:deleteEmojiTx:Require":                                      {owners: []string{"DeleteEmoji"}},
		"messages/softlock.go:confirmServerRuleTx:ConfirmTx":                             {owners: []string{"DeleteMessage", "UpdateMessage", "PurgeChannel", "PurgeServer"}},
		"messages/softlock.go:verifyOwnRuleTx:VerifyOwnRuleTx":                           {owners: []string{"DeleteMessage", "UpdateMessage", "PurgeChannel", "PurgeServer"}},
		"mfa/factor_removal_stepup.go:requireFactorRemovalStepUpTx:VerifyMFAFactorTx":    {owners: []string{"TOTPDisable", "WebAuthnDeleteCredential"}},
		"mfa/settings_stepup.go:requirePasswordAndMFA:VerifyMFAFactor":                   {owners: []string{"requirePasswordAndMFA"}},
		"mfa/settings_stepup.go:verifyMFASettingsStepUpTx:VerifyMFAFactorTx":             {owners: []string{"EmailSmsDisable", "SetBackupEmail", "StoreRecoveryKey", "DeleteRecoveryKey"}},
		"mfaenforce/dangerous.go:Require:ConfirmTx":                                      {seam: "the dangerous-action gate; each mfaenforce.Require caller is censused and charges before its gate"},
		"mfaenforce/mfaenforce.go:ConfirmTx:VerifyMFAFactorTx":                           {seam: "the server-rule confirmation; each ConfirmTx caller is censused"},
		"mfaenforce/mfaenforce.go:RequireConfirmationTx:ConfirmTx":                       {seam: "a ConfirmTx wrapper; it has no production caller today, and any added one is censused"},
		"ownership/handlers.go:verifyOwnershipConfirmProofTx:VerifyMFAFactorTx":          {owners: []string{"ConfirmTransfer"}},
		"ownership/handlers.go:verifyMFA:VerifyCode":                                     {owners: []string{"verifyMFA"}},
		"rbac/role_gates.go:requireRoleGate:Require":                                     {owners: []string{"CreateRole", "UpdateRole", "DeleteRole", "UpsertChannelOverride", "UpsertCategoryOverride"}},
		"members/moderation_gate.go:requireModerationGate:Require":                       {owners: []string{"RemoveMember", "BanMember"}},
		"servers/dangerous_gates.go:applyServerUpdateTx:Require":                         {owners: []string{"updateServerGated"}},
		"servers/dangerous_gates.go:gateServerDeleteTx:Require":                          {owners: []string{"DeleteServer"}},
		"servers/mfa_enforcement.go:confirmMFAEnforcementRequest:ConfirmTx":              {owners: []string{"PutMFAEnforcement"}},
		"channels/dangerous_gates.go:requireChannelGate:Require":                         {owners: []string{"DeleteChannel", "UpdateExpiration"}},
		"media/dangerous_gates.go:admitAndStoreServerImage:Require":                      {owners: []string{"storeServerImageGated"}},
		"sessions/handlers.go:verifyRevokeMFA:VerifyCode":                                {owners: []string{"verifyRevokeMFA"}},
		"stepup/ownrule.go:VerifyOwnRuleTx:VerifyMFAFactorTx":                            {seam: "the own-rule seam; each VerifyOwnRuleTx caller is censused"},
		"stepup/stepup.go:VerifyMFAFactor:VerifyCode":                                    {seam: "the pool-side factor seam; each VerifyMFAFactor caller is censused"},
		"stepup/stepup.go:VerifyMFAFactorTx:VerifyCodeTx":                                {seam: "the in-transaction factor seam; each VerifyMFAFactorTx caller is censused"},
		"users/delete_account.go:verifyErasureStepUpTx:VerifyMFAFactorTx":                {owners: []string{"EraseAccount"}, ownerDir: "privacy"},
		"users/handlers.go:gatePurgeFenceDisable:VerifyMFAFactorTx":                      {owners: []string{"UpdatePrivacySettings"}},
		"users/password_change_hardened.go:verifyFactorTx:VerifyCodeWithMethodTx":        {owners: []string{"ChangePassword", "ReplaceMyKeys", "CredentialUpgradeTicket"}},
		"mfa/backup_emails.go:verifyEmailChangeMFATx:VerifyCodeWithMethodTx":             {owners: []string{"ChangePrimaryEmailBegin"}},
		"mfa/backup_emails.go:verifyEmailChangeSecondaryFactorTx:VerifyCodeWithMethodTx": {owners: []string{"ChangePrimaryEmailBegin"}},
		"users/handlers.go:verifySSOStepUpLockedTx:VerifyMFAFactorTx":                    {owners: []string{"PatchSecurity", "DeleteSSOIdentity"}},
	}

	gotSites := make([]string, 0, len(sites))
	for site := range sites {
		gotSites = append(gotSites, site)
	}
	wantSites := make([]string, 0, len(want))
	for site := range want {
		wantSites = append(wantSites, site)
	}
	sort.Strings(gotSites)
	sort.Strings(wantSites)
	require.Equal(t, wantSites, gotSites, "a verifier caller was added or removed: classify it in want")

	for site, e := range want {
		s := sites[site]
		pkg := packages[s.dir]
		if e.seam != "" {
			require.Empty(t, e.owners, "%s: a seam names no owners", site)
			assert.True(t, censusVerifierNames[s.fn], "%s: a seam must itself be a censused verifier name, or its callers are invisible", site)
			continue
		}
		require.NotEmpty(t, e.owners, "%s: name the functions that charge the budget before it", site)
		if e.ownerDir != "" {
			owning := packages[e.ownerDir]
			for _, owner := range e.owners {
				_, ok := owning[owner]
				if !assert.True(t, ok, "%s: owner %s is not a function in %s", site, owner, e.ownerDir) {
					continue
				}
				assert.True(t, owning.reachesInto(owner, pkg, func(name string) bool { return name == s.fn }),
					"%s: owner %s does not reach %s through %s", site, owner, s.fn, s.dir)
				assert.True(t, owning.reachesInto(owner, pkg, func(name string) bool { return pkg[name].charges }),
					"%s: owner %s reaches no %s function that charges a budget", site, owner, s.dir)
			}
			continue
		}
		for _, owner := range e.owners {
			_, ok := pkg[owner]
			if !assert.True(t, ok, "%s: owner %s is not a function in %s", site, owner, s.dir) {
				continue
			}
			assert.True(t, pkg.reaches(owner, func(name string) bool { return name == s.fn }),
				"%s: owner %s does not reach %s", site, owner, s.fn)
			assert.True(t, pkg.reaches(owner, func(name string) bool { return pkg[name].charges }),
				"%s: owner %s reaches no budget charge (candidates reaching %s and a charge: %v)",
				site, owner, s.fn, pkg.chargingReachers(s.fn))
		}
	}
}

// censusVerifierNames are the verifier entry points the census tracks: the raw
// verifiers and the shared seams over them. Require is counted only as
// mfaenforce.Require (or unqualified inside that package), since the name is
// common.
var censusVerifierNames = map[string]bool{
	"VerifyCode": true, "VerifyCodeTx": true, "VerifyCodeWithMethodTx": true, "VerifyMFAFactor": true, "VerifyMFAFactorTx": true,
	"VerifyOwnRuleTx": true, "ConfirmTx": true, "RequireConfirmationTx": true, "Require": true,
}

type censusSite struct{ dir, fn string }

// censusFunc is one production function's view for the census: the
// same-package names it references (calls, method values and closures alike)
// and whether it directly charges a budget. Methods that share a name within a
// package are merged, which can only add edges.
type censusFunc struct {
	refs    map[string]bool
	charges bool
}

type censusPackage map[string]*censusFunc

// reaches reports whether from, or any function it transitively references
// within the package, satisfies match.
func (p censusPackage) reaches(from string, match func(string) bool) bool {
	seen := map[string]bool{}
	queue := []string{from}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		fn, ok := p[name]
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		if match(name) {
			return true
		}
		for ref := range fn.refs {
			queue = append(queue, ref)
		}
	}
	return false
}

// reachesInto reports whether from, or any function it transitively references
// within p, references a function of target that reaches match there. It
// crosses one package boundary, for a handler that charges and verifies through
// calls into a service package. Names are matched as in reaches, so a shared
// name can only add edges.
func (p censusPackage) reachesInto(from string, target censusPackage, match func(string) bool) bool {
	return p.reaches(from, func(name string) bool {
		for ref := range p[name].refs {
			if _, ok := target[ref]; ok && target.reaches(ref, match) {
				return true
			}
		}
		return false
	})
}

// chargingReachers lists the package functions that reach both target and a
// charge: the diagnostic for a missing or misnamed owner.
func (p censusPackage) chargingReachers(target string) []string {
	var out []string
	for name := range p {
		if p.reaches(name, func(n string) bool { return n == target }) &&
			p.reaches(name, func(n string) bool { return p[n].charges }) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func censusVerifierCallers(t *testing.T, internal string) (map[string]censusSite, map[string]censusPackage) {
	t.Helper()
	sites := map[string]censusSite{}
	packages := map[string]censusPackage{}
	err := filepath.WalkDir(internal, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		rel, relErr := filepath.Rel(internal, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		dir := filepath.ToSlash(filepath.Dir(rel))
		if packages[dir] == nil {
			packages[dir] = censusPackage{}
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			cf := packages[dir][fn.Name.Name]
			if cf == nil {
				cf = &censusFunc{refs: map[string]bool{}}
				packages[dir][fn.Name.Name] = cf
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.Ident:
					cf.refs[n.Name] = true
				case *ast.SelectorExpr:
					cf.refs[n.Sel.Name] = true
				case *ast.CallExpr:
					name, qualifier := censusCallee(n)
					if (qualifier == "stepup" && (name == "Charge" || name == "ChargeAttempt")) || name == "Consume" || name == "ConsumeAttempt" {
						cf.charges = true
					}
					if censusVerifierNames[name] && (name != "Require" || qualifier == "mfaenforce" || (qualifier == "" && dir == "mfaenforce")) {
						sites[rel+":"+fn.Name.Name+":"+name] = censusSite{dir: dir, fn: fn.Name.Name}
					}
				}
				return true
			})
		}
		return nil
	})
	require.NoError(t, err)
	return sites, packages
}

// censusCallee names a call's target and, for pkg.Func or recv.Method, the
// identifier before the dot.
func censusCallee(call *ast.CallExpr) (name, qualifier string) {
	switch target := call.Fun.(type) {
	case *ast.SelectorExpr:
		if x, ok := target.X.(*ast.Ident); ok {
			qualifier = x.Name
		}
		return target.Sel.Name, qualifier
	case *ast.Ident:
		return target.Name, ""
	}
	return "", ""
}

func TestInlinePurpose_VerifyCodeRefusesAnInvalidPurpose(t *testing.T) {
	db := iuNewTestDB(t)
	h := sfWebAuthnHandler(t, db, iuNewTestRedis(t), iuKeyring(t))
	for _, p := range []stepup.Purpose{"", "not.a.purpose"} {
		ok, err := h.VerifyCode(context.Background(), "user-fixture", p, "123456")
		require.ErrorIs(t, err, errInvalidStepUpPurpose)
		require.False(t, ok)
		tx, txErr := db.Begin()
		require.NoError(t, txErr)
		ok, err = h.VerifyCodeTx(context.Background(), tx, "user-fixture", p, "123456")
		require.ErrorIs(t, err, errInvalidStepUpPurpose)
		require.False(t, ok)
		require.NoError(t, tx.Rollback())
	}
}

func TestInlinePurpose_BeginBodyValidation(t *testing.T) {
	db := iuNewTestDB(t)
	userID := iuCreateUser(t, db, iuPassword)
	iuAddWebAuthnCredential(t, db, userID)
	rdb := iuNewTestRedis(t)
	h := sfWebAuthnHandler(t, db, rdb, iuKeyring(t))

	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"empty body", ``, http.StatusBadRequest},
		{"missing purpose", `{}`, http.StatusBadRequest},
		{"null purpose", `{"purpose":null}`, http.StatusBadRequest},
		{"unknown purpose", `{"purpose":"not.a.purpose"}`, http.StatusBadRequest},
		{"wrong type", `{"purpose":5}`, http.StatusBadRequest},
		{"not an object", `"mfa_settings.totp_setup"`, http.StatusBadRequest},
		{"array wrapper", `[{"purpose":"mfa_settings.totp_setup"}]`, http.StatusBadRequest},
		{"array value", `{"purpose":["mfa_settings.totp_setup"]}`, http.StatusBadRequest},
		{"empty purpose (the login pseudo-purpose)", `{"purpose":""}`, http.StatusBadRequest},
		{"value case differs", `{"purpose":"MFA_SETTINGS.TOTP_SETUP"}`, http.StatusBadRequest},
		{"value with NUL", `{"purpose":"mfa_settings.totp_setup\u0000"}`, http.StatusBadRequest},
		{"UTF-8 BOM", "\xef\xbb\xbf{\"purpose\":\"mfa_settings.totp_setup\"}", http.StatusBadRequest},
		{"NBSP prefix", "\u00a0{\"purpose\":\"mfa_settings.totp_setup\"}", http.StatusBadRequest},
		{"trailing JSON", `{"purpose":"mfa_settings.totp_setup"} {"purpose":"dm.purge"}`, http.StatusBadRequest},
		{"trailing garbage", `{"purpose":"mfa_settings.totp_setup"}x`, http.StatusBadRequest},
		{"oversized", `{"purpose":"mfa_settings.totp_setup","pad":"` + strings.Repeat("a", maxInlineBeginRequestBytes) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, body := ipBegin(t, h, userID, c.body)
			require.Equal(t, c.want, status, "%v", body)
			if c.want == http.StatusBadRequest {
				require.Equal(t, errMsgInvalidInlinePurpose, body["error"], "the 400 body is fixed and echoes nothing")
			}
			n, err := rdb.Exists(context.Background(), inlineSessionKey(userID)).Result()
			require.NoError(t, err)
			require.Zero(t, n, "a refused begin must start no ceremony")
		})
	}

	status, body := ipBegin(t, h, userID, `{"purpose":"mfa_settings.totp_setup"}`)
	require.Equal(t, http.StatusOK, status, "positive control: %v", body)
}

// Finish takes the purpose from the stored session. A purpose field in the
// finish body is ignored, so a client cannot re-aim a ceremony.
func TestInlinePurpose_FinishIgnoresABodyPurpose(t *testing.T) {
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	userID := iuCreateUser(t, db, iuPassword)
	auth := sfNewAuthenticator(t, db, userID)
	h := sfWebAuthnHandler(t, db, rdb, iuKeyring(t))

	status, body := ipBegin(t, h, userID, `{"purpose":"mfa_settings.backup_email_set"}`)
	require.Equal(t, http.StatusOK, status, "%v", body)
	raw, err := rdb.Get(context.Background(), inlineSessionKey(userID)).Bytes()
	require.NoError(t, err)
	var session webauthn.SessionData
	require.NoError(t, json.Unmarshal(raw, &session))

	var assertion map[string]any
	require.NoError(t, json.Unmarshal([]byte(auth.assertion(t, session.Challenge)), &assertion))
	assertion["purpose"] = string(stepup.PurposeServerMFAEnforcementOff)
	finishBody, err := json.Marshal(assertion)
	require.NoError(t, err)
	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/webauthn/verify-inline/finish", string(finishBody), userID, "")
	h.WebAuthnVerifyInlineFinish(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	token, _ := iuBody(t, w)["mfa_token"].(string)
	require.NotEmpty(t, token)

	ok, err := h.VerifyCode(context.Background(), userID, stepup.PurposeServerMFAEnforcementOff, token)
	require.NoError(t, err)
	require.False(t, ok, "the finish body's purpose must not bind the token")
	ipRequireStillValidFor(t, h, userID, stepup.PurposeBackupEmailSet, token)
}

// A stored session that names no known purpose (one written before purposes
// existed) mints nothing.
func TestInlinePurpose_FinishRefusesASessionWithoutAPurpose(t *testing.T) {
	db := iuNewTestDB(t)
	rdb := iuNewTestRedis(t)
	userID := iuCreateUser(t, db, iuPassword)
	h := sfWebAuthnHandler(t, db, rdb, iuKeyring(t))
	require.NoError(t, rdb.Set(context.Background(), inlineSessionKey(userID), `{"challenge":"x"}`, 0).Err())

	c, w := iuGinContext(http.MethodPost, "/api/v1/mfa/webauthn/verify-inline/finish", `{}`, userID, "")
	h.WebAuthnVerifyInlineFinish(c)

	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Equal(t, errMsgNoInlineSession, iuBody(t, w)["error"])
}
