package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/redemption"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

type sentRecord struct {
	to     string
	params email.PromotionalGrantParams
}

type fakeGrantSender struct {
	sent    []sentRecord
	failFor map[string]error
}

func (f *fakeGrantSender) SendPromotionalGrant(to string, p email.PromotionalGrantParams) error {
	if f.failFor != nil {
		if err := f.failFor[to]; err != nil {
			return err
		}
	}
	f.sent = append(f.sent, sentRecord{to: to, params: p})
	return nil
}

func seedUser(t *testing.T, db *sql.DB, addr, username string, verified, disabled bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := db.Exec(`
		INSERT INTO users (id, email, username, password_hash, email_verified, disabled)
		VALUES ($1, $2, $3, 'hash', $4, $5)`, id, addr, username, verified, disabled)
	require.NoError(t, err)
	return id
}

func defaultOpts(campaignID string, execute bool) campaignOptions {
	return campaignOptions{
		CampaignID: campaignID,
		Plan:       redemption.PlanHypersonicMach1,
		Days:       60,
		Prefix:     "V1",
		Expires:    "2027-04-01T00:00:00Z",
		Subject:    "Thank you for v1.0",
		Headline:   "Welcome to v1.0",
		Message:    "Enjoy 60 days of Hypersonic (Mach 1).",
		RatePerSec: 100,
		Execute:    execute,
	}
}

func TestRunCampaign_DryRunEligibilityAndResumableRetry(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	u1 := seedUser(t, db, "active1@example.com", "active1", true, false)
	u2 := seedUser(t, db, "active2@example.com", "active2", true, false)
	_ = seedUser(t, db, "unverified@example.com", "unverified", false, false)
	_ = seedUser(t, db, "disabled@example.com", "disabled", true, true)

	issuer := redemption.NewIssuer(db, redemption.NewCatalog(), redemption.NewDBAuditSink())
	sender := &fakeGrantSender{
		failFor: map[string]error{"active2@example.com": errors.New("temporary smtp 421")},
	}

	// Dry-run reports eligible=2 and performs zero writes/sends.
	var dryOut bytes.Buffer
	require.NoError(t, runCampaign(ctx, db, issuer, sender, defaultOpts("camp-v1", false), &dryOut))
	assert.Contains(t, dryOut.String(), "dry_run=true eligible=2 already_sent=0 pending=2")
	assert.Empty(t, sender.sent)
	var codeCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM redemption_codes`).Scan(&codeCount))
	assert.Equal(t, 0, codeCount)

	// First execute: u1 succeeds, u2 fails SMTP.
	var out1 bytes.Buffer
	require.NoError(t, runCampaign(ctx, db, issuer, sender, defaultOpts("camp-v1", true), &out1))
	assert.Contains(t, out1.String(), "eligible=2 sent=1 failed=1 skipped=0")
	assert.NotContains(t, out1.String(), "active1@example.com")
	assert.NotContains(t, out1.String(), "active2@example.com")
	for _, s := range sender.sent {
		assert.NotContains(t, out1.String(), s.params.Code)
	}

	var u1Status, u2Status, u2Err string
	var u2FirstCodeID uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT status FROM promo_campaign_deliveries WHERE campaign_id = 'camp-v1' AND user_id = $1`, u1).Scan(&u1Status))
	require.NoError(t, db.QueryRow(`SELECT status, code_id, last_error_class FROM promo_campaign_deliveries WHERE campaign_id = 'camp-v1' AND user_id = $1`, u2).Scan(&u2Status, &u2FirstCodeID, &u2Err))
	assert.Equal(t, "sent", u1Status)
	assert.Equal(t, "failed", u2Status)
	assert.Equal(t, "smtp_send_failed", u2Err)

	// Second execute with SMTP recovered: skips u1, revokes u2's unredeemed old code, mints fresh code, marks sent.
	sender.failFor = nil
	sender.sent = nil
	var out2 bytes.Buffer
	require.NoError(t, runCampaign(ctx, db, issuer, sender, defaultOpts("camp-v1", true), &out2))
	assert.Contains(t, out2.String(), "eligible=2 sent=1 failed=0 skipped=0")
	require.Len(t, sender.sent, 1)
	assert.Equal(t, "active2@example.com", sender.sent[0].to)

	var revoked bool
	require.NoError(t, db.QueryRow(`SELECT revoked_at IS NOT NULL FROM redemption_codes WHERE id = $1`, u2FirstCodeID).Scan(&revoked))
	assert.True(t, revoked, "unredeemed prior code must be revoked on retry")

	var u2NewCodeID uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT status, code_id FROM promo_campaign_deliveries WHERE campaign_id = 'camp-v1' AND user_id = $1`, u2).Scan(&u2Status, &u2NewCodeID))
	assert.Equal(t, "sent", u2Status)
	assert.NotEqual(t, u2FirstCodeID, u2NewCodeID)
}

func TestRunCampaign_AlreadyRedeemedPriorCodeMarksSentWithoutRemint(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	u := seedUser(t, db, "redeemed@example.com", "redeemed", true, false)
	issuer := redemption.NewIssuer(db, redemption.NewCatalog(), redemption.NewDBAuditSink())
	codes, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:    redemption.GrantPremiumSubscription,
		GrantParams:  map[string]any{"plan": redemption.PlanHypersonicMach1, "days": 60},
		Count:        1,
		SingleUse:    true,
		TargetUserID: uuid.NullUUID{UUID: u, Valid: true},
		BatchID:      "camp-redeemed",
		Context:      redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE redemption_codes SET redemption_count = 1 WHERE id = $1`, codes[0].ID)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status)
		VALUES ('camp-redeemed', $1, $2, 'minted')`, u, codes[0].ID)
	require.NoError(t, err)

	sender := &fakeGrantSender{}
	var out bytes.Buffer
	require.NoError(t, runCampaign(ctx, db, issuer, sender, defaultOpts("camp-redeemed", true), &out))
	assert.Contains(t, out.String(), "skipped=1")
	assert.Empty(t, sender.sent)

	var status string
	var revoked bool
	require.NoError(t, db.QueryRow(`SELECT status FROM promo_campaign_deliveries WHERE campaign_id = 'camp-redeemed' AND user_id = $1`, u).Scan(&status))
	require.NoError(t, db.QueryRow(`SELECT revoked_at IS NOT NULL FROM redemption_codes WHERE id = $1`, codes[0].ID).Scan(&revoked))
	assert.Equal(t, "sent", status)
	assert.False(t, revoked)
}

func TestRunCampaign_OnlyUserID(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	u1 := seedUser(t, db, "one@example.com", "one", true, false)
	_ = seedUser(t, db, "two@example.com", "two", true, false)

	issuer := redemption.NewIssuer(db, redemption.NewCatalog(), redemption.NewDBAuditSink())
	sender := &fakeGrantSender{}
	opts := defaultOpts("camp-only", true)
	opts.OnlyUserID = u1.String()
	var out bytes.Buffer
	require.NoError(t, runCampaign(ctx, db, issuer, sender, opts, &out))
	assert.Contains(t, out.String(), "eligible=1 sent=1")
	require.Len(t, sender.sent, 1)
	assert.Equal(t, "one@example.com", sender.sent[0].to)
}

func TestParseFlags_DefaultsAndOverrides(t *testing.T) {
	fs := flag.NewFlagSet("promo-campaign", flag.ContinueOnError)
	opts := parseFlags(fs, []string{"-campaign-id=v1-2027"})
	assert.Equal(t, "v1-2027", opts.CampaignID)
	assert.Equal(t, redemption.PlanHypersonicMach1, opts.Plan)
	assert.Equal(t, 60, opts.Days)
	assert.Equal(t, "V1", opts.Prefix)
	assert.Equal(t, "2027-04-01T00:00:00Z", opts.Expires)
	assert.Equal(t, float64(5), opts.RatePerSec)
	assert.False(t, opts.Execute)

	fs2 := flag.NewFlagSet("promo-campaign", flag.ContinueOnError)
	uid := uuid.NewString()
	opts2 := parseFlags(fs2, []string{
		"-campaign-id=v1-smoke",
		"-batch-id=custom-batch",
		"-plan=wing",
		"-days=30",
		"-prefix=NY",
		"-expires=2027-05-01T00:00:00Z",
		"-rate-per-sec=2.5",
		"-limit=10",
		"-only-user-id=" + uid,
		"-execute=true",
	})
	assert.Equal(t, "custom-batch", opts2.BatchID)
	assert.Equal(t, "wing", opts2.Plan)
	assert.Equal(t, 30, opts2.Days)
	assert.Equal(t, "NY", opts2.Prefix)
	assert.Equal(t, float64(2.5), opts2.RatePerSec)
	assert.Equal(t, 10, opts2.Limit)
	assert.Equal(t, uid, opts2.OnlyUserID)
	assert.True(t, opts2.Execute)
}

func TestValidateOptions(t *testing.T) {
	valid := defaultOpts("camp-ok", false)
	batchID, expiresAt, onlyUser, err := validateOptions(valid)
	require.NoError(t, err)
	assert.Equal(t, "camp-ok", batchID)
	assert.Equal(t, "2027-04-01T00:00:00Z", expiresAt.UTC().Format("2006-01-02T15:04:05Z"))
	assert.False(t, onlyUser.Valid)

	cases := []struct {
		name   string
		mutate func(*campaignOptions)
		want   string
	}{
		{"missing campaign id", func(o *campaignOptions) { o.CampaignID = "" }, "--campaign-id"},
		{"overlong campaign id", func(o *campaignOptions) { o.CampaignID = strings.Repeat("a", 65) }, "--campaign-id"},
		{"overlong batch id", func(o *campaignOptions) { o.BatchID = strings.Repeat("b", 65) }, "--batch-id"},
		{"days zero", func(o *campaignOptions) { o.Days = 0 }, "--days"},
		{"days too large", func(o *campaignOptions) { o.Days = 36501 }, "--days"},
		{"overlong prefix", func(o *campaignOptions) { o.Prefix = strings.Repeat("P", 17) }, "--prefix"},
		{"rate zero", func(o *campaignOptions) { o.RatePerSec = 0 }, "--rate-per-sec"},
		{"bad expires", func(o *campaignOptions) { o.Expires = "not-rfc3339" }, "--expires"},
		{"expired deadline", func(o *campaignOptions) { o.Expires = "2020-01-01T00:00:00Z" }, "must be in the future"},
		{"bad only-user-id", func(o *campaignOptions) { o.OnlyUserID = "not-a-uuid" }, "--only-user-id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := defaultOpts("camp-ok", false)
			tc.mutate(&o)
			_, _, _, err := validateOptions(o)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestClassifySendErrorAndLabels(t *testing.T) {
	assert.Equal(t, "delivery_not_configured", classifySendError(email.ErrDeliveryNotConfigured))
	assert.Equal(t, "smtp_send_failed", classifySendError(errors.New("550 rejected")))

	assert.Equal(t, "Hypersonic (Mach 1)", planDisplayLabel(redemption.PlanHypersonicMach1))
	assert.Equal(t, "Wing", planDisplayLabel(redemption.PlanWing))
	assert.Equal(t, "Supersonic", planDisplayLabel(redemption.PlanSupersonic))
	assert.Equal(t, "custom_plan", planDisplayLabel("custom_plan"))

	assert.Equal(t, "1 day", durationLabel(1))
	assert.Equal(t, "60 days", durationLabel(60))
}

func TestRunCampaign_LimitAndBlankUsername(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	_ = seedUser(t, db, "blank1@example.com", "   ", true, false)
	_ = seedUser(t, db, "blank2@example.com", "second", true, false)

	issuer := redemption.NewIssuer(db, redemption.NewCatalog(), redemption.NewDBAuditSink())
	sender := &fakeGrantSender{}
	opts := defaultOpts("camp-limit", true)
	opts.Limit = 1
	var out bytes.Buffer
	require.NoError(t, runCampaign(ctx, db, issuer, sender, opts, &out))
	require.Len(t, sender.sent, 1)
	assert.Equal(t, "there", sender.sent[0].params.Username)
}

func TestWaitRateLimit(t *testing.T) {
	require.NoError(t, waitRateLimit(context.Background(), time.Time{}, 50*time.Millisecond))
	require.NoError(t, waitRateLimit(context.Background(), time.Now().Add(-time.Second), 10*time.Millisecond))
	require.NoError(t, waitRateLimit(context.Background(), time.Now(), 5*time.Millisecond))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := waitRateLimit(ctx, time.Now(), time.Second)
	require.ErrorIs(t, err, context.Canceled)
}

type failingIssuer struct{ err error }

func (f failingIssuer) IssueTx(context.Context, *sql.Tx, redemption.IssueSpec) ([]redemption.IssuedCode, error) {
	return nil, f.err
}

type deletingSender struct {
	db         *sql.DB
	campaignID string
	userID     uuid.UUID
}

func (d deletingSender) SendPromotionalGrant(string, email.PromotionalGrantParams) error {
	_, _ = d.db.Exec(`DELETE FROM promo_campaign_deliveries WHERE campaign_id = $1 AND user_id = $2`, d.campaignID, d.userID)
	return nil
}

func TestRunCampaign_IssuerFailureContinuesAndOutcomeWriteFailureAborts(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	u := seedUser(t, db, "errpath@example.com", "erruser", true, false)
	sender := &fakeGrantSender{}
	var out bytes.Buffer
	require.NoError(t, runCampaign(ctx, db, failingIssuer{err: errors.New("mint boom")}, sender, defaultOpts("camp-mint-fail", true), &out))
	assert.Contains(t, out.String(), "delivery preparation failed")
	assert.Contains(t, out.String(), "failed=1")

	issuer := redemption.NewIssuer(db, redemption.NewCatalog(), redemption.NewDBAuditSink())
	var abortOut bytes.Buffer
	err := runCampaign(ctx, db, issuer, deletingSender{db: db, campaignID: "camp-abort", userID: u}, defaultOpts("camp-abort", true), &abortOut)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "record delivery outcome")
	assert.Contains(t, abortOut.String(), "recording delivery outcome failed")
}

func TestRunCampaign_AdvisoryLockRejectsOverlap(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	lockConn, err := db.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = lockConn.Close() }()
	var locked bool
	require.NoError(t, lockConn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, "promo-campaign:camp-lock").Scan(&locked))
	require.True(t, locked)
	defer func() {
		_, _ = lockConn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, "promo-campaign:camp-lock")
	}()

	issuer := redemption.NewIssuer(db, redemption.NewCatalog(), redemption.NewDBAuditSink())
	sender := &fakeGrantSender{}
	var out bytes.Buffer
	err = runCampaign(ctx, db, issuer, sender, defaultOpts("camp-lock", true), &out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already running")
}

func TestRecordDeliveryOutcome_MismatchedCodeID(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	u := seedUser(t, db, "mismatch@example.com", "mismatch", true, false)
	issuer := redemption.NewIssuer(db, redemption.NewCatalog(), redemption.NewDBAuditSink())
	codes, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:    redemption.GrantPremiumSubscription,
		GrantParams:  map[string]any{"plan": redemption.PlanHypersonicMach1, "days": 60},
		Count:        1,
		SingleUse:    true,
		TargetUserID: uuid.NullUUID{UUID: u, Valid: true},
		BatchID:      "camp-mismatch",
		Context:      redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status)
		VALUES ('camp-mismatch', $1, $2, 'minted')`, u, codes[0].ID)
	require.NoError(t, err)

	err = recordDeliveryOutcome(ctx, db, "camp-mismatch", u, uuid.New(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "delivery row mismatch")

	var status string
	require.NoError(t, db.QueryRow(`SELECT status FROM promo_campaign_deliveries WHERE campaign_id = 'camp-mismatch' AND user_id = $1`, u).Scan(&status))
	assert.Equal(t, "minted", status)
}
