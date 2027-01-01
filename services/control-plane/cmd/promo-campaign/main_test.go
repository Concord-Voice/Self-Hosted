package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"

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
