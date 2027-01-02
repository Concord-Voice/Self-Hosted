// Command promo-campaign mints single-use, account-bound promotional
// redemption codes for active verified accounts and delivers them by email via
// the control plane's SMTP service.
//
// Authorization model: like cmd/issue-codes, this operator-on-the-box CLI
// requires DATABASE_URL and SMTP configuration. It defaults to dry-run mode
// (--execute=false). Plaintext codes are held in memory only during delivery
// and are never persisted or logged.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/joho/godotenv/autoload" // dotenv autoload for DATABASE_URL/SMTP
	_ "github.com/lib/pq"                 // postgres driver

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/redemption"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type campaignOptions struct {
	CampaignID string
	BatchID    string
	Plan       string
	Days       int
	Prefix     string
	Expires    string
	Subject    string
	Headline   string
	Message    string
	RatePerSec float64
	Limit      int
	OnlyUserID string
	Execute    bool
}

type campaignSummary struct {
	Eligible    int
	AlreadySent int
	Pending     int
	Sent        int
	Failed      int
	Skipped     int
}

type recipient struct {
	id       uuid.UUID
	email    string
	username string
}

type campaignIssuer interface {
	IssueTx(ctx context.Context, tx *sql.Tx, spec redemption.IssueSpec) ([]redemption.IssuedCode, error)
}

type grantSender interface {
	SendPromotionalGrant(to string, p email.PromotionalGrantParams) error
}

func main() {
	fs := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	opts := parseFlags(fs, os.Args[1:])

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("failed to load configuration: %v", err)
	}
	db, err := sql.Open("postgres", cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.Ping(); err != nil {
		log.Fatalf("failed to ping database: %v", err)
	}

	appLog := logger.New(cfg.Environment)
	issuer := redemption.NewIssuer(db, redemption.NewCatalog(), redemption.NewDBAuditSink())
	sender := email.NewService(cfg, appLog)

	ctx := context.Background()
	if err := runCampaign(ctx, db, issuer, sender, opts, os.Stdout); err != nil {
		log.Fatalf("%v", err)
	}
}

func parseFlags(fs *flag.FlagSet, args []string) campaignOptions {
	var (
		campaignID = fs.String("campaign-id", "", "Required campaign identifier (≤64 chars)")
		batchID    = fs.String("batch-id", "", "Optional batch label (defaults to --campaign-id; ≤64 chars)")
		plan       = fs.String("plan", redemption.PlanHypersonicMach1, "Premium plan key to grant")
		days       = fs.Int("days", 60, "Exact number of days to grant (1..36500)")
		prefix     = fs.String("prefix", "V1", "Non-secret code prefix (≤16 chars)")
		expires    = fs.String("expires", "2027-04-01T00:00:00Z", "Redemption deadline in RFC3339 format")
		subject    = fs.String("subject", "Thank you for supporting Concord Voice v1.0 — 60 days of Hypersonic on us", "Email subject")
		headline   = fs.String("headline", "Thank you for being here for v1.0", "Email headline")
		message    = fs.String("message", "To celebrate the new year and our v1.0 release, we want to thank you for your support with 60 days of Hypersonic (Mach 1) on us — no credit card required.", "Email body message")
		ratePerSec = fs.Float64("rate-per-sec", 5, "Maximum emails sent per second (>0)")
		limit      = fs.Int("limit", 0, "Optional maximum number of recipients to process (0 = unlimited)")
		onlyUserID = fs.String("only-user-id", "", "Optional user UUID for single-account smoke testing")
		execute    = fs.Bool("execute", false, "Actually mint codes and send emails (default is dry-run)")
	)
	_ = fs.Parse(args)
	return campaignOptions{
		CampaignID: *campaignID,
		BatchID:    *batchID,
		Plan:       *plan,
		Days:       *days,
		Prefix:     *prefix,
		Expires:    *expires,
		Subject:    *subject,
		Headline:   *headline,
		Message:    *message,
		RatePerSec: *ratePerSec,
		Limit:      *limit,
		OnlyUserID: *onlyUserID,
		Execute:    *execute,
	}
}

func validateOptions(opts campaignOptions) (batchID string, expiresAt time.Time, onlyUser uuid.NullUUID, err error) {
	if opts.CampaignID == "" || len(opts.CampaignID) > 64 {
		return "", time.Time{}, uuid.NullUUID{}, errors.New("--campaign-id is required and must be ≤64 chars")
	}
	batchID = opts.BatchID
	if batchID == "" {
		batchID = opts.CampaignID
	}
	if len(batchID) > 64 {
		return "", time.Time{}, uuid.NullUUID{}, errors.New("--batch-id must be ≤64 chars")
	}
	if opts.Days < 1 || opts.Days > 36500 {
		return "", time.Time{}, uuid.NullUUID{}, errors.New("--days must be between 1 and 36500")
	}
	if len(opts.Prefix) > 16 {
		return "", time.Time{}, uuid.NullUUID{}, errors.New("--prefix must be ≤16 chars")
	}
	if opts.RatePerSec <= 0 {
		return "", time.Time{}, uuid.NullUUID{}, errors.New("--rate-per-sec must be > 0")
	}
	expiresAt, err = time.Parse(time.RFC3339, opts.Expires)
	if err != nil {
		return "", time.Time{}, uuid.NullUUID{}, fmt.Errorf("invalid --expires %q (want RFC3339): %w", opts.Expires, err)
	}
	if !expiresAt.After(time.Now()) {
		return "", time.Time{}, uuid.NullUUID{}, fmt.Errorf("--expires %q must be in the future", opts.Expires)
	}
	if opts.OnlyUserID != "" {
		id, parseErr := uuid.Parse(opts.OnlyUserID)
		if parseErr != nil {
			return "", time.Time{}, uuid.NullUUID{}, fmt.Errorf("invalid --only-user-id %q: %w", opts.OnlyUserID, parseErr)
		}
		onlyUser = uuid.NullUUID{UUID: id, Valid: true}
	}
	return batchID, expiresAt, onlyUser, nil
}

func classifySendError(err error) string {
	if errors.Is(err, email.ErrDeliveryNotConfigured) {
		return "delivery_not_configured"
	}
	return "smtp_send_failed"
}

func planDisplayLabel(plan string) string {
	switch plan {
	case redemption.PlanHypersonicMach1:
		return "Hypersonic (Mach 1)"
	case redemption.PlanWing:
		return "Wing"
	case redemption.PlanSupersonic:
		return "Supersonic"
	default:
		return plan
	}
}

func durationLabel(days int) string {
	if days == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", days)
}

func countCampaignState(ctx context.Context, db *sql.DB, campaignID string, onlyUser uuid.NullUUID) (eligible, alreadySent int, err error) {
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		  FROM users u
		 WHERE u.disabled = FALSE
		   AND u.email_verified = TRUE
		   AND ($1::uuid IS NULL OR u.id = $1)`, onlyUser).Scan(&eligible); err != nil {
		return 0, 0, fmt.Errorf("count eligible users: %w", err)
	}
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		  FROM promo_campaign_deliveries d
		  JOIN users u ON u.id = d.user_id
		 WHERE d.campaign_id = $1
		   AND d.status = 'sent'
		   AND u.disabled = FALSE
		   AND u.email_verified = TRUE
		   AND ($2::uuid IS NULL OR u.id = $2)`, campaignID, onlyUser).Scan(&alreadySent); err != nil {
		return 0, 0, fmt.Errorf("count already-sent users: %w", err)
	}
	return eligible, alreadySent, nil
}

func listPendingRecipients(ctx context.Context, db *sql.DB, campaignID string, onlyUser uuid.NullUUID, limit int) ([]recipient, error) {
	query := `
		SELECT u.id, u.email, u.username
		  FROM users u
		 WHERE u.disabled = FALSE
		   AND u.email_verified = TRUE
		   AND NOT EXISTS (
		       SELECT 1 FROM promo_campaign_deliveries d
		        WHERE d.campaign_id = $1
		          AND d.user_id = u.id
		          AND d.status = 'sent'
		   )
		   AND ($2::uuid IS NULL OR u.id = $2)
		 ORDER BY u.created_at ASC, u.id ASC`
	args := []any{campaignID, onlyUser}
	if limit > 0 {
		query += ` LIMIT $3`
		args = append(args, limit)
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list pending recipients: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []recipient
	for rows.Next() {
		var r recipient
		if err := rows.Scan(&r.id, &r.email, &r.username); err != nil {
			return nil, fmt.Errorf("scan pending recipient: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// prepareDeliveryTx locks the user first (canonical users-first order matching
// Engine.lockUser), checks the user's delivery row, revokes any unredeemed
// prior code from an aborted attempt (or marks 'sent' and skips if the prior
// code was already redeemed), mints one fresh account-bound code, and upserts
// the delivery row as 'minted'. Returns skip=true when no email should be sent.
func prepareDeliveryTx(ctx context.Context, db *sql.DB, issuer campaignIssuer, opts campaignOptions, batchID string, expiresAt time.Time, userID uuid.UUID) (codeID uuid.UUID, plaintext string, skip bool, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, "", false, fmt.Errorf("begin mint tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
		return uuid.Nil, "", false, fmt.Errorf("lock user: %w", err)
	}

	var (
		prevStatus string
		prevCodeID uuid.UUID
		hasPrev    bool
	)
	scanErr := tx.QueryRowContext(ctx, `
		SELECT status, code_id
		  FROM promo_campaign_deliveries
		 WHERE campaign_id = $1 AND user_id = $2
		 FOR UPDATE`, opts.CampaignID, userID).Scan(&prevStatus, &prevCodeID)
	switch {
	case errors.Is(scanErr, sql.ErrNoRows):
		hasPrev = false
	case scanErr != nil:
		return uuid.Nil, "", false, fmt.Errorf("read delivery row: %w", scanErr)
	default:
		hasPrev = true
	}

	if hasPrev && prevStatus == "sent" {
		return uuid.Nil, "", true, nil
	}
	if hasPrev {
		var redemptionCount int
		if err := tx.QueryRowContext(ctx, `
			SELECT redemption_count
			  FROM redemption_codes
			 WHERE id = $1
			 FOR UPDATE`, prevCodeID).Scan(&redemptionCount); err != nil {
			return uuid.Nil, "", false, fmt.Errorf("read prior code: %w", err)
		}
		if redemptionCount > 0 {
			if _, err := tx.ExecContext(ctx, `
				UPDATE promo_campaign_deliveries
				   SET status = 'sent',
				       sent_at = COALESCE(sent_at, NOW()),
				       last_error_class = NULL,
				       updated_at = NOW()
				 WHERE campaign_id = $1 AND user_id = $2`,
				opts.CampaignID, userID); err != nil {
				return uuid.Nil, "", false, fmt.Errorf("mark redeemed delivery sent: %w", err)
			}
			if err := tx.Commit(); err != nil {
				return uuid.Nil, "", false, fmt.Errorf("commit redeemed delivery skip: %w", err)
			}
			return uuid.Nil, "", true, nil
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE redemption_codes
			   SET revoked_at = NOW()
			 WHERE id = $1 AND revoked_at IS NULL`, prevCodeID); err != nil {
			return uuid.Nil, "", false, fmt.Errorf("revoke unredeemed prior code: %w", err)
		}
	}

	codes, err := issuer.IssueTx(ctx, tx, redemption.IssueSpec{
		GrantKind:    redemption.GrantPremiumSubscription,
		GrantParams:  map[string]any{"plan": opts.Plan, "days": opts.Days},
		Count:        1,
		Prefix:       opts.Prefix,
		SingleUse:    true,
		ExpiresAt:    &expiresAt,
		BatchID:      batchID,
		TargetUserID: uuid.NullUUID{UUID: userID, Valid: true},
		Context:      redemption.IssuerContextCLI,
	})
	if err != nil {
		return uuid.Nil, "", false, fmt.Errorf("mint code: %w", err)
	}
	if len(codes) != 1 {
		return uuid.Nil, "", false, errors.New("mint code returned unexpected count")
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status, updated_at)
		VALUES ($1, $2, $3, 'minted', NOW())
		ON CONFLICT (campaign_id, user_id) DO UPDATE SET
			code_id = EXCLUDED.code_id,
			status = 'minted',
			updated_at = NOW()`,
		opts.CampaignID, userID, codes[0].ID); err != nil {
		return uuid.Nil, "", false, fmt.Errorf("upsert minted delivery: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return uuid.Nil, "", false, fmt.Errorf("commit mint tx: %w", err)
	}
	return codes[0].ID, codes[0].Plaintext, false, nil
}

func recordDeliveryOutcome(ctx context.Context, db *sql.DB, campaignID string, userID, codeID uuid.UUID, sendErr error) error {
	var (
		res sql.Result
		err error
	)
	if sendErr == nil {
		res, err = db.ExecContext(ctx, `
			UPDATE promo_campaign_deliveries
			   SET status = 'sent',
			       sent_at = NOW(),
			       attempts = attempts + 1,
			       last_error_class = NULL,
			       updated_at = NOW()
			 WHERE campaign_id = $1 AND user_id = $2 AND code_id = $3`, campaignID, userID, codeID)
	} else {
		errClass := classifySendError(sendErr)
		res, err = db.ExecContext(ctx, `
			UPDATE promo_campaign_deliveries
			   SET status = 'failed',
			       attempts = attempts + 1,
			       last_error_class = $4,
			       updated_at = NOW()
			 WHERE campaign_id = $1 AND user_id = $2 AND code_id = $3`, campaignID, userID, codeID, errClass)
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("delivery row mismatch for code_id=%s", codeID.String())
	}
	return nil
}

type deliveryBatch struct {
	issuer       campaignIssuer
	sender       grantSender
	opts         campaignOptions
	batchID      string
	expiresAt    time.Time
	planLabel    string
	durLabel     string
	expiresLabel string
}

func acquireCampaignLock(ctx context.Context, db *sql.DB, campaignID string) (ping func(context.Context) error, unlock func(), err error) {
	lockConn, err := db.Conn(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("acquire lock connection: %w", err)
	}
	lockKey := "promo-campaign:" + campaignID
	var locked bool
	if err := lockConn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, lockKey).Scan(&locked); err != nil {
		_ = lockConn.Close()
		return nil, nil, fmt.Errorf("acquire campaign lock: %w", err)
	}
	if !locked {
		_ = lockConn.Close()
		return nil, nil, fmt.Errorf("campaign %q is already running", campaignID)
	}
	return lockConn.PingContext, func() {
		_, _ = lockConn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, lockKey)
		_ = lockConn.Close()
	}, nil
}

func waitRateLimit(ctx context.Context, lastSend time.Time, interval time.Duration) error {
	if lastSend.IsZero() {
		return nil
	}
	wait := interval - time.Since(lastSend)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type deliveryOutcome struct {
	sent     int
	failed   int
	skipped  int
	abortErr error
}

func deliverRecipient(ctx context.Context, db *sql.DB, b deliveryBatch, r recipient, out io.Writer) deliveryOutcome {
	codeID, plaintext, skip, prepErr := prepareDeliveryTx(ctx, db, b.issuer, b.opts, b.batchID, b.expiresAt, r.id)
	if prepErr != nil {
		_, _ = fmt.Fprintf(out, "warning: delivery preparation failed for user_id=%s\n", r.id.String())
		return deliveryOutcome{failed: 1}
	}
	if skip {
		return deliveryOutcome{skipped: 1}
	}

	name := strings.TrimSpace(r.username)
	if name == "" {
		name = "there"
	}
	sendErr := b.sender.SendPromotionalGrant(r.email, email.PromotionalGrantParams{
		Subject:       b.opts.Subject,
		Username:      name,
		Headline:      b.opts.Headline,
		Message:       b.opts.Message,
		PlanLabel:     b.planLabel,
		DurationLabel: b.durLabel,
		ExpiresLabel:  b.expiresLabel,
		Code:          plaintext,
	})
	if recErr := recordDeliveryOutcome(ctx, db, b.opts.CampaignID, r.id, codeID, sendErr); recErr != nil {
		_, _ = fmt.Fprintf(out, "warning: recording delivery outcome failed for user_id=%s email_sent=%t: %v\n", r.id.String(), sendErr == nil, recErr)
		return deliveryOutcome{abortErr: fmt.Errorf("record delivery outcome for user_id=%s (email_sent=%t): %w", r.id.String(), sendErr == nil, recErr)}
	}
	if sendErr != nil {
		return deliveryOutcome{failed: 1}
	}
	return deliveryOutcome{sent: 1}
}

func runCampaign(ctx context.Context, db *sql.DB, issuer campaignIssuer, sender grantSender, opts campaignOptions, out io.Writer) error {
	batchID, expiresAt, onlyUser, err := validateOptions(opts)
	if err != nil {
		return err
	}
	eligible, alreadySent, err := countCampaignState(ctx, db, opts.CampaignID, onlyUser)
	if err != nil {
		return err
	}
	summary := campaignSummary{
		Eligible:    eligible,
		AlreadySent: alreadySent,
		Pending:     eligible - alreadySent,
	}
	if !opts.Execute {
		_, _ = fmt.Fprintf(out, "dry_run=true eligible=%d already_sent=%d pending=%d\n",
			summary.Eligible, summary.AlreadySent, summary.Pending)
		return nil
	}

	pingLock, unlock, err := acquireCampaignLock(ctx, db, opts.CampaignID)
	if err != nil {
		return err
	}
	defer unlock()

	pending, err := listPendingRecipients(ctx, db, opts.CampaignID, onlyUser, opts.Limit)
	if err != nil {
		return err
	}
	interval := time.Duration(float64(time.Second) / opts.RatePerSec)
	if interval <= 0 {
		interval = time.Millisecond
	}
	batch := deliveryBatch{
		issuer:       issuer,
		sender:       sender,
		opts:         opts,
		batchID:      batchID,
		expiresAt:    expiresAt,
		planLabel:    planDisplayLabel(opts.Plan),
		durLabel:     durationLabel(opts.Days),
		expiresLabel: expiresAt.UTC().Format("January 2, 2006"),
	}

	var lastSend time.Time
	for _, r := range pending {
		if err := waitRateLimit(ctx, lastSend, interval); err != nil {
			return err
		}
		if err := pingLock(ctx); err != nil {
			return fmt.Errorf("campaign lock connection lost: %w", err)
		}
		res := deliverRecipient(ctx, db, batch, r, out)
		if res.abortErr != nil {
			return res.abortErr
		}
		if res.sent > 0 || res.failed > 0 {
			lastSend = time.Now()
		}
		summary.Sent += res.sent
		summary.Failed += res.failed
		summary.Skipped += res.skipped
	}

	_, _ = fmt.Fprintf(out, "eligible=%d sent=%d failed=%d skipped=%d\n",
		summary.Eligible, summary.Sent, summary.Failed, summary.Skipped)
	return nil
}
