package accountrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

func openIntegrationDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration tests")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
	})
	if err := db.PingContext(context.Background()); err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}

	var hasTable bool
	if err := db.QueryRowContext(context.Background(),
		`SELECT to_regclass('public.account_recovery_states') IS NOT NULL`,
	).Scan(&hasTable); err != nil {
		t.Fatalf("check schema: %v", err)
	}
	if !hasTable {
		t.Skip("account_recovery_states migration not applied; skipping integration tests")
	}
	return db
}

func TestIntegrationRecoveryLifecycle(t *testing.T) {
	db := openIntegrationDB(t)
	ctx := context.Background()

	userID := uuid.NewString()
	familyID := uuid.NewString()
	emailAddr := "ar-" + userID + "@example.com"

	_, err := db.ExecContext(ctx, `
		INSERT INTO users (id, email, username, password_hash)
		VALUES ($1, $2, $3, '$argon2id$v=19$m=65536,t=3,p=4$test$test')`,
		userID, emailAddr, "u"+userID[:8],
	)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, userID)
	})

	// Open recovery window.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	res, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:      userID,
		TriggerKind: TriggerEmailChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if res.SnapshotID == "" || len(res.NoticeRecipients) != 1 || res.NoticeRecipients[0] != emailAddr {
		t.Fatalf("unexpected OpenWindowResult: %+v", res)
	}

	// Challenge lifecycle.
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin challenge tx: %v", err)
	}
	ch, err := CreateChallengeTx(ctx, tx, CreateChallengeInput{
		UserID:                  userID,
		ActionKind:              ActionEmailChangeSecondary,
		LoginFamilyID:           familyID,
		AllowedSecondaryMethods: []string{"backup_email"},
		TTL:                     5 * time.Minute,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreateChallengeTx: %v", err)
	}
	codeHash := sha256.Sum256([]byte("123456"))
	if err := RecordChallengeCodeTx(ctx, tx, ch.ID, userID, codeHash[:], "backup_email", ""); err != nil {
		_ = tx.Rollback()
		t.Fatalf("RecordChallengeCodeTx: %v", err)
	}
	wrongHash := sha256.Sum256([]byte("000000"))
	if err := VerifyAndConsumeChallengeTx(ctx, tx, ch.ID, userID, ActionEmailChangeSecondary, wrongHash[:]); !errors.Is(err, ErrChallengeInvalidCode) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeInvalidCode, got %v", err)
	}
	if err := VerifyAndConsumeChallengeTx(ctx, tx, ch.ID, userID, ActionEmailChangeSecondary, codeHash[:]); err != nil {
		_ = tx.Rollback()
		t.Fatalf("VerifyAndConsumeChallengeTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit challenge tx: %v", err)
	}

	// SSO reauth proof mint + spend.
	token, err := MintSSOReauthProof(ctx, db, MintSSOReauthInput{
		UserID:          userID,
		Provider:        "google",
		Purpose:         SSOReauthPurposeEmailChange,
		CredentialEpoch: "",
		LoginFamilyID:   familyID,
	})
	if err != nil {
		t.Fatalf("MintSSOReauthProof: %v", err)
	}

	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin spend tx: %v", err)
	}
	provider, ok, err := SpendSSOReauthProofTx(ctx, tx, SpendSSOReauthInput{
		Token:           token,
		UserID:          userID,
		Purpose:         SSOReauthPurposeEmailChange,
		CredentialEpoch: "",
		LoginFamilyID:   familyID,
	})
	if err != nil || !ok || provider != "google" {
		_ = tx.Rollback()
		t.Fatalf("SpendSSOReauthProofTx = (%q, %v, %v)", provider, ok, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit spend tx: %v", err)
	}

	// Sweep should succeed cleanly.
	if err := SweepExpired(ctx, db); err != nil {
		t.Fatalf("SweepExpired: %v", err)
	}
}
