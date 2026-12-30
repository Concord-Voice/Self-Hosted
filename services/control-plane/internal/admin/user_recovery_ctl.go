package admin

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const (
	verbIssueUserRecovery = "issue-user-recovery"
	eventUserRecoveryCLI  = "user.recovery_token.issued"
)

// runIssueUserRecoveryCLI mints a single-use, credential-epoch-bound local
// recovery token for an end-user account on self-hosted deployments.
// The plaintext token is written exclusively to deps.stdout and never logged
// or persisted in admin_audit_log.
func runIssueUserRecoveryCLI(ctx context.Context, deps adminCtlDeps, args []string) error {
	if !config.IsSelfHostedInstance(deps.instanceType) {
		return errors.New("issue-user-recovery is only available on self-hosted deployments")
	}
	if deps.db == nil {
		return errors.New("database is required")
	}

	fs := flag.NewFlagSet(verbIssueUserRecovery, flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	username := fs.String("username", "", "Target end-user username")
	ttl := fs.Duration("ttl", auth.DefaultLocalRecoveryTokenTTL, "Token TTL (max 1h)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	trimmedUser := strings.TrimSpace(*username)
	if trimmedUser == "" {
		return errors.New("--username is required")
	}

	issued, err := auth.IssueLocalRecoveryToken(ctx, deps.db, trimmedUser, "cli", *ttl)
	if err != nil {
		return err
	}

	if deps.audit != nil {
		if err := deps.audit.Write(ctx, AuditEvent{
			Actor:     "cli",
			EventType: eventUserRecoveryCLI,
			Result:    AuditSuccess,
			SourceRef: "host-shell",
			Detail: map[string]any{
				"user_id":    issued.UserID,
				"username":   issued.Username,
				"expires_at": issued.ExpiresAt.UTC().Format(time.RFC3339),
			},
		}); err != nil {
			outf(deps.stderr, "admin issue-user-recovery: audit write failed: %v\n", err)
			return fmt.Errorf("record audit event: %w", err)
		}
	}

	outf(deps.stdout, "recovery_token=%s\nusername=%s\nexpires_at=%s\n",
		issued.Token, issued.Username, issued.ExpiresAt.UTC().Format(time.RFC3339))
	return nil
}
