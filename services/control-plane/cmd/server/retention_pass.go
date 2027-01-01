package main

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/startup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/channels"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/invites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/members"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/opsmetrics"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/sessions"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voicecommand"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// retentionPassBudget limits each sweep and each count. It comes from the job's
// context and not from runCleanup's 30 s, so neither a backlog nor a slow count
// can take time from another task. What is left waits for the next hour.
const retentionPassBudget = 5 * time.Second

// retentionPassSlack covers data that reaches its limit between the sweep and
// the count. The next hour takes it.
const retentionPassSlack = time.Minute

// retentionPass removes data that has reached its limit, then counts what is
// still past it. The sweeps skip rows that a request holds, so only the count
// can tell that nothing is left.
type retentionPass struct {
	name    string
	sweep   func(context.Context, *sql.DB) (int64, error)
	overdue func(context.Context, *sql.DB) (count int64, oldest time.Duration, err error)
	// lastSuccess is the Unix time of the last pass in this process that left
	// nothing overdue beyond the slack. Zero means none yet.
	lastSuccess atomic.Int64
}

var retentionPasses = []*retentionPass{
	{name: "revoked session signals", sweep: sessions.SweepRevokedSignals, overdue: sessions.OverdueRevokedSignals},
	{name: "replaced identity details", sweep: users.SweepReplacedDetails, overdue: users.OverdueReplacedDetails},
	{name: "retired images", sweep: media.SweepRetiredImages, overdue: media.OverdueRetiredImages},
	{name: "audit records", sweep: admin.SweepExpiredAudit, overdue: admin.OverdueAudit},
	{name: "retired voice commands", sweep: voicecommand.SweepRetired, overdue: voicecommand.OverdueCommands},
	{name: "spent recovery proofs", sweep: auth.SweepSpentProofs, overdue: auth.OverdueProofs},
	{name: "key requests of departed members", sweep: channels.SweepDepartedKeyRequests, overdue: channels.OverdueDepartedKeyRequests},
	{name: "account recovery reports", sweep: accountrecovery.SweepExpiredIOCs, overdue: accountrecovery.OverdueIOCs},
	{name: "answered authority requests", sweep: startup.SweepAnswered, overdue: startup.OverdueRequests},
	{name: "ended invites and transfers", sweep: invites.SweepEnded, overdue: invites.OverdueEnded},
	{name: "passed member timeouts", sweep: members.SweepLapsedTimeouts, overdue: members.OverdueTimeouts},
	{name: "operations metrics", sweep: opsmetrics.SweepExpired, overdue: opsmetrics.OverdueMetrics},
	{name: "offline presence markers", sweep: presence.SweepOfflineFences, overdue: presence.OverdueOfflineFences},
	// Other workers remove these. The pass only reports.
	{name: "ended phone records", sweep: noSweep, overdue: mfa.OverduePhoneMFA},
	{name: "expired activity history", sweep: noSweep, overdue: presence.OverdueHistory},
	{name: "pending ownership transfers", sweep: noSweep, overdue: invites.OverdueTransfers},
	{name: "pending presence clears", sweep: noSweep, overdue: presence.OverdueClears},
}

func noSweep(context.Context, *sql.DB) (int64, error) { return 0, nil }

// run logs counts, ages and times only, never an identifier.
func (p *retentionPass) run(ctx context.Context, db *sql.DB, log *logger.Logger) {
	sweepCtx, cancel := context.WithTimeout(ctx, retentionPassBudget)
	changed, sweepErr := p.sweep(sweepCtx, db)
	cancel()
	countCtx, cancel := context.WithTimeout(ctx, retentionPassBudget)
	overdue, oldest, countErr := p.overdue(countCtx, db)
	cancel()
	if err := errors.Join(sweepErr, countErr); err != nil || (overdue > 0 && oldest >= retentionPassSlack) {
		log.Error("Cleanup: data is past its limit or unchecked", "task", p.name, "error", err, logKeyCount, changed,
			"overdue", overdue, "oldest_overdue_seconds", int64(oldest.Seconds()), "last_success_unix", p.lastSuccess.Load())
		return
	}
	p.lastSuccess.Store(time.Now().Unix())
	if changed > 0 {
		log.Info("Cleanup: removed data at its limit", "task", p.name, logKeyCount, changed)
	}
}
