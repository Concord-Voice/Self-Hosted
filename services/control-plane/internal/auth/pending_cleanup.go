package auth

import (
	"context"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const pendingCleanupLog = "pending cleanup: "

func sweepPendingAndInvites(ctx context.Context, repo *PendingRepo, log *logger.Logger, phase string) {
	if n, err := repo.DeleteExpired(ctx); err != nil {
		log.Warn(pendingCleanupLog+phase+" sweep failed", "error", err)
	} else if n > 0 {
		log.Info(pendingCleanupLog+phase+" sweep", "deleted", n)
	}
	if err := repo.DeleteExpiredTickets(ctx); err != nil {
		log.Warn(pendingCleanupLog+phase+" upgrade ticket sweep failed", "error", err)
	}
	if repo.serviceInvites != nil {
		if n, err := repo.serviceInvites.SweepExpiredReservations(ctx); err != nil {
			log.Warn("service invite cleanup: "+phase+" sweep failed", "error", err)
		} else if n > 0 {
			log.Info("service invite cleanup: released expired reservations", "released", n)
		}
	}
}

// StartPendingCleanupWorker runs a goroutine that periodically deletes
// expired pending_registrations rows and old upgrade tickets, and releases
// expired service-invite reservations (Self-Hosted#115). Stops cleanly when
// ctx is cancelled.
func StartPendingCleanupWorker(
	ctx context.Context,
	repo *PendingRepo,
	log *logger.Logger,
	interval time.Duration,
) {
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		sweepPendingAndInvites(ctx, repo, log, "initial")
		for {
			select {
			case <-ctx.Done():
				log.Info("pending cleanup worker stopped")
				return
			case <-ticker.C:
				sweepPendingAndInvites(ctx, repo, log, "periodic")
			}
		}
	}()
}
