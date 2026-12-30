package main

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/feedbackscreenshots"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/storage"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// newScreenshotWorker builds the feedback screenshot lifecycle service and the
// disk check its legacy-store PUTs pass first. A self-hosted instance ends access
// a fixed time after submission; the hosted service deletes after a copy.
func newScreenshotWorker(db *sql.DB, cfg *config.Config, registry *storage.Registry, log *logger.Logger) (*feedbackscreenshots.Service, *media.DiskWatermark) {
	selfHosted := config.IsSelfHostedInstance(cfg.InstanceType)
	watermark := media.NewDiskWatermark(selfHosted, log)
	watermark.SetStorePath(cfg.StorageDiskPath)
	screenshots := feedbackscreenshots.New(db)
	if selfHosted {
		screenshots.SubmittedLimit = feedbackscreenshots.SelfHostedLimit
		screenshots.Remove = func(ctx context.Context, backend *string, key string) error {
			store, err := registry.ResolveRow(backend)
			if err != nil {
				return err
			}
			if store == nil {
				return errors.New("feedback screenshot backend resolved to no client")
			}
			return store.DeleteObject(ctx, key)
		}
	} else {
		screenshots.Retention = feedbackscreenshots.HostedRetention
		if cfg.GitHubFeedback.Repo != "" {
			screenshots.Copied = feedbackscreenshots.RepositoryCopies(cfg.GitHubFeedback.Repo)
		}
	}
	return screenshots, watermark
}
