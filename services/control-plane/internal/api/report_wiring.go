package api // revive:disable-line:var-naming

import (
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/reportcontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

// buildReportHandler returns the active content-reporting handler only on
// non-self-hosted deployments that explicitly inject an enabled handler (#933).
// Standalone self-hosted deployments unconditionally mount the fail-closed
// disabled handler.
func buildReportHandler(cfg *config.Config, dependencies RouterDependencies) reportcontract.Handler {
	if config.IsSelfHostedInstance(cfg.InstanceType) ||
		dependencies.ReportHandler == nil ||
		!dependencies.ReportHandler.Enabled() {
		return reportcontract.NewDisabledHandler()
	}
	return dependencies.ReportHandler
}
