//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope.
package api

import (
	"database/sql"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
)

// wireServiceInvites creates the service-admission invite service bound to
// serviceID (000281). On SaaS deployments it returns nil. On self-hosted
// deployments a missing/nil serviceID is fatal.
func wireServiceInvites(
	db *sql.DB,
	cfg *config.Config,
	serviceID uuid.UUID,
	log *logger.Logger,
) *serviceinvites.Service {
	if !config.IsSelfHostedInstance(cfg.InstanceType) {
		return nil
	}
	if serviceID == uuid.Nil {
		log.Fatal("self-hosted deployment requires a valid public_service_id for service admission invites")
	}
	return serviceinvites.NewService(db, serviceID)
}
