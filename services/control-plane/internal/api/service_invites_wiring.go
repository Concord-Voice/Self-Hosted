//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope.
package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
)

// wireServiceInvites creates the service-admission invite service bound to
// serviceID (000281). On SaaS deployments it returns (nil, nil). On self-hosted
// deployments it resolves server_identity.public_service_id from db when
// serviceID is nil (matching buildServiceDescriptorHandler), and returns an
// error instead of terminating the process if no valid identity is available.
func wireServiceInvites(
	db *sql.DB,
	cfg *config.Config,
	serviceID uuid.UUID,
) (*serviceinvites.Service, error) {
	if !config.IsSelfHostedInstance(cfg.InstanceType) {
		return nil, nil
	}
	if serviceID == uuid.Nil && db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		id, err := database.EnsureServerIdentity(ctx, db, "")
		if err != nil {
			return nil, fmt.Errorf("resolve server_identity public_service_id for service invites: %w", err)
		}
		serviceID = id.PublicServiceID
	}
	if serviceID == uuid.Nil {
		return nil, errors.New("self-hosted deployment requires a valid public_service_id for service admission invites")
	}
	return serviceinvites.NewService(db, serviceID), nil
}
