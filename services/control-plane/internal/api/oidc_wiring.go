//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope.
package api

import (
	"database/sql"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/cvnetoidc"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/redis/go-redis/v9"
)

// buildCVNetOIDCHandler constructs the SaaS-only CVNet OIDC identity provider
// handler. Self-hosted deployments and disabled configs receive a fail-closed
// handler that returns 404 oidc_issuer_disabled on every route.
func buildCVNetOIDCHandler(
	db *sql.DB,
	redisClient *redis.Client,
	cfg *config.Config,
	log *logger.Logger,
) *cvnetoidc.Handler {
	if config.IsSelfHostedInstance(cfg.InstanceType) || !cfg.CVNetOIDCIssuer.Enabled {
		log.Info("CVNet OIDC issuer disabled by configuration or deployment policy")
		return cvnetoidc.NewHandler(cvnetoidc.HandlerDeps{Enabled: false})
	}
	keyring, err := cvnetoidc.ParseKeyring(
		cfg.CVNetOIDCIssuer.KeyEncryptionKey,
		cfg.CVNetOIDCIssuer.KeyEncryptionKeyVersion,
		cfg.CVNetOIDCIssuer.KeyEncryptionKeysRetired,
	)
	if err != nil {
		log.Fatal("Failed to parse CVNet OIDC key encryption keyring", "error", err)
	}
	store := cvnetoidc.NewStore(db, keyring)
	log.Info("CVNet OIDC issuer enabled", "issuer", cfg.CVNetOIDCIssuer.Issuer)
	return cvnetoidc.NewHandler(cvnetoidc.HandlerDeps{
		Enabled:               true,
		Issuer:                cfg.CVNetOIDCIssuer.Issuer,
		AuthorizationEndpoint: cfg.CVNetOIDCIssuer.AuthorizationEndpoint,
		PairwiseSecret:        cfg.CVNetOIDCIssuer.PairwiseSecret,
		Store:                 store,
		DB:                    db,
		Redis:                 redisClient,
		Log:                   log,
	})
}
