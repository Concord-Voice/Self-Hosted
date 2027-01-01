package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/cvnetoidc"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
)

const (
	verbOIDCClient = "oidc-client"
	verbOIDCKey    = "oidc-key"

	flagDisplayName         = "display-name"
	flagServiceOrigin       = "service-origin"
	flagRedirectPolicy      = "redirect-policy"
	flagRedirectURI         = "redirect-uri"
	flagAllowEmailClaim     = "allow-email-claim"
	flagClientID            = "client-id"
	usageActorAuditLog      = "Operator actor label for audit log"
	usageRegisteredClientID = "Registered client_id"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runOIDCClientCLI(ctx context.Context, deps adminCtlDeps, args []string) error {
	if deps.oidcStore == nil {
		return fmt.Errorf("cvnet oidc store unavailable (requires saas instance type)")
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: control-plane admin oidc-client <register|list|show|update|suspend|activate|revoke> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "register":
		return runOIDCClientRegister(ctx, deps, rest)
	case "list":
		return runOIDCClientList(ctx, deps)
	case "show":
		return runOIDCClientShow(ctx, deps, rest)
	case "update":
		return runOIDCClientUpdate(ctx, deps, rest)
	case "suspend":
		return runOIDCClientSetStatus(ctx, deps, rest, cvnetoidc.ClientStatusSuspended)
	case "activate":
		return runOIDCClientSetStatus(ctx, deps, rest, cvnetoidc.ClientStatusActive)
	case "revoke":
		return runOIDCClientSetStatus(ctx, deps, rest, cvnetoidc.ClientStatusRevoked)
	default:
		return fmt.Errorf("unknown oidc-client subcommand %q", sub)
	}
}

func runOIDCClientRegister(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("oidc-client register", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	serviceIDRaw := fs.String("public-service-id", "", "UUID public_service_id of the relying service")
	displayName := fs.String(flagDisplayName, "", "Human-readable service display name")
	serviceOrigin := fs.String(flagServiceOrigin, "", "Service origin URL metadata (never dialed by CVNet)")
	redirectPolicy := fs.String(flagRedirectPolicy, cvnetoidc.RedirectPolicyLoopbackOnly, "loopback_only or explicit")
	var redirectURIs multiStringFlag
	fs.Var(&redirectURIs, flagRedirectURI, "Exact allowed redirect URI (repeatable; explicit policy only)")
	allowEmail := fs.Bool(flagAllowEmailClaim, false, "Allow email claim when requested and verified")
	actor := fs.String("actor", "cli", usageActorAuditLog)
	if err := fs.Parse(args); err != nil {
		return err
	}
	serviceID, err := uuid.Parse(strings.TrimSpace(*serviceIDRaw))
	if err != nil || serviceID == uuid.Nil {
		return fmt.Errorf("valid --public-service-id uuid is required")
	}
	client, err := deps.oidcStore.RegisterClient(ctx, cvnetoidc.RegisterClientInput{
		PublicServiceID:     serviceID,
		DisplayName:         *displayName,
		ServiceOrigin:       *serviceOrigin,
		RedirectPolicy:      *redirectPolicy,
		AllowedRedirectURIs: redirectURIs,
		AllowEmailClaim:     *allowEmail,
		CreatedBy:           *actor,
	})
	if err != nil {
		return err
	}
	writeOIDCAudit(ctx, deps, *actor, "cvnet_oidc.client_registered", map[string]any{
		"client_id":         client.ClientID,
		"public_service_id": client.PublicServiceID.String(),
		"redirect_policy":   client.RedirectPolicy,
		"allow_email_claim": client.AllowEmailClaim,
	})
	return writeOIDCJSON(deps.stdout, formatOIDCClient(client))
}

func runOIDCClientList(ctx context.Context, deps adminCtlDeps) error {
	clients, err := deps.oidcStore.ListClients(ctx)
	if err != nil {
		return err
	}
	out := make([]map[string]any, 0, len(clients))
	for i := range clients {
		out = append(out, formatOIDCClient(&clients[i]))
	}
	return writeOIDCJSON(deps.stdout, map[string]any{"clients": out})
}

func runOIDCClientShow(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("oidc-client show", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	clientID := fs.String(flagClientID, "", usageRegisteredClientID)
	if err := fs.Parse(args); err != nil {
		return err
	}
	client, err := deps.oidcStore.GetClientByClientID(ctx, *clientID)
	if err != nil {
		return err
	}
	return writeOIDCJSON(deps.stdout, formatOIDCClient(client))
}

func runOIDCClientUpdate(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("oidc-client update", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	clientID := fs.String(flagClientID, "", usageRegisteredClientID)
	displayName := fs.String(flagDisplayName, "", "Updated display name")
	serviceOrigin := fs.String(flagServiceOrigin, "", "Updated service origin metadata")
	redirectPolicy := fs.String(flagRedirectPolicy, "", "Updated redirect policy")
	var redirectURIs multiStringFlag
	fs.Var(&redirectURIs, flagRedirectURI, "Replacement exact redirect URI (repeatable)")
	allowEmail := fs.String(flagAllowEmailClaim, "", "true or false")
	actor := fs.String("actor", "cli", usageActorAuditLog)
	if err := fs.Parse(args); err != nil {
		return err
	}
	in := cvnetoidc.UpdateClientInput{ClientID: *clientID}
	var parseErr error
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case flagDisplayName:
			v := *displayName
			in.DisplayName = &v
		case flagServiceOrigin:
			v := *serviceOrigin
			in.ServiceOrigin = &v
		case flagRedirectPolicy:
			v := *redirectPolicy
			in.RedirectPolicy = &v
		case flagRedirectURI:
			in.ReplaceRedirects = true
			in.AllowedRedirectURIs = redirectURIs
		case flagAllowEmailClaim:
			v, err := strconv.ParseBool(strings.TrimSpace(*allowEmail))
			if err != nil {
				parseErr = fmt.Errorf("invalid --allow-email-claim value %q (want true or false)", *allowEmail)
				return
			}
			in.AllowEmailClaim = &v
		}
	})
	if parseErr != nil {
		return parseErr
	}
	updated, err := deps.oidcStore.UpdateClient(ctx, in)
	if err != nil {
		return err
	}
	writeOIDCAudit(ctx, deps, *actor, "cvnet_oidc.client_updated", map[string]any{
		"client_id": updated.ClientID,
		"status":    updated.Status,
	})
	return writeOIDCJSON(deps.stdout, formatOIDCClient(updated))
}

func runOIDCClientSetStatus(ctx context.Context, deps adminCtlDeps, args []string, status string) error {
	fs := flag.NewFlagSet("oidc-client "+status, flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	clientID := fs.String(flagClientID, "", usageRegisteredClientID)
	reason := fs.String("reason", "", "Optional reason for status transition")
	actor := fs.String("actor", "cli", usageActorAuditLog)
	if err := fs.Parse(args); err != nil {
		return err
	}
	updated, err := deps.oidcStore.SetClientStatus(ctx, *clientID, status, *reason)
	if err != nil {
		return err
	}
	writeOIDCAudit(ctx, deps, *actor, "cvnet_oidc.client_status_changed", map[string]any{
		"client_id": updated.ClientID,
		"status":    updated.Status,
		"reason":    strings.TrimSpace(*reason),
	})
	return writeOIDCJSON(deps.stdout, formatOIDCClient(updated))
}

func runOIDCKeyCLI(ctx context.Context, deps adminCtlDeps, args []string) error {
	if deps.oidcStore == nil {
		return fmt.Errorf("cvnet oidc store unavailable (requires saas instance type)")
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: control-plane admin oidc-key <stage|promote|rotate|revoke|list> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "stage":
		key, err := deps.oidcStore.StageKey(ctx)
		if err != nil {
			return err
		}
		writeOIDCAudit(ctx, deps, "cli", "cvnet_oidc.key_staged", map[string]any{"kid": key.KID, "alg": key.Alg})
		return writeOIDCJSON(deps.stdout, formatOIDCKey(key))
	case "rotate":
		key, err := deps.oidcStore.RotateKey(ctx)
		if err != nil {
			return err
		}
		writeOIDCAudit(ctx, deps, "cli", "cvnet_oidc.key_rotated", map[string]any{"kid": key.KID, "alg": key.Alg})
		return writeOIDCJSON(deps.stdout, formatOIDCKey(key))
	case "promote":
		return runOIDCKeyPromote(ctx, deps, rest)
	case "revoke":
		return runOIDCKeyRevoke(ctx, deps, rest)
	case "list":
		keys, err := deps.oidcStore.ListKeys(ctx)
		if err != nil {
			return err
		}
		out := make([]map[string]any, 0, len(keys))
		for i := range keys {
			out = append(out, formatOIDCKey(&keys[i]))
		}
		return writeOIDCJSON(deps.stdout, map[string]any{"keys": out})
	default:
		return fmt.Errorf("unknown oidc-key subcommand %q", sub)
	}
}

func runOIDCKeyPromote(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("oidc-key promote", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	kid := fs.String("kid", "", "Staged signing key id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := deps.oidcStore.PromoteKey(ctx, strings.TrimSpace(*kid))
	if err != nil {
		return err
	}
	writeOIDCAudit(ctx, deps, "cli", "cvnet_oidc.key_promoted", map[string]any{"kid": key.KID})
	return writeOIDCJSON(deps.stdout, formatOIDCKey(key))
}

func runOIDCKeyRevoke(ctx context.Context, deps adminCtlDeps, args []string) error {
	fs := flag.NewFlagSet("oidc-key revoke", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	kid := fs.String("kid", "", "Signing key id to revoke")
	force := fs.Bool("force", false, "Allow revoking the active signing key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := deps.oidcStore.RevokeKey(ctx, strings.TrimSpace(*kid), *force)
	if err != nil {
		return err
	}
	writeOIDCAudit(ctx, deps, "cli", "cvnet_oidc.key_revoked", map[string]any{"kid": key.KID, "force": *force})
	return writeOIDCJSON(deps.stdout, formatOIDCKey(key))
}

func buildAdminOIDCStore(cfg *config.Config, db *sql.DB) *cvnetoidc.Store {
	if config.IsSelfHostedInstance(cfg.InstanceType) {
		return nil
	}
	var keyring *cvnetoidc.Keyring
	if cfg.CVNetOIDCIssuer.Enabled && cfg.CVNetOIDCIssuer.KeyEncryptionKey != "" {
		parsed, err := cvnetoidc.ParseKeyring(
			cfg.CVNetOIDCIssuer.KeyEncryptionKey,
			cfg.CVNetOIDCIssuer.KeyEncryptionKeyVersion,
			cfg.CVNetOIDCIssuer.KeyEncryptionKeysRetired,
		)
		if err != nil {
			outf(os.Stderr, "admin: warn: invalid CVNet OIDC keyring configuration: %v\n", err)
		} else {
			keyring = parsed
		}
	}
	return cvnetoidc.NewStore(db, keyring)
}

func writeOIDCAudit(ctx context.Context, deps adminCtlDeps, actor, eventType string, detail map[string]any) {
	if deps.audit == nil {
		return
	}
	if err := deps.audit.Write(ctx, AuditEvent{
		Actor:     actor,
		EventType: eventType,
		Result:    AuditSuccess,
		Detail:    detail,
	}); err != nil {
		outf(deps.stderr, "admin: warn: failed to write audit log: %v\n", err)
	}
}

func formatOIDCClient(c *cvnetoidc.Client) map[string]any {
	return map[string]any{
		"id":                    c.ID.String(),
		"client_id":             c.ClientID,
		"public_service_id":     c.PublicServiceID.String(),
		"display_name":          c.DisplayName,
		"service_origin":        c.ServiceOrigin,
		"redirect_policy":       c.RedirectPolicy,
		"allowed_redirect_uris": c.AllowedRedirectURIs,
		"allow_email_claim":     c.AllowEmailClaim,
		"status":                c.Status,
		"created_by":            c.CreatedBy,
		"created_at":            c.CreatedAt,
		"updated_at":            c.UpdatedAt,
	}
}

func formatOIDCKey(k *cvnetoidc.SigningKeyMetadata) map[string]any {
	return map[string]any{
		"id":          k.ID.String(),
		"kid":         k.KID,
		"alg":         k.Alg,
		"kek_version": k.KEKVersion,
		"status":      k.Status,
		"created_at":  k.CreatedAt,
	}
}

func writeOIDCJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	outf(w, "%s\n", b)
	return nil
}
