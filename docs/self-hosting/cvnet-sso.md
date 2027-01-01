# CVNet SSO for Self-Hosted Services

CVNet SSO lets users sign in to an independently operated self-hosted Concord Voice
service using a CVNet account via standard OIDC authorization-code + PKCE (`S256`).
Google and Apple SSO remain suppressed on all self-hosted instances, and CVNet
production rejects itself as a relying party.

See [ADR 0053](../adr/0053-cvnet-oidc-sso.md) for architectural rationale.

## Self-Hosted Operator Setup

CVNet SSO is **disabled by default**. To enable it on a self-hosted service:

1. Ask a CVNet operator to register your service using your immutable
   `public_service_id` (returned as `.service.id` from
   `GET /api/v1/service/descriptor`, or stored in
   `server_identity.public_service_id`). They will return a `client_id`
   (`cvrp_...`) and the canonical issuer URL.
2. Configure the self-hosted control plane:

   ```dotenv
   INSTANCE_TYPE=self-hosted
   CVNET_SSO_ENABLED=true
   CVNET_SSO_ISSUER=https://api.concordvoice.chat/api/v1/oidc
   CVNET_SSO_CLIENT_ID=cvrp_...
   ```

3. Restart the control plane. Confirm discovery advertises `cvnet` (and never
   `google` or `apple`):

   ```bash
   curl -sS https://your-service.example/api/v1/service/descriptor | jq '.auth.oauthProviders'
   # Expected: ["cvnet"]
   ```

When `CVNET_SSO_ENABLED=false`, `auth.oauthProviders` is `[]` and
`/api/v1/auth/sso/cvnet/*` returns `403 {"error_code":"sso_disabled_self_hosted"}`.
If CVNet is temporarily unreachable at boot or runtime, the self-hosted server
still boots normally and local password login continues working; CVNet SSO
endpoints return `503 {"error_code":"cvnet_sso_unavailable"}`.

## Private / LAN Deployments

CVNet **never** initiates outbound HTTP connections to a self-hosted service.
The `service_origin` stored during client registration (for example
`https://192.168.10.20:8443` or `http://nas.local:8080`) is used solely as
display metadata in the consent UI and audit logs. Private RFC1918, LAN,
Tailscale, and WireGuard topologies work with default `loopback_only` redirects
(`http://127.0.0.1:<1024-65535>/oauth/callback`).

## Email and Age Policies

- **`EMAIL_POLICY=disabled`:** The self-hosted RP requests only `scope=openid`,
  ignores any email claim even if present in an assertion, and stores
  `users.email = NULL` (`email_verified = false`).
- **`EMAIL_POLICY=optional`:** Requests `openid email`; stores the email only if
  verified and present. Default client registrations omit `--allow-email-claim`,
  so the OP narrows `openid email` to `openid` and omits the `email` claim.
- **`EMAIL_POLICY=required`:** Rejects assertions without a verified email
  (`403 oauth_email_unverified`). Requires the CVNet operator to register the
  client with `--allow-email-claim` or update an existing client with
  `--allow-email-claim=true`.
- **`AGE_POLICY=enabled`:** `POST /api/v1/auth/sso/cvnet/complete-registration`
  requires `"age_acknowledged": true` and stamps `users.age_acknowledged_at`.

All new local accounts still require independent local E2EE key setup
(`wrapped_private_key`, `key_derivation_salt`, `public_key`) and a valid
service admission invite reservation.

## CVNet Operator Runbook (SaaS Only)

Required environment variables when `CVNET_OIDC_ISSUER_ENABLED=true`:

```dotenv
INSTANCE_TYPE=saas
CVNET_OIDC_ISSUER_ENABLED=true
CVNET_OIDC_ISSUER=https://api.concordvoice.chat/api/v1/oidc
CVNET_OIDC_AUTHORIZATION_ENDPOINT=https://app.concordvoice.chat/oidc/authorize
CVNET_OIDC_PAIRWISE_SECRET=<64 hex chars (32 random bytes)>
CVNET_OIDC_KEY_ENCRYPTION_KEY=<64 hex chars (32 random bytes)>
CVNET_OIDC_KEY_ENCRYPTION_KEY_VERSION=1
# Optional during KEK rotation:
# CVNET_OIDC_KEY_ENCRYPTION_KEYS_RETIRED=1:<old 64 hex chars>
```

### Register & Manage Relying Services

```bash
control-plane admin oidc-client register \
  --public-service-id <uuid> \
  --display-name "My Self-Hosted Service" \
  --service-origin "https://192.168.10.20:8443" \
  [--allow-email-claim] \
  [--redirect-policy loopback_only|explicit] \
  [--redirect-uri https://service.example/callback]

control-plane admin oidc-client list
control-plane admin oidc-client show --client-id <cvrp_...>
control-plane admin oidc-client update --client-id <cvrp_...> --display-name "New Name"
control-plane admin oidc-client suspend --client-id <cvrp_...> --reason "maintenance"
control-plane admin oidc-client activate --client-id <cvrp_...>
control-plane admin oidc-client revoke --client-id <cvrp_...> --reason "decommissioned"
```

### Rotate ES384 Signing Keys (Zero-Downtime)

```bash
# 1. Stage a new ECDSA P-384 key (published in /jwks immediately, not yet signing).
control-plane admin oidc-key stage

# 2. Wait at least one JWKS cache TTL (>5 min), then promote atomically.
control-plane admin oidc-key promote --kid <cvk_...>

# 3. After in-flight ID tokens expire (>5 min), revoke the retired verify_only key.
control-plane admin oidc-key revoke --kid <old_cvk_...>

# Emergency single-step rotation:
control-plane admin oidc-key rotate
control-plane admin oidc-key list
```

## Privacy and Unlinkability Boundary

CVNet SSO is a consented identity bridge, **not** anonymous unlinkable login:

- CVNet participates in authentication and knows which registered relying service
  requested sign-in.
- Each relying service receives a distinct, service-specific pairwise `sub`
  (`cvp1_...`) that stays stable across devices and sessions for that service.
- Ordinary CVNet passwords, access/refresh tokens, private E2EE keys, and
  unrelated memberships/profiles are never shared with the relying service.
- The token endpoint returns an inert opaque `access_token` (`cvnet_inert_*`)
  with zero CVNet API privilege.
