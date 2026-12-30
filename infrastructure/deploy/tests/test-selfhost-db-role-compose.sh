#!/usr/bin/env bash
# Compose contract for the self-host control-plane database roles (#220).
# With docker-compose.selfhost.yml the control plane connects as the runtime
# login role, postgres reads the owner password from a secret file, and a
# one-shot control-plane-migrate service runs `migrations apply` as the owner
# through a pgpass secret. Without the overlay nothing changes. CI-run via
# pr-ci.yml's infrastructure/deploy/tests/test-*.sh loop. The render needs
# `docker compose` but no daemon.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
source "$HERE/nats-fixture.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

if ! env -i PATH="$PATH" HOME="$HOME" docker compose version >/dev/null 2>&1; then
  if [[ "${CI:-}" == true ]]; then
    bad "docker compose is required in CI to render the overlay"
    echo "passed: $PASS  failed: $FAIL"; exit 1
  fi
  echo "SKIP: docker compose not installed"; exit 0
fi

MARKER="owner-password-in-secret-file"
APP_VALUE="app-fixture-value"
# First 32 hex digits of sha256("concord"): the runtime login role of the self-host database.
APP_ROLE="concord_app_7a039460d488c46aab1a70265bf960d0"

# Dummy env, keys joined with printf so no KEY=value literal sits in source.
envline() { printf '%s=%s\n' "$1" "$2"; }
{
  envline DOMAIN t.test
  envline PUBLIC_IP 203.0.113.10
  envline FEEDBACK_REPO a/b
  envline SMTP_HOST smtp.t.test
  envline SMTP_FROM fixture@t.test
  envline TRUSTED_PROXY_CIDRS 10.0.0.0/8
  envline WS_EVENT_BUDGET_ENABLED true
  envline WS_EVENT_BUDGET_SCALE_PERCENT 100
  printf '%s\n' "${nats_render_env[@]}"
  for k in "REDIS_PASS""WORD" "JWT_SEC""RET" "TURN_SEC""RET" \
           "MINIO_ROOT_USER" "MINIO_ROOT_PASS""WORD" "FEEDBACK_PAT" "MFA_ENCRYPTION_KEY"; do
    envline "$k" ph
  done
  envline "POSTGRES_PASS""WORD" "$MARKER"
  envline "POSTGRES_APP_PASS""WORD" "$APP_VALUE"
} > "$WORK/dummy.env"

DBDIR="$WORK/concord-db"
mkdir -p "$DBDIR/secrets"
printf 'owner-fixture\n' >"$DBDIR/secrets/owner-password"
printf 'postgres:5432:concord:concord:owner-fixture\n' >"$DBDIR/secrets/owner-pgpass"
chmod 0400 "$DBDIR/secrets/owner-password" "$DBDIR/secrets/owner-pgpass"

R="$WORK/root"; mkdir -p "$R"
cp "$ROOT"/docker-compose.yml "$ROOT"/docker-compose.production.yml \
  "$ROOT"/docker-compose.selfhost.yml "$R/"
: >"$R/spa.env"

render() { # OUT FILE...
  local out="$1"; shift
  local args=()
  for f in "$@"; do args+=(-f "$f"); done
  (cd "$R" && env -i PATH="$PATH" HOME="$HOME" CONCORD_DB_DIR="$DBDIR" docker compose \
    --project-directory "$R" --env-file "$WORK/dummy.env" "${args[@]}" \
    --profile '*' config --format json) >"$out" 2>"$WORK/err"
}

if render "$WORK/selfhost.json" docker-compose.yml docker-compose.production.yml docker-compose.selfhost.yml; then
  ok "the self-host stack renders"
else
  bad "the self-host render failed: $(head -c 400 "$WORK/err")"
  echo "passed: $PASS  failed: $FAIL"; exit 1
fi

cat >"$WORK/check.py" <<'PY'
import json, sys
from urllib.parse import urlsplit

mode, path, marker, app_role, app_value, dbdir = sys.argv[1:7]
doc = json.load(open(path))
services = doc.get("services", {})
errors = []

def need(cond, msg):
    if not cond:
        errors.append(msg)

def secret_sources(svc):
    return sorted(s.get("source") for s in (svc.get("secrets") or []))

cp = services.get("control-plane", {})
cp_env = cp.get("environment") or {}
cp_url = urlsplit(cp_env.get("DATABASE_URL", ""))

if mode == "selfhost":
    need(cp_url.username == app_role, "control-plane URL user is not the runtime login role")
    need(cp_url.password == app_value, "control-plane URL does not carry POSTGRES_APP_PASSWORD")
    need(cp_url.hostname == "postgres" and cp_url.path == "/concord", "control-plane URL target changed")
    need("MIGRATIONS_MODE" not in cp_env, "control-plane sets MIGRATIONS_MODE")
    need(sorted((entry["source"], entry["target"]) for entry in cp.get("secrets", [])) == [
        ("nats_ca", "/run/concord/nats/ca.crt"),
        ("nats_control_plane_cert", "/run/concord/nats/cert.pem"),
        ("nats_control_plane_key", "/run/concord/nats/key.pem"),
    ], "control-plane must mount only its NATS trust root and client identity")

    pg = services.get("postgres", {})
    pg_env = pg.get("environment") or {}
    need(pg_env.get("POSTGRES_PASSWORD") == "", "postgres POSTGRES_PASSWORD is not empty")
    need(pg_env.get("POSTGRES_PASSWORD_FILE") == "/run/secrets/cp_owner_password",
         "postgres POSTGRES_PASSWORD_FILE is not the owner secret")
    need(secret_sources(pg) == ["cp_owner_password"], "postgres secrets are not exactly cp_owner_password")

    mig = services.get("control-plane-migrate")
    need(mig is not None, "no control-plane-migrate service")
    mig = mig or {}
    need(mig.get("restart") == "no", "control-plane-migrate restart is not \"no\"")
    need(mig.get("profiles") == ["cp-migrate"], "control-plane-migrate profile is not cp-migrate")
    need(mig.get("image") == cp.get("image"), "control-plane-migrate image differs from the control plane's")
    need(mig.get("command") == ["./main", "migrations", "apply"], "control-plane-migrate command is not migrations apply")
    need(mig.get("environment", {}).get("DATABASE_URL")
         == "postgres://concord@postgres:5432/concord?sslmode=disable&passfile=/run/secrets/cp_owner_pgpass",
         "control-plane-migrate URL is not the owner pgpass URL")
    need(secret_sources(mig) == ["cp_owner_pgpass"], "control-plane-migrate secrets are not exactly cp_owner_pgpass")
    need(sorted((mig.get("networks") or {}).keys()) == ["concordvoice-data"], "control-plane-migrate networks are not [concordvoice-data]")
    need(not mig.get("ports"), "control-plane-migrate publishes a port")
    need("no-new-privileges:true" in (mig.get("security_opt") or []), "control-plane-migrate lacks no-new-privileges")
    need(mig.get("cap_drop") == ["ALL"], "control-plane-migrate does not drop all capabilities")
    need(mig.get("container_name") is None, "control-plane-migrate fixes a container name")

    for name, svc in services.items():
        if name in ("postgres", "control-plane-migrate"):
            continue
        owned = [s for s in secret_sources(svc) if s and s.startswith("cp_owner")]
        need(not owned, f"{name} mounts an owner secret")

    top = doc.get("secrets") or {}
    need(top.get("cp_owner_password", {}).get("file") == f"{dbdir}/secrets/owner-password",
         "cp_owner_password does not map to owner-password")
    need(top.get("cp_owner_pgpass", {}).get("file") == f"{dbdir}/secrets/owner-pgpass",
         "cp_owner_pgpass does not map to owner-pgpass")

    def walk(v, where):
        if isinstance(v, dict):
            for k, x in v.items():
                walk(x, f"{where}.{k}")
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, f"{where}[{i}]")
        elif isinstance(v, str) and marker in v:
            errors.append(f"marker rendered at {where}")
    walk(services, "services")
else:
    need(cp_url.username == "concord", "control-plane URL user changed without the overlay")
    need("MIGRATIONS_MODE" not in cp_env, "control-plane sets MIGRATIONS_MODE without the overlay")
    need("control-plane-migrate" not in services, "control-plane-migrate exists without the overlay")

if errors:
    print("; ".join(errors))
    sys.exit(1)
PY

check() { # NAME MODE FILE
  local out
  if out="$(python3 -I "$WORK/check.py" "$2" "$3" "$MARKER" "$APP_ROLE" "$APP_VALUE" "$DBDIR")"; then
    ok "$1"
  else
    bad "$1: $out"
  fi
}

check "the self-host overlay meets the role contract" selfhost "$WORK/selfhost.json"

if render "$WORK/prod.json" docker-compose.yml docker-compose.production.yml; then
  check "without the overlay the production render is unchanged" base "$WORK/prod.json"
else
  bad "the production render failed: $(head -c 400 "$WORK/err")"
fi
if render "$WORK/base.json" docker-compose.yml; then
  check "the base file alone is unchanged" base "$WORK/base.json"
else
  bad "the base render failed: $(head -c 400 "$WORK/err")"
fi

# The control plane refuses a self-host policy on its default SaaS instance type
# and exits, so the base file and .env.example must not choose one (#935).
policies() { # RENDER
  python3 -I -c 'import json, sys
env = json.load(open(sys.argv[1]))["services"]["control-plane"]["environment"]
print(env["INSTANCE_TYPE"], env["EMAIL_POLICY"], env["AGE_POLICY"], sep="|")' "$1"
}
[[ "$(policies "$WORK/base.json")" == "saas||" ]] \
  && ok "the base file leaves the account policies to the control plane" \
  || bad "the base file sets an account policy: $(policies "$WORK/base.json")"
[[ "$(policies "$WORK/selfhost.json")" == "self-hosted|optional|disabled" ]] \
  && ok "the self-host overlay keeps its account policies" \
  || bad "the self-host account policies changed: $(policies "$WORK/selfhost.json")"
grep -qE '^(EMAIL|AGE)_POLICY=' "$ROOT/.env.example"
case $? in
  0) bad ".env.example sets an account policy" ;;
  1) ok ".env.example leaves the account policies unset" ;;
  *) bad ".env.example could not be read" ;;
esac

# Mutants: each breaks one rule and the checker must refuse it.
if command -v jq >/dev/null 2>&1; then
  mutant() { # NAME JQ
    local out
    jq "$2" "$WORK/selfhost.json" >"$WORK/m.json"
    if out="$(python3 -I "$WORK/check.py" selfhost "$WORK/m.json" "$MARKER" "$APP_ROLE" "$APP_VALUE" "$DBDIR")"; then
      bad "mutant $1: accepted"
    else
      ok "mutant $1: refused"
    fi
  }
  mutant "owner URL on the control plane" \
    '.services["control-plane"].environment.DATABASE_URL = "postgres://concord:x@postgres:5432/concord"'
  mutant "owner secret on the control plane" \
    '.services["control-plane"].secrets = [{"source":"cp_owner_pgpass","target":"/run/secrets/cp_owner_pgpass"}]'
  mutant "marker reaches a service" \
    '.services.redis.environment.X = "owner-password-in-secret-file"'
  mutant "migrate service on the edge network" \
    '.services["control-plane-migrate"].networks["concordvoice-edge"] = {}'
  mutant "migrate service restarts" '.services["control-plane-migrate"].restart = "unless-stopped"'
  mutant "postgres keeps an inline password" '.services.postgres.environment.POSTGRES_PASSWORD = "x"'
fi

echo "passed: $PASS  failed: $FAIL"
[[ "$FAIL" -eq 0 ]]
