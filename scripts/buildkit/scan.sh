#!/usr/bin/env bash
# Scan a tested OCI tar and its pinned upstream baseline with one frozen database.
set -euo pipefail
umask 077

if [[ $# != 4 ]]; then
  echo 'usage: scan.sh <amd64|arm64> <buildkit|rootless> <oci-tar> <evidence-directory>' >&2
  exit 2
fi
arch=$1
variant=$2
archive=$3
evidence=$4
case "$arch:$variant" in
  amd64:buildkit|arm64:buildkit|amd64:rootless|arm64:rootless) ;;
  *) echo 'invalid BuildKit scan platform or variant' >&2; exit 2 ;;
esac

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
lock="$here/scanner.lock.json"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p -- "$evidence" "$scratch/cache" "$scratch/docker"

version="$(jq -er '.trivy.version' "$lock")"
asset="$(jq -er --arg arch "$arch" '.trivy.linux[$arch].asset' "$lock")"
asset_sha="$(jq -er --arg arch "$arch" '.trivy.linux[$arch].sha256' "$lock")"
database="$(jq -er '.trivy.database' "$lock")"
database_sha="$(jq -er '.trivy.database_file_sha256' "$lock")"
[[ "$asset_sha" =~ ^sha256:[0-9a-f]{64}$ && "$database_sha" =~ ^sha256:[0-9a-f]{64}$ ]]
database_updated_at="$(jq -er '.trivy.database_updated_at' "$lock")"
baseline="$(jq -er --arg variant "$variant" --arg arch "$arch" '.baseline[$variant][$arch].manifest' "$lock")"

fetch() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --connect-timeout 15 --max-time 180 "$1" -o "$2"
}
fetch "https://github.com/aquasecurity/trivy/releases/download/v$version/$asset" "$scratch/trivy.tar.gz"
printf '%s  %s\n' "${asset_sha#sha256:}" "$scratch/trivy.tar.gz" | sha256sum -c -
tar -xOzf "$scratch/trivy.tar.gz" trivy > "$scratch/trivy"
chmod 0700 "$scratch/trivy"
trivy="$scratch/trivy"

# Deliberately omit user-, checkout-, and package credentials and scanner config.
export DOCKER_CONFIG="$scratch/docker"
printf '{}\n' > "$DOCKER_CONFIG/config.json"
printf '{}\n' > "$scratch/trivy.yaml"
command=("$trivy" --config "$scratch/trivy.yaml" --cache-dir "$scratch/cache")
"${command[@]}" image --download-db-only --db-repository "$database" --no-progress

verify_db() {
  printf '%s  %s\n' "${database_sha#sha256:}" "$scratch/cache/db/trivy.db" | sha256sum -c -
  [[ "$(jq -er '.UpdatedAt' "$scratch/cache/db/metadata.json")" == "$database_updated_at" ]]
}
verify_db

python3 "$here/verify-scan.py" unpack "$arch" "$archive" "$scratch/oci" "$evidence/image-identity.json"
flags=(--scanners vuln --list-all-pkgs --offline-scan --skip-db-update --skip-java-db-update
  --ignorefile /dev/null --cache-backend memory --no-progress --timeout 8m)

"${command[@]}" image "${flags[@]}" --format json --platform "linux/$arch" --image-src remote \
  --output "$evidence/baseline.trivy.json" "docker.io/moby/buildkit@$baseline"
"${command[@]}" image "${flags[@]}" --format json \
  --output "$evidence/candidate.trivy.json" --input "$scratch/oci"
"${command[@]}" image "${flags[@]}" --format cyclonedx \
  --output "$evidence/candidate.cdx.json" --input "$scratch/oci"

verify_db
python3 "$here/verify-scan.py" compare "$arch" "$variant" "$evidence"
