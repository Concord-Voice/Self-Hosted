#!/usr/bin/env bash
# Build OCI archives once, then run and scan the exact archived image content.
set -euo pipefail

architecture=${1:?supply amd64 or arm64}
evidence=${2:?supply a new evidence directory}
case "$architecture" in
  amd64) buildx_sha=d41ece72044243b4f58b343441ae37446d9c29a7d6b5e11c61847bbcf8f7dfda ;;
  arm64) buildx_sha=c4248d6cbc4a619a7e0b4609c11e509ad4ac0b475e1c64817c0ac20c5d90c766 ;;
  *) exit 1 ;;
esac
[[ ${GITHUB_SHA:-} =~ ^[a-f0-9]{40}$ && $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
[[ ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]
test "$(dpkg --print-architecture)" = "$architecture"
bash scripts/ci/require-docker-engine.sh
root=$(pwd)
mkdir "$evidence"
scratch=$(mktemp -d)
builder=concord-source
cleanup() {
  docker buildx rm "$builder" >/dev/null 2>&1 || true
  rm -rf -- "$scratch"
}
trap cleanup EXIT

export DOCKER_CONFIG="$scratch/docker"
install -d -m 0700 "$DOCKER_CONFIG/cli-plugins"
buildx_version=v0.35.0
buildx_path="$DOCKER_CONFIG/cli-plugins/docker-buildx"
curl --fail --show-error --silent --location --proto '=https' --tlsv1.2 --retry 3 --output "$buildx_path" \
  "https://github.com/docker/buildx/releases/download/${buildx_version}/buildx-${buildx_version}.linux-${architecture}"
printf '%s  %s\n' "$buildx_sha" "$buildx_path" | sha256sum -c -
chmod 0755 "$buildx_path"
docker buildx version | grep -F "github.com/docker/buildx $buildx_version "

bootstrap=ghcr.io/concord-voice/buildkit:v0.35.1-concord.1@sha256:cb7314c09eb36f3d0ad18e8a264e49f2c0b6a9d9d8b9fc2cbca8f452ee3df664
docker buildx create --name "$builder" --driver docker-container --driver-opt "image=$bootstrap"
docker buildx inspect --bootstrap "$builder"
observed=$(docker inspect --format '{{.Config.Image}} {{.Image}}' "buildx_buildkit_${builder}0")
test "$observed" = "$bootstrap $(docker image inspect --format '{{.Id}}' "$bootstrap")"

python3 infrastructure/docker/buildkit/prepare.py --platform "linux/$architecture" --output "$scratch/context"
epoch=$(jq -er '.source_date_epoch' infrastructure/docker/buildkit/locks/sources.json)
declare -A configs refs
for variant in buildkit rootless; do
  archive="$evidence/$variant.tar"
  docker buildx build --builder "$builder" --platform "linux/$architecture" --target "$variant" \
    --provenance=false --sbom=false --build-arg "SOURCE_DATE_EPOCH=$epoch" \
    --label org.opencontainers.image.source=https://github.com/Concord-Voice/Self-Hosted \
    --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --output "type=oci,rewrite-timestamp=true,dest=$archive" "$scratch/context"
  proof=$(python3 scripts/ci/buildkit-release.py inspect "$archive" "$architecture" "$GITHUB_SHA")
  configs[$variant]=$(jq -er '.config' <<<"$proof")
  refs[$variant]="concord-buildkit-$variant:native-$architecture"
  skopeo copy "oci-archive:$archive" "docker-daemon:${refs[$variant]}"
  test "$(docker image inspect --format '{{.Id}}' "${refs[$variant]}")" = "${configs[$variant]}"
done

bash infrastructure/docker/buildkit/tests/native.sh --disposable-runner --platform "linux/$architecture" \
  --regular "${refs[buildkit]}" --regular-config "${configs[buildkit]}" \
  --rootless "${refs[rootless]}" --rootless-config "${configs[rootless]}" |& tee "$evidence/native.log"
bash scripts/buildkit/smoke-minio.sh "$architecture" "${refs[buildkit]}" "${configs[buildkit]}" |& tee "$evidence/minio.log"
for variant in buildkit rootless; do
  bash scripts/buildkit/scan.sh "$architecture" "$variant" "$evidence/$variant.tar" "$evidence/$variant"
done
python3 "$root/scripts/ci/buildkit-release.py" receipt "$evidence" "$architecture" "$GITHUB_SHA" \
  "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT"
