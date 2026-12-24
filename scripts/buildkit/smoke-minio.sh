#!/usr/bin/env bash
# Rebuild the published MinIO source through the exact local BuildKit worker.
set -euo pipefail
set +x
umask 077

arch=${1:?supply amd64 or arm64}
worker=${2:?supply a local BuildKit image}
worker_id=${3:?supply the tested config digest}
case "$arch" in
  amd64) binary_sha=76a0969b29934c8727c7b8f2b4a8dd0a70581c47edcc993bf81c7109c6ffd8e3 ;;
  arm64) binary_sha=3b36ee4d4fd1392fba0d519f9c8f0bbdd978f77a2609894b8ce80b9e7cad1e82 ;;
  *) exit 2 ;;
esac
[[ "$worker_id" =~ ^sha256:[0-9a-f]{64}$ ]]
[[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$worker")" == "linux/$arch $worker_id" ]]
[[ "$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')" == "linux/$arch" ]]

scratch=$(mktemp -d)
name=concord-minio-check-$(openssl rand -hex 6)
image=$name:local
local_worker=127.0.0.1:1/$name:worker
server=$name-server
inspector=$name-inspect
cleanup() {
  docker rm -fv "$server" "$inspector" >/dev/null 2>&1 || true
  docker image rm "$image" >/dev/null 2>&1 || true
  docker buildx rm "$name" >/dev/null 2>&1 || true
  docker image rm "$local_worker" >/dev/null 2>&1 || true
  rm -rf -- "$scratch"
}
trap cleanup EXIT

commit=083ea5733a2d4e5bf086b662d069c845f7240e09
tag=RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d
upstream=9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a
source=ghcr.io/concord-voice/minio-source@sha256:3f1cfe403dece9c9821fed307489f87fcf3d36b94e11c0e4b86ca56f0f8099ec
printf '{}\n' > "$scratch/registry.json"
oras pull --registry-config "$scratch/registry.json" --no-tty --output "$scratch/source" "$source"
(
  cd -- "$scratch/source"
  sha256sum -c - <<'CHECKSUMS'
c7ad849970b68cbca5ada3cbad593cd4cf2b62b3d40dbfdd07dfebe3bfbbde87  Dockerfile
2df57c630abb47d008aa43800023138edfacc65e672b33810897ee772ecfad6c  minio-source.tar.gz
CHECKSUMS
)
mkdir "$scratch/context"
tar -xzf "$scratch/source/minio-source.tar.gz" -C "$scratch/context"

# The driver tries a registry lookup before falling back to the locally loaded
# image. Use a unique loopback alias to avoid automatic public tag resolution.
docker image tag "$worker_id" "$local_worker"
docker buildx create --name "$name" --driver docker-container --driver-opt "image=$local_worker" >/dev/null
docker buildx inspect --bootstrap "$name"
test "$(docker inspect --format '{{.Image}}' "buildx_buildkit_${name}0")" = "$worker_id"
build=(docker buildx build --builder "$name" --provenance=false \
  --file "$scratch/source/Dockerfile" --build-arg SOURCE_DATE_EPOCH=1760549395 \
  --build-arg "DERIVATIVE_COMMIT=$commit" --build-arg "DERIVATIVE_TAG=$tag" \
  --build-arg "UPSTREAM_COMMIT=$upstream")
# MinIO's publisher runs on amd64 and requests both platforms. Its only RUN
# uses BUILDPLATFORM, so the exact recipe cross-compiles without foreign emulation.
if [[ "$arch" == amd64 ]]; then
  # Keep image ownership and modes in the archive, and read only the binaries.
  "${build[@]}" --platform linux/amd64,linux/arm64 --output "type=tar,dest=$scratch/matrix.tar" "$scratch/context"
  for target in amd64 arm64; do
    tar -xOf "$scratch/matrix.tar" "linux_$target/usr/bin/minio" > "$scratch/minio-$target"
  done
  printf '%s  %s\n' \
    "$binary_sha" "$scratch/minio-amd64" \
    3b36ee4d4fd1392fba0d519f9c8f0bbdd978f77a2609894b8ce80b9e7cad1e82 "$scratch/minio-arm64" | sha256sum -c -
fi
"${build[@]}" --platform "linux/$arch" --load --tag "$image" "$scratch/context"
version=$(docker run --rm --pull never --network none --read-only --cap-drop ALL "$image" --version)
test "$(head -n 1 <<<"$version")" = "minio version $tag (commit-id=$commit)"
[[ "$version" == *"go1.26.11 linux/$arch"* ]]
docker create --pull never --network none --name "$inspector" "$image" >/dev/null
docker cp "$inspector:/usr/bin/minio" "$scratch/minio"
printf '%s  %s\n' "$binary_sha" "$scratch/minio" | sha256sum -c -

user=concord-minio-smoke
password=$(openssl rand -hex 24)
printf 'MINIO_ROOT_USER=%s\nMINIO_ROOT_PASSWORD=%s\n' "$user" "$password" > "$scratch/minio.env"
printf 'user = "%s:%s"\n' "$user" "$password" > "$scratch/curl.cfg"
unset password
docker run --pull never --detach --name "$server" --env-file "$scratch/minio.env" \
  --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  --cap-add SETGID --cap-add SETUID --security-opt no-new-privileges:true \
  --publish 127.0.0.1::9000 --publish 127.0.0.1::9001 "$image" server /data --console-address ':9001' >/dev/null
address=$(docker port "$server" 9000/tcp)
console=$(docker port "$server" 9001/tcp)
[[ "$address" =~ ^127\.0\.0\.1:[0-9]+$ && "$console" =~ ^127\.0\.0\.1:[0-9]+$ ]]
endpoint=http://$address
curl --disable --noproxy '*' --fail --silent --show-error --max-time 2 --retry 29 --retry-all-errors \
  --retry-delay 1 --retry-max-time 45 --output /dev/null "$endpoint/minio/health/ready"
test "$(curl --disable --noproxy '*' --fail --silent --max-time 5 \
  --output /dev/null --write-out '%{http_code}' "http://$console/")" = 200

s3() {
  local expected=$1 output=$2 status
  shift 2
  status=$(curl --disable --noproxy '*' --silent --show-error --max-time 15 \
    --aws-sigv4 'aws:amz:us-east-1:s3' --config "$scratch/curl.cfg" \
    --output "$output" --write-out '%{http_code}' "$@")
  if [[ "$status" != "$expected" ]]; then
    printf 'Synthetic S3 expected HTTP %s, got %s\n' "$expected" "$status" >&2
    return 1
  fi
}
bucket=$endpoint/$user
object=$bucket/payload
printf 'Synthetic BuildKit qualification object\n' > "$scratch/payload"
s3 200 /dev/null --request PUT "$bucket"
s3 200 /dev/null --request PUT --data-binary "@$scratch/payload" "$object"
s3 200 /dev/null --head "$object"
s3 200 "$scratch/download" "$object"
cmp "$scratch/payload" "$scratch/download"
s3 204 /dev/null --request DELETE "$object"
s3 204 /dev/null --request DELETE "$bucket"
docker stop --time 30 "$server" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$server")" = 0
printf 'minio_build_and_s3=passed platform=linux/%s driver=%s binary=sha256:%s\n' "$arch" "$worker_id" "$binary_sha"
