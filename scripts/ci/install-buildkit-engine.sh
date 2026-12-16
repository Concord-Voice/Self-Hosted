#!/usr/bin/env bash
# Prepare the official native amd64/arm64 runners for the BuildKit release tests.
set -euo pipefail

arch=${1:?supply amd64 or arm64}
case "$arch:${RUNNER_ARCH:-}" in
  amd64:X64|arm64:ARM64) ;;
  *) exit 1 ;;
esac
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux ]]
[[ -z ${DOCKER_HOST:-} && -z ${DOCKER_CONTEXT:-} && -z ${DOCKER_TLS_VERIFY:-} && -z ${DOCKER_CERT_PATH:-} ]]
[[ $(lsb_release -is) == Ubuntu && $(lsb_release -cs) == noble && $(dpkg --print-architecture) == "$arch" ]]
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)

if [[ $arch == amd64 ]]; then
  bash "$root/scripts/ci/install-docker-engine.sh"
else
  # The existing amd64 installer assumes Docker is already installed. The
  # native arm64 hosted image can ship the Ubuntu engine instead.
  mapfile -t packages < "$root/.github/ci/docker-engine-packages.lock"
  conflicts=()
  for package in docker.io docker-compose docker-compose-v2 docker-doc podman-docker containerd runc; do
    if [[ $(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true) == installed ]]; then
      conflicts+=("$package")
    fi
  done
  if (( ${#conflicts[@]} )); then
    sudo apt-get remove -y "${conflicts[@]}"
  fi
  bash "$root/scripts/ci/drop-unused-apt-sources.sh"
  sudo apt-get update -q
  sudo apt-get install -y -q --no-install-recommends --no-remove ca-certificates curl gnupg
  key=$(mktemp -d)
  trap 'rm -rf -- "$key"' EXIT
  curl --fail --show-error --silent --location --proto '=https' --tlsv1.2 \
    https://download.docker.com/linux/ubuntu/gpg -o "$key/docker.asc"
  docker_primary=$(gpg --homedir "$key" --batch --with-colons --show-keys --fingerprint "$key/docker.asc" 2>/dev/null | awk -F: '
    $1 == "pub" { primary=1; count++; next }
    $1 == "fpr" && primary { print $10; primary=0 }
    END { if (primary || count != 1) exit 1 }
  ')
  test "$docker_primary" = 9DC858229FC7DD38854AE2D88D81803C0EBFCD88
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo install -m 0644 "$key/docker.asc" /etc/apt/keyrings/docker.asc
  sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<'APT'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Architectures: arm64
Signed-By: /etc/apt/keyrings/docker.asc 9DC858229FC7DD38854AE2D88D81803C0EBFCD88
APT
  sudo apt-get update -q
  # The runner image can ship a newer containerd.io than the lock; the pin must win.
  sudo apt-get install -y -q --no-install-recommends --no-remove --allow-downgrades "${packages[@]}"
  sudo systemctl restart docker
fi

sudo apt-get install -y -q --no-install-recommends --no-remove apparmor iproute2 nftables skopeo acl gcc
[[ $(docker context show) == default && -S /var/run/docker.sock ]]
if [[ ! -r /var/run/docker.sock || ! -w /var/run/docker.sock ]]; then
  # Limit the exception to the actual user on the ephemeral arm64 runner.
  sudo setfacl -m "u:$(id -un):rw" /var/run/docker.sock
fi
test "$(docker info --format '{{.OSType}}')" = linux
bash "$root/scripts/ci/require-docker-engine.sh"

apparmor_enabled=$(sudo cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)
security_options=$(docker info --format '{{json .SecurityOptions}}')
printf 'AppArmor kernel flag: %s\n' "${apparmor_enabled:-unavailable}"
printf 'Docker security options: %s\n' "$security_options"
sudo aa-status --enabled
