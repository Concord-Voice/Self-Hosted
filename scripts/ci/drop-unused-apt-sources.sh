#!/usr/bin/env bash
# Remove the hosted runner image's packages.microsoft.com apt source before
# `apt-get update`. CI installs nothing from it, but when that host answers
# 403 `apt-get update` exits 100 and fails the whole job.
# Usage: drop-unused-apt-sources.sh [sources-dir]   (default /etc/apt/sources.list.d)
set -euo pipefail

dir=${1:-/etc/apt/sources.list.d}
[[ -d $dir ]] || exit 0
mapfile -t unused < <(grep -lsF 'packages.microsoft.com' -- "$dir"/* || true)
(( ${#unused[@]} == 0 )) && exit 0
printf 'removing unused apt source: %s\n' "${unused[@]}"
sudo rm -f -- "${unused[@]}"
