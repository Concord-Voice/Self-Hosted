#!/bin/sh
set -eu

variant=$1
case "$variant" in
    build|buildkit|rootless) ;;
    *) exit 2 ;;
esac

case "$2" in
    amd64) expected_arch=x86_64 ;;
    arm64) expected_arch=aarch64 ;;
    *) exit 2 ;;
esac
test "$(apk --print-arch)" = "$expected_arch"

cd /lock/files
sha256sum -c "/lock/$variant.sha256" >/dev/null
set --
while read -r _ file; do
    case "$file" in
        ''|*[!A-Za-z0-9_.+-]*) exit 2 ;;
        *.apk) set -- "$@" "./$file" ;;
        *) exit 2 ;;
    esac
done < "/lock/$variant.sha256"

test "$#" -gt 0
apk --no-network --repositories-file /dev/null --keys-dir /etc/apk/keys verify "$@"
apk --no-network --repositories-file /dev/null --keys-dir /etc/apk/keys add "$@"

if [ "$variant" != build ]; then
    awk -F: '/^P:/ {name=substr($0,3)} /^V:/ {print name "\t" substr($0,3)}' \
        /lib/apk/db/installed | LC_ALL=C sort | cmp "/lock/$variant.inventory" -
fi
