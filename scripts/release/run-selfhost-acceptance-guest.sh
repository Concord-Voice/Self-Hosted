#!/usr/bin/env bash
# Run an already admitted release in a fresh Ubuntu guest on the trusted runner.
set -euo pipefail
umask 077
shopt -u nocasematch

fail() { printf 'acceptance guest refused: %s\n' "$1" >&2; exit 1; }

select_guest_accelerator() {
    local device group device_gid
    guest_accelerator=${SELFHOST_ACCEPTANCE_ACCELERATOR-tcg}
    kvm_gid=''
    case $guest_accelerator in
        tcg) return 0 ;;
        kvm) ;;
        *) fail 'invalid guest accelerator' ;;
    esac

    # KVM is Linux misc character device 10:232. GNU stat reports a symlink as a link.
    device=$(LC_ALL=C stat -c '%F:%t:%T:%g' -- /dev/kvm) || fail 'KVM device unavailable'
    [[ $device =~ ^character\ special\ file:a:e8:([1-9][0-9]*)$ ]] || fail 'invalid KVM device'
    device_gid=${BASH_REMATCH[1]}
    group=$(getent group kvm) || fail 'KVM device group unavailable'
    [[ $group != *$'\n'* && $group =~ ^kvm:[^:]*:([1-9][0-9]*):[^:]*$ &&
        ${BASH_REMATCH[1]} == "$device_gid" ]] || fail 'invalid KVM device group'
    kvm_gid=$device_gid
}

release_key() {
    # Prints a sortable key; a beta sorts below its release.
    [[ $1 =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-beta\.([1-9][0-9]{0,8}))?$ ]] \
        || return 1
    if [[ -n ${BASH_REMATCH[4]} ]]; then
        printf '%s %s %s 0 %s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[5]}"
    else
        printf '%s %s %s 1 0\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
    fi
}

version_sorts_below() {
    local left right i
    left=$(release_key "$1") || return 1
    right=$(release_key "$2") || return 1
    read -ra left <<< "$left"
    read -ra right <<< "$right"
    for i in 0 1 2 3 4; do
        (( left[i] == right[i] )) && continue
        (( left[i] < right[i] ))
        return
    done
    return 1
}

parse_runner_arguments() {
    upgrade=0
    if [[ ${1-} == --upgrade ]]; then
        [[ $# == 8 ]] || fail 'upgrade mode expects previous assets, previous receipt, assets, receipt, harness, cloud image, and evidence paths'
        upgrade=1
        previous_assets_arg=$2
        previous_receipt_arg=$3
        shift 3
    fi
    [[ $# == 5 ]] || fail 'expected assets, receipt, harness, cloud image, and evidence paths'
    assets_arg=$1
    receipt_arg=$2
    harness_arg=$3
    image_arg=$4
    evidence_arg=$5
}

check_upgrade_receipts() {
    local query previous candidate
    # shellcheck disable=SC2016 # jq program, not shell expansion.
    query='select(.schema == "selfhost-bundle-identity/v2")
        | [.version, .acceptance_sha, .acceptance_run_id, .acceptance_run_attempt, .build_run_id] | @tsv'
    previous=$(jq -er "$query" "$1" 2>/dev/null) || fail 'invalid upgrade receipts'
    candidate=$(jq -er "$query" "$2" 2>/dev/null) || fail 'invalid upgrade receipts'
    IFS=$'\t' read -ra previous <<< "$previous"
    IFS=$'\t' read -ra candidate <<< "$candidate"
    [[ ${#previous[@]} == 5 && ${#candidate[@]} == 5 ]] || fail 'invalid upgrade receipts'
    version_sorts_below "${previous[0]}" "${candidate[0]}" \
        || fail 'previous release does not sort below the candidate'
    [[ ${previous[*]:1:3} == "${candidate[*]:1:3}" ]] \
        || fail 'previous and candidate receipts disagree on the acceptance run'
    [[ ${previous[4]} != "${candidate[4]}" ]] || fail 'previous and candidate receipts name the same build'
}

parse_runner_arguments "$@"
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail 'Linux x86_64 runner required'
for tool in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen scp jq python3 timeout \
    nft setfacl sudo useradd userdel pgrep pkill; do
    command -v "$tool" >/dev/null || fail 'runner tooling unavailable'
done
select_guest_accelerator
if [[ $guest_accelerator == kvm && ! -x /usr/bin/setpriv ]]; then
    fail 'KVM credential tooling unavailable'
fi

assets=$(realpath -e -- "$assets_arg") || fail 'invalid assets directory'
receipt=$(realpath -e -- "$receipt_arg") || fail 'invalid receipt'
harness=$(realpath -e -- "$harness_arg") || fail 'invalid acceptance harness'
image=$(realpath -e -- "$image_arg") || fail 'invalid cloud image'
evidence=$(realpath -e -- "$evidence_arg") || fail 'invalid evidence directory'
[[ -d $assets && -f $receipt && -f $harness && -f $image && -d $evidence && ! -L $evidence_arg ]] \
    || fail 'invalid runner inputs'
if (( upgrade )); then
    previous_assets=$(realpath -e -- "$previous_assets_arg") || fail 'invalid previous assets directory'
    previous_receipt=$(realpath -e -- "$previous_receipt_arg") || fail 'invalid previous receipt'
    [[ -d $previous_assets && -f $previous_receipt && $previous_assets != "$assets" &&
        $previous_receipt != "$receipt" ]] || fail 'invalid runner inputs'
    check_upgrade_receipts "$previous_receipt" "$receipt"
fi
[[ -z $(find "$evidence" -mindepth 1 -maxdepth 1 -print -quit) ]] || fail 'evidence directory is not empty'

profile=$(jq -er '
    select(.schema == "selfhost-bundle-identity/v2")
    | [.version, .acceptance_sha, .acceptance_run_id, .acceptance_run_attempt] | @tsv
' "$receipt" 2>/dev/null) || fail 'invalid acceptance receipt'
IFS=$'\t' read -r version acceptance_sha acceptance_run_id acceptance_run_attempt <<< "$profile"
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-beta\.[1-9][0-9]*)?$ && ${#version} -le 32 &&
    $acceptance_sha =~ ^[0-9a-f]{40}$ && $acceptance_run_id =~ ^[1-9][0-9]*$ &&
    $acceptance_run_attempt =~ ^[1-9][0-9]*$ ]] || fail 'invalid acceptance identity'
[[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_EVENT_NAME:-} == workflow_dispatch &&
    ${GITHUB_REPOSITORY:-} == Concord-Voice/Self-Hosted && ${GITHUB_REF:-} == refs/heads/main &&
    ${GITHUB_REF_PROTECTED:-} == true && ${GITHUB_SHA:-} == "$acceptance_sha" &&
    ${GITHUB_RUN_ID:-} == "$acceptance_run_id" && ${GITHUB_RUN_ATTEMPT:-} == "$acceptance_run_attempt" ]] \
    || fail 'protected acceptance run does not match receipt'

bundle="concord-selfhost-$version"
files=("$bundle.tar.gz" selfhost-manifest.json SHA256SUMS "concord-selfhost-v$version.cdx.json")
release_files=()
for file in "${files[@]}"; do
    [[ -f $assets/$file && ! -L $assets/$file ]] || fail 'verified asset unavailable'
    release_files+=("$assets/$file")
done
previous_bundle=''
previous_files=()
if (( upgrade )); then
    previous_version=$(jq -er '.version' "$previous_receipt" 2>/dev/null) || fail 'invalid previous receipt'
    release_key "$previous_version" > /dev/null || fail 'invalid previous receipt'
    previous_bundle="concord-selfhost-$previous_version"
    for file in "$previous_bundle.tar.gz" selfhost-manifest.json SHA256SUMS \
        "concord-selfhost-v$previous_version.cdx.json"; do
        [[ -f $previous_assets/$file && ! -L $previous_assets/$file ]] || fail 'verified previous asset unavailable'
        previous_files+=("$previous_assets/$file")
    done
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
mapfile -t docker_packages < "$repo/.github/ci/docker-engine-packages.lock"
package_names=(docker-ce docker-ce-cli docker-ce-rootless-extras containerd.io docker-buildx-plugin docker-compose-plugin)
[[ ${#docker_packages[@]} == "${#package_names[@]}" ]] || fail 'invalid Docker package lock'
for i in "${!package_names[@]}"; do
    pin=${docker_packages[$i]#*=}
    [[ ${docker_packages[$i]} == "${package_names[$i]}=$pin" && $pin =~ ^[0-9][0-9A-Za-z.+:~_-]*$ ]] \
        || fail 'invalid Docker package pin'
done

[[ $(qemu-img info --output=json -f qcow2 "$image" 2>/dev/null | jq -r '
    select(.format == "qcow2" and (has("backing-filename") | not) and
      (."format-specific".data."data-file" // "") == "") | .format
') == qcow2 ]] || fail 'standalone qcow2 cloud image required'
scratch=$(mktemp -d /tmp/concord-acceptance-guest.XXXXXXXX)
machine="$scratch/machine"
mkdir -m 0700 -- "$machine"
guest_pid=''
guest_launch_requested=0
guest_user=''
guest_uid=''
guest_gid=''
firewall_table=''
guest_account_busy() {
    local status=0
    # Use a distinct result for an empty list; a failed privileged probe is not proof of teardown.
    sudo -n sh -c 'pgrep -u "$1" >/dev/null; [ "$?" != 1 ] || exit 42' sh "$guest_uid" \
        >/dev/null 2>&1 || status=$?
    [[ $status != 42 ]]
}
stop_guest_starter() {
    local attempt
    [[ $guest_pid =~ ^[1-9][0-9]*$ ]] || return 1
    : > "$scratch/stop-guest" || return 1
    for ((attempt = 0; attempt < 20; attempt++)); do
        if [[ -f $scratch/starter-reaped && ! -L $scratch/starter-reaped && ! -e /proc/$guest_pid ]]; then
            # Bash has collected the supervisor by this point. Consume its job status.
            wait "$guest_pid" 2>/dev/null || true
            return 0
        fi
        sleep 1
    done
    return 1
}

cleanup() {
    local status=$? attempt
    trap - EXIT
    trap '' HUP INT TERM
    if (( guest_launch_requested )); then
        stop_guest_starter || fail 'guest starter teardown unverified; isolation retained until runner disposal'
        sudo -n pkill -TERM -u "$guest_uid" 2>/dev/null || true
        for ((attempt = 0; attempt < 5; attempt++)); do
            guest_account_busy || break
            sleep 1
        done
        if guest_account_busy; then
            sudo -n pkill -KILL -u "$guest_uid" 2>/dev/null || true
            for ((attempt = 0; attempt < 5; attempt++)); do
                guest_account_busy || break
                sleep 1
            done
        fi
        if guest_account_busy; then
            fail 'guest teardown unverified; isolation retained until runner disposal'
        fi
    fi
    if [[ -n $firewall_table ]]; then
        sudo -n nft delete table inet "$firewall_table" || fail 'temporary firewall cleanup failed'
    fi
    if [[ -n $guest_user ]]; then
        sudo -n userdel "$guest_user" || fail 'guest account cleanup failed'
    fi
    rm -rf -- "$scratch"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

ssh-keygen -q -t ed25519 -N '' -f "$scratch/client-key"
ssh-keygen -q -t ed25519 -N '' -f "$scratch/guest-host-key"
# cloud-init accepts JSON as YAML. The seed carries only disposable guest keys.
{
    printf '#cloud-config\n'
    jq -n --rawfile client "$scratch/client-key.pub" \
        --rawfile host "$scratch/guest-host-key" --rawfile public "$scratch/guest-host-key.pub" '
        {
          users: [{name:"qa", shell:"/bin/bash", lock_passwd:true,
                   sudo:"ALL=(ALL) NOPASSWD:ALL", ssh_authorized_keys:[($client|rtrimstr("\n"))]}],
          disable_root:true, ssh_pwauth:false, ssh_deletekeys:true,
          ssh_keys:{ed25519_private:$host, ed25519_public:$public}, ssh_quiet_keygen:true
        }'
} > "$scratch/user-data"
printf 'instance-id: concord-disposable-acceptance\nlocal-hostname: concord-acceptance\n' > "$scratch/meta-data"
cat > "$scratch/network-config" <<'NETWORK'
version: 2
renderer: networkd
ethernets:
  guestnic:
    match:
      macaddress: "52:54:00:00:74:01"
    dhcp4: true
    dhcp4-overrides:
      use-dns: false
      use-domains: false
    dhcp6: false
    accept-ra: false
    link-local: []
    nameservers:
      addresses: [1.1.1.1, 9.9.9.9]
NETWORK
cloud-localds --network-config="$scratch/network-config" \
    "$machine/seed.img" "$scratch/user-data" "$scratch/meta-data" > "$scratch/cloud-init.log" 2>&1 \
    || fail 'cloud-init seed creation failed'
# Copy the verified backing image into the private VM directory. The guest UID
# needs no ACL on any runner workspace path or shared image cache.
cp --reflink=auto --sparse=always -- "$image" "$machine/backing.qcow2" || fail 'private backing image copy failed'
qemu-img create -f qcow2 -F qcow2 -b "$machine/backing.qcow2" "$machine/root.qcow2" 40G > "$scratch/qemu-img.log" 2>&1 \
    || fail 'fresh disk creation failed'

port=$(python3 -I - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
)
printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d ' ' -f 1,2 "$scratch/guest-host-key.pub")" > "$scratch/known_hosts"

suffix=${scratch##*.}
guest_user_name="concordqa_${suffix,,}"
sudo -n useradd --system --no-create-home --no-user-group --gid nogroup \
    --home-dir /nonexistent --shell /usr/sbin/nologin "$guest_user_name" \
    || fail 'temporary guest identity creation failed'
guest_user=$guest_user_name
guest_uid=$(id -u "$guest_user") || fail 'temporary guest identity unavailable'
[[ $guest_uid =~ ^[1-9][0-9]*$ && $guest_uid != "$EUID" ]] || fail 'invalid temporary guest identity'
if [[ $guest_accelerator == kvm ]]; then
    guest_gid=$(id -g "$guest_user") || fail 'temporary guest primary group unavailable'
    [[ $guest_gid =~ ^[1-9][0-9]*$ && $guest_gid != "$kvm_gid" && $(id -gn "$guest_user") == nogroup ]] \
        || fail 'invalid temporary guest primary group'
fi

# slirp opens its outward sockets as the QEMU UID. Use an atomic, UID-scoped
# OUTPUT chain after conntrack and destination NAT. Deny runner-local routes,
# including public addresses assigned to the runner, and non-public destinations.
# The only admitted local traffic is a reply on the outer runner's SSH connection.
table="concordqa_${suffix,,}"
cat > "$scratch/guest-egress.nft" <<NFT
create table inet $table
table inet $table {
    set blocked_ipv4 {
        type ipv4_addr
        flags interval
        elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            168.63.129.16, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24,
            192.31.196.0/24, 192.52.193.0/24, 192.88.99.0/24, 192.168.0.0/16,
            192.175.48.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24,
            224.0.0.0/4, 240.0.0.0/4 }
    }
    chain output {
        type filter hook output priority -10; policy accept;
        meta skuid $guest_uid jump guest_egress
    }
    chain guest_egress {
        meta nfproto != ipv4 drop
        ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport $port ct direction reply ct state established accept
        oifname "lo" drop
        fib daddr type { local, broadcast, multicast } drop
        ip daddr @blocked_ipv4 drop
        ct state established accept
        ip daddr { 1.1.1.1, 9.9.9.9 } udp dport 53 ct state new accept
        ip daddr { 1.1.1.1, 9.9.9.9 } tcp dport 53 ct state new accept
        tcp dport { 80, 443 } ct state new accept
        drop
    }
}
NFT
# shellcheck disable=SC2024 # Keep the diagnostic in the runner's private directory.
sudo -n nft -f "$scratch/guest-egress.nft" > "$scratch/nft.log" 2>&1 || fail 'scoped guest firewall failed'
firewall_table=$table
if ! sudo -n setfacl -m "u:$guest_uid:--x" "$scratch" "$machine" \
    || ! sudo -n setfacl -m "u:$guest_uid:r--" "$machine/backing.qcow2" "$machine/seed.img" \
    || ! sudo -n setfacl -m "u:$guest_uid:rw-" "$machine/root.qcow2"; then
    fail 'private machine ACL setup failed'
fi
# The exact beta exhausted 6 GiB during creation of the Docker UDP publications.
readonly guest_memory_mib=12288
readonly runner_reserve_mib=2048
if ! awk -v guest_mib="$guest_memory_mib" -v reserve_mib="$runner_reserve_mib" '
    BEGIN { minimum_kib = (guest_mib + reserve_mib) * 1024 }
    /^MemAvailable:/ { sufficient = $2 ~ /^[0-9]+$/ && $3 == "kB" && $2 >= minimum_kib }
    END { exit !sufficient }
' /proc/meminfo; then
    fail 'insufficient runner memory for the acceptance guest'
fi
supervise_guest() {
    sudo -n -- python3 -I - "$scratch" "$guest_accelerator" "$@" <<'SUPERVISOR'
from pathlib import Path
import os
import signal
import subprocess
import sys
import time

scratch = Path(sys.argv[1])
accelerator = sys.argv[2]
stopping = False


def request_stop(_signum, _frame):
    global stopping
    stopping = True


for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(sig, request_stop)
# Keep an exited direct child waitable until this supervisor reaps it.
signal.signal(signal.SIGCHLD, signal.SIG_DFL)
os.umask(0o077)
stop = scratch / "stop-guest"
if not stopping and not stop.exists():
    # This privileged supervisor owns the starter and holds its pidfd until wait()
    # has collected it. The launcher's scratch directory is not writable by the guest.
    starter = subprocess.Popen(sys.argv[3:], stdin=subprocess.DEVNULL)
    pidfd = None
    try:
        pidfd = os.pidfd_open(starter.pid)
        with (scratch / "starter-supervised").open("xb"):
            pass
    except (AttributeError, OSError):
        stopping = True
    try:
        while (status := starter.poll()) is None:
            if stopping or stop.exists():
                if pidfd is None:
                    # Only this thread can reap its direct child. An exited child
                    # stays waitable, preventing PID reuse until Popen records it.
                    starter.terminate()
                else:
                    try:
                        signal.pidfd_send_signal(pidfd, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                status = starter.wait(timeout=10)
                break
            time.sleep(0.2)
    finally:
        if pidfd is not None:
            os.close(pidfd)

    # An abnormally killed sudo may have left a privileged monitor behind.
    # Retain the runner isolation unless sudo completed its normal child wait.
    if accelerator == "tcg" and status < 0:
        raise SystemExit(1)

# Written only after the starter is definitively reaped or was never created.
with (scratch / "starter-reaped").open("xb"):
    pass
SUPERVISOR
}

start_guest() {
    local launcher=(sudo -n -u "$guest_user" --)
    local accelerator=(-accel "tcg,thread=multi" -cpu max)
    if [[ $guest_accelerator == kvm ]]; then
        launcher=(/usr/bin/setpriv --reuid "$guest_uid" --regid "$guest_gid" --groups "$kvm_gid"
            --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs --)
        accelerator=(-accel kvm -cpu host)
    fi
    printf 'Acceptance guest accelerator: %s\n' "$guest_accelerator"
    guest_launch_requested=1
    # No host directories, environment, agent socket, or external listener are connected.
    supervise_guest "${launcher[@]}" env -i PATH=/usr/bin:/bin LANG=C.UTF-8 qemu-system-x86_64 \
        "${accelerator[@]}" -smp 4 -m "$guest_memory_mib" -display none -monitor none \
        -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
        -serial stdio -no-reboot \
        -drive "if=virtio,format=qcow2,file=$machine/root.qcow2" \
        -drive "if=virtio,format=raw,readonly=on,file=$machine/seed.img" \
        -nic "user,model=virtio-net-pci,mac=52:54:00:00:74:01,ipv6=off,hostfwd=tcp:127.0.0.1:$port-:22" \
        > "$scratch/qemu.log" 2>&1 &
    guest_pid=$!
}

# Defer a signal until the background child's handle has been recorded.
launch_status=0
trap 'launch_status=129' HUP
trap 'launch_status=130' INT
trap 'launch_status=143' TERM
start_guest
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
(( launch_status == 0 )) || exit "$launch_status"

# The guest can stop answering while Docker opens or closes 2,000 UDP ports.
# Two minutes of silence end the connection, not 15 seconds.
options=(-F /dev/null -i "$scratch/client-key" -o IdentitiesOnly=yes -o IdentityAgent=none
    -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$scratch/known_hosts"
    -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=3
    -o ServerAliveInterval=5 -o ServerAliveCountMax=24
    -o ForwardAgent=no -o ForwardX11=no -o LogLevel=ERROR)
guest=qa@127.0.0.1
remote=(ssh "${options[@]}" -p "$port" "$guest")
transfer=(scp -q "${options[@]}" -P "$port")
ready=0
boot_started=$SECONDS
while (( SECONDS - boot_started < 180 )); do
    [[ -e /proc/$guest_pid && ! -e $scratch/starter-reaped ]] || fail 'QEMU guest failed to start'
    if [[ -f $scratch/starter-supervised && ! -L $scratch/starter-supervised ]] &&
        timeout 8s "${remote[@]}" true < /dev/null > "$scratch/ssh.log" 2>&1; then
        ready=1
        break
    fi
    sleep 3
done
(( ready )) || fail 'disposable guest did not boot'
timeout 2m "${remote[@]}" 'cloud-init status --wait && install -m 0700 -d /home/qa/release-assets /home/qa/previous-assets /home/qa/release-run /home/qa/release-run/stage /home/qa/release-run/run-temp/evidence' \
    < /dev/null > "$scratch/cloud-init-wait.log" 2>&1 || fail 'guest initialization failed'
timeout 2m "${transfer[@]}" "${release_files[@]}" "$guest:/home/qa/release-assets/" > "$scratch/copy.log" 2>&1 \
    || fail 'verified asset transfer failed'
timeout 30s "${transfer[@]}" "$receipt" "$guest:/home/qa/release-run/identity.json" >> "$scratch/copy.log" 2>&1 \
    || fail 'receipt transfer failed'
if (( upgrade )); then
    timeout 2m "${transfer[@]}" "${previous_files[@]}" "$guest:/home/qa/previous-assets/" >> "$scratch/copy.log" 2>&1 \
        || fail 'verified previous asset transfer failed'
    timeout 30s "${transfer[@]}" "$previous_receipt" "$guest:/home/qa/release-run/previous-identity.json" \
        >> "$scratch/copy.log" 2>&1 || fail 'previous receipt transfer failed'
fi
timeout 30s "${transfer[@]}" "$harness" "$guest:/home/qa/release-run/selfhost-acceptance.py" >> "$scratch/copy.log" 2>&1 \
    || fail 'trusted harness transfer failed'
timeout 30s "${transfer[@]}" "$repo/scripts/release/observe-selfhost-acceptance.py" "$guest:/home/qa/release-run/observe.py" \
    >> "$scratch/copy.log" 2>&1 || fail 'harness observer transfer failed'

# Arguments: bundle root, receipt file, transferred asset directory, extraction directory.
unpack_bundle() {
    timeout 2m "${remote[@]}" "bash -se -- $1 $2 $3 $4" >> "$scratch/unpack.log" 2>&1 <<'GUEST'
set -euo pipefail
umask 077
cd /home/qa/release-run
# Recheck all four verified byte identities after transfer and before extraction.
python3 -I - "$2" "$3" <<'PY'
from pathlib import Path
import hashlib
import json
import sys

identity = json.loads(Path(sys.argv[1]).read_bytes())
root = Path(sys.argv[2])
names = {
    "archive": (f"concord-selfhost-{identity['version']}.tar.gz", "bundle_sha256"),
    "manifest": ("selfhost-manifest.json", "manifest_sha256"),
    "sums": ("SHA256SUMS", "sums_sha256"),
    "sbom": (f"concord-selfhost-{identity['tag']}.cdx.json", "sbom_sha256"),
}
for kind, (name, digest) in names.items():
    path = root / name
    if Path(identity[f"{kind}_path"]) != path or path.is_symlink() or not path.is_file():
        raise SystemExit(1)
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != identity[digest]:
            raise SystemExit(1)
PY
cd "$4"
[[ ! -e $1 && ! -L $1 ]]
# The trusted outer verifier checked the archive inventory and permitted modes.
# Implicit archive directories need normal traversal modes for runtime bind mounts.
(umask 022; tar --extract --gzip --same-permissions --no-same-owner --file "$3/$1.tar.gz")
[[ -d $1 && ! -L $1 && ! -e $1/.env && ! -L $1/.env ]]
[[ $(stat -c %a -- "$1/infrastructure/deploy") == 755 ]]
GUEST
}

# Fresh mode installs the candidate in place. Upgrade mode installs the
# previous release in place and stages the candidate for the archive update.
if (( upgrade )); then
    unpack_bundle "$previous_bundle" previous-identity.json /home/qa/previous-assets /home/qa/release-run \
        || fail 'verified guest previous bundle extraction failed'
    unpack_bundle "$bundle" identity.json /home/qa/release-assets /home/qa/release-run/stage \
        || fail 'verified guest bundle extraction failed'
else
    unpack_bundle "$bundle" identity.json /home/qa/release-assets /home/qa/release-run \
        || fail 'verified guest bundle extraction failed'
fi

# Pins are restricted above to package names and shell-inert version characters.
mode=--fresh-host
guest_failed=0
if ! timeout 9m "${remote[@]}" "sudo -n bash -se -- ${docker_packages[*]}" > "$scratch/packages.log" 2>&1 <<'GUEST'
set -euo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(dpkg --print-architecture) == amd64 ]]
# Keep automatic local port assignments out of the media and TURN relay ranges.
python3 -I - <<'PORT_RESERVATIONS'
from pathlib import Path
import re


def parse_ports(value: str) -> set[int]:
    value = value.rstrip("\n")
    if not value:
        return set()
    ports = set()
    for item in value.split(","):
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", item)
        if match is None:
            raise SystemExit("invalid guest port reservations")
        first, last = int(match[1]), int(match[2] or match[1])
        if not 1 <= first <= last <= 65535:
            raise SystemExit("invalid guest port reservation range")
        ports.update(range(first, last + 1))
    return ports


setting = Path("/proc/sys/net/ipv4/ip_local_reserved_ports")
current = parse_ports(setting.read_text(encoding="ascii"))
expected = current | set(range(40000, 42000)) | set(range(49152, 49253))
if expected != current:
    ranges = []
    for port in sorted(expected):
        if ranges and port == ranges[-1][1] + 1:
            ranges[-1][1] = port
        else:
            ranges.append([port, port])
    value = ",".join(str(first) if first == last else f"{first}-{last}" for first, last in ranges)
    setting.write_text(value + "\n", encoding="ascii")
if parse_ports(setting.read_text(encoding="ascii")) != expected:
    raise SystemExit("guest port reservation readback failed")
PORT_RESERVATIONS

apt-get -o DPkg::Lock::Timeout=90 update -q
apt-get -o DPkg::Lock::Timeout=90 install -y -q --no-install-recommends --no-remove \
    ca-certificates curl gnupg jq logrotate nginx
systemctl stop nginx

install -m 0755 -d /etc/apt/keyrings
docker_key_dir=$(mktemp -d)
trap 'rm -rf -- "$docker_key_dir"' EXIT
curl --fail --show-error --silent --location --proto '=https' --tlsv1.2 \
    https://download.docker.com/linux/ubuntu/gpg -o "$docker_key_dir/docker.asc"
docker_primary=$(gpg --homedir "$docker_key_dir" --batch --with-colons --show-keys --fingerprint "$docker_key_dir/docker.asc" | awk -F: '
    $1 == "pub" { if (primary) exit 1; primary=1; count++; next }
    $1 == "fpr" && primary { print $10; primary=0 }
    END { if (primary || count != 1) exit 1 }
')
[[ $docker_primary == 9DC858229FC7DD38854AE2D88D81803C0EBFCD88 ]]
install -m 0644 "$docker_key_dir/docker.asc" /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<'APT'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Architectures: amd64
Signed-By: /etc/apt/keyrings/docker.asc 9DC858229FC7DD38854AE2D88D81803C0EBFCD88
APT
chmod 0644 /etc/apt/sources.list.d/docker.sources
apt-get -o DPkg::Lock::Timeout=90 update -q
apt-get -o DPkg::Lock::Timeout=90 install -y -q --no-install-recommends --no-remove "$@"
systemctl start docker
usermod -aG docker qa
GUEST
then
    mode='--blocked-prerequisite host-packages'
    guest_failed=1
fi

# Versions are restricted above, so every word below is shell-inert.
# The working directory is relative to /home/qa/release-run.
workdir=$bundle
# Two minutes above the harness's own run budget: 150 minutes for a fresh
# host, 240 for the upgrade lane (selfhost-acceptance.py).
harness_timeout=152m
if (( upgrade )); then
    harness_timeout=242m
    # A blocked host records the candidate's identity from its staged tree.
    workdir="stage/$bundle"
    if (( ! guest_failed )); then
        workdir=$previous_bundle
        mode="--upgrade-host --previous-identity /home/qa/release-run/previous-identity.json"
        mode+=" --candidate-tree /home/qa/release-run/stage/$bundle"
    fi
fi
if ! timeout "$harness_timeout" "${remote[@]}" \
    "bash -se -- $workdir $acceptance_sha $acceptance_run_id $acceptance_run_attempt $mode" \
    > "$scratch/acceptance.log" 2>&1 <<'GUEST'
set -euo pipefail
# An Ubuntu user-private group can give the login shell umask 0002. The
# packaged fallback deploy lock must not be group- or other-writable.
umask go-w
cd "/home/qa/release-run/$1"
sha=$2 run_id=$3 attempt=$4
shift 4
if [[ $1 == --fresh-host || $1 == --upgrade-host ]]; then
    containers=$(docker container ls -aq)
    volumes=$(docker volume ls -q)
    images=$(docker image ls -aq)
    [[ -z $containers && -z $volumes && -z $images ]] || exit 1
fi
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME=/home/qa USER=qa LC_ALL=C.UTF-8 \
    GITHUB_ACTIONS=true GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REPOSITORY=Concord-Voice/Self-Hosted \
    GITHUB_REF=refs/heads/main GITHUB_REF_NAME=main GITHUB_REF_PROTECTED=true \
    GITHUB_SHA="$sha" GITHUB_RUN_ID="$run_id" GITHUB_RUN_ATTEMPT="$attempt" \
    RUNNER_ENVIRONMENT=github-hosted RUNNER_OS=Linux RUNNER_TEMP=/home/qa/release-run/run-temp \
    python3 -I /home/qa/release-run/observe.py /home/qa/release-run/selfhost-acceptance.py \
    /home/qa/release-run/failure-notes "$@" \
    --bundle-identity /home/qa/release-run/identity.json \
    --evidence-dir /home/qa/release-run/run-temp/evidence
GUEST
then
    guest_status=${PIPESTATUS[0]}
    guest_failed=1
    # The log stays private, so name only how the command ended.
    case $guest_status in
        124) echo 'Guest acceptance ended: time limit reached' ;;
        255) echo 'Guest acceptance ended: connection to the guest lost' ;;
        *) printf 'Guest acceptance ended: harness exit status %d\n' "$guest_status" ;;
    esac
    if (( upgrade )); then
        # Which release was installed, and what its media plane was doing. Only
        # words from this fixed list are printed.
        # shellcheck disable=SC2016 # Expand on the guest only.
        where=$(timeout 200s "${remote[@]}" 'if test -d "/home/qa/release-run/stage/prior-'"$previous_bundle"'"; then r=candidate; else r=previous; fi
            m=$(docker ps -a --filter label=com.docker.compose.service=media-plane --format "{{.State}}") || m=unknown
            m=$(printf "%s\n" "$m" | head -n 1)
            printf "%s release, media plane %s" "$r" "${m:-absent}"' </dev/null 2>/dev/null) || where=
        [[ $where =~ ^(previous|candidate)\ release,\ media\ plane\ (absent|unknown|created|running|restarting|exited|paused|dead|removing)$ ]] \
            || where=unknown
        printf 'Guest state at the failure: %s\n' "$where"
    fi
    # The failed step, from observe-selfhost-acceptance.py. It writes fixed
    # words, numbers and lines of the public controller script only; a line in any
    # other form is dropped.
    timeout 20s "${remote[@]}" 'head -c 8192 /home/qa/release-run/failure-notes' </dev/null 2>/dev/null \
        | LC_ALL=C sed -nE "s#^((up [0-9]+ ended|check: |compose: |media: |media log: |(step|error): (voice-enforcement-rollout|rebuild): )[A-Za-z0-9 ,;:().'\$/_-]{1,280})\$#Guest failure: \1#p" | head -n 20 || true
fi

# Keep remote logs private. Only bounded, schema-checked evidence may reach upload.
# shellcheck disable=SC2016 # Expand the evidence path on the guest only.
timeout 20s "${remote[@]}" 'p=/home/qa/release-run/run-temp/evidence/evidence.json; test -f "$p" && test ! -L "$p" && exec cat -- "$p"' \
    </dev/null 2> "$scratch/read-evidence.log" | head -c 16385 > "$scratch/evidence.json" \
    || fail 'guest acceptance evidence unavailable'
if ! python3 -I - "$harness" "$receipt" "$scratch/evidence.json" "$evidence" "$guest_failed" \
    "${previous_receipt:-}" <<'PY'
from pathlib import Path
from runpy import run_path
import sys

harness, receipt_path, reported_path, destination, guest_failed, previous_path = sys.argv[1:]
trusted = run_path(harness)
try:
    encoded = Path(reported_path).read_bytes()
    if not 0 < len(encoded) <= 16384:
        raise ValueError
    identity = trusted["_unique_json"](Path(receipt_path).read_bytes())
    upgrade_schema = trusted["_UPGRADE_EVIDENCE_SCHEMA"]
    if not previous_path:
        validator = "validate_attested_success" if guest_failed == "0" else "_validate_evidence"
        schemas = {trusted["_ATTESTED_EVIDENCE_SCHEMA"]}
    elif guest_failed == "0":
        validator, schemas = "validate_upgrade_success", {upgrade_schema}
    else:
        # A blocked host or an early refusal leaves candidate-only evidence.
        validator, schemas = "_validate_evidence", {trusted["_ATTESTED_EVIDENCE_SCHEMA"], upgrade_schema}
    report = trusted[validator](trusted["_unique_json"](encoded))
    if report["schema"] not in schemas:
        raise ValueError
    for field in trusted["_ATTESTED_CLAIM_KEYS"]:
        if report[field] != identity[field]:
            raise ValueError
    if report["schema"] == upgrade_schema:
        previous = trusted["_unique_json"](Path(previous_path).read_bytes())
        for field, source in (("previous_tag", "tag"), ("previous_source_sha", "source_sha"),
                              ("previous_bundle_sha256", "bundle_sha256"),
                              ("previous_build_run_id", "build_run_id")):
            if report[field] != previous[source]:
                raise ValueError
    trusted["write_evidence"](Path(destination), report)
except (KeyError, OSError, TypeError, ValueError, trusted["AcceptanceError"]):
    raise SystemExit(1)
PY
then
    fail 'guest acceptance evidence failed validation'
fi
(( guest_failed == 0 )) || fail 'guest acceptance failed with validated evidence'
printf 'Guest acceptance passed with validated local-only evidence\n'
