#!/usr/bin/env bash
# Invoked inside the runner's namespace. Do not retain an inherited fd 3 if
# opening the selected namespace fails.
set -u

check_outer_namespaces() {
    [[ $(readlink /proc/self/fd/6) == mnt:\[*\] && $(readlink /proc/self/fd/7) == net:\[*\] ]] || exit 1
    [[ ! /proc/self/fd/6 -ef /proc/thread-self/ns/mnt && ! /proc/self/fd/7 -ef /proc/thread-self/ns/net ]] || exit 1
}

mount_private_tmpfs() {
    mount --make-rprivate /
    mount --options-source disable -t tmpfs -o mode=755 tmpfs "$1"
}

# Candidate production handoff; the runner remains fail-closed.
if [[ ${1:-} == --mount-wireguard ]]; then
    set -e
    shift
    [[ $# -gt 0 ]] || { echo 'missing test binary' >&2; exit 1; }
    check_outer_namespaces
    # Only support the standard symlink layout, and reject any ambiguity.
    [[ -L /var/run && $(readlink -e -- /var/run) == /run ]] || exit 1
    [[ -d /run && ! -L /run && $(readlink -e -- /run) == /run ]] || exit 1
    mount_private_tmpfs /run
    mkdir -- /run/wireguard
    mount --options-source disable -o remount,ro /run
    exec 3</proc/thread-self/ns/net
    exec 8</proc/thread-self/ns/mnt
    exec 9</proc/thread-self/ns/net
    export E2E_NETNS_FD=3
    exec "$@"
fi

# Experimental handoff for an owned /tmp fixture only. FDs 6 and 7 are the
# outer mount and network namespaces; FDs 8 and 9 carry the inner namespaces.
if [[ ${1:-} == --mount-fixture || ${1:-} == --mount-run-fixture ]]; then
    set -e
    mode=$1
    shift
    target=${1:?missing fixture target}
    shift
    [[ $# -gt 0 ]] || { echo 'missing fixture child' >&2; exit 1; }
    # The fixture tree honors TMPDIR through E2E_FIXTURE_ROOT (default
    # /tmp): the target must sit in the reserved handoff-fixture prefix
    # under that root, never anywhere else on the system.
    [[ $target == "${E2E_FIXTURE_ROOT:-/tmp}"/wirelogd-45-handoff-fixture.*/target ]] || exit 1
    [[ -d $target && ! -L $target && $(readlink -e -- "$target") == "$target" ]] || exit 1
    # One root mapping is required: an unprivileged outer user, or the
    # root-in-user-namespace mapping the runner's own suite runs with —
    # both confine every mount to the disposable namespace. A
    # multi-range or full-range mapping (no user namespace at all) is
    # still rejected.
    read -r inside outside count rest < /proc/self/uid_map
    [[ $inside == 0 && $outside =~ ^[0-9]+$ && $count == 1 && -z ${rest:-} ]] || exit 1
    check_outer_namespaces
    mount_private_tmpfs "$target"
    if [[ $mode == --mount-run-fixture ]]; then
        mkdir -- "$target/wireguard"
    fi
    mount --options-source disable -o remount,ro "$target"
    exec 8</proc/thread-self/ns/mnt
    exec 9</proc/thread-self/ns/net
    exec "$@"
fi

namespace_path=$1
shift
exec 3<&-
if ! exec 3<"$namespace_path"; then
    echo "cannot open network namespace descriptor: $namespace_path" >&2
    exit 1
fi
export E2E_NETNS_FD=3
exec "$@"
