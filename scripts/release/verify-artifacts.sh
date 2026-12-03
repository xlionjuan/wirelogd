#!/usr/bin/env bash
# Inspect release artifacts without installing packages; run only native -version.
set -euo pipefail
export LC_ALL=C
unset TAR_OPTIONS

fail() { printf 'release verification: %s\n' "$*" >&2; exit 1; }
for tool in awk basename chmod cmp cpio dirname dpkg-deb env git grep jq mkdir mktemp readelf rm rpm rpm2cpio sha256sum tar timeout uname; do
    command -v "$tool" >/dev/null 2>&1 || fail "required tool missing: $tool"
done
[[ $# -le 1 ]] || fail 'usage: bash scripts/release/verify-artifacts.sh [dist-directory]'
dist=${1:-dist}
[[ -d "$dist" ]] || fail "artifact directory not found: $dist"
dist=$(cd -- "$dist" && pwd -P)
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
checksums=$dist/checksums.txt
[[ -f "$checksums" ]] || fail "missing $checksums"
metadata=$dist/metadata.json
[[ -f "$metadata" ]] || fail "missing $metadata"
# GoReleaser v2.20.3 writes one object with version, tag and full commit.
jq -e -s 'length == 1 and (.[0] | type == "object" and
    (.version | type == "string" and test("^[0-9A-Za-z.+-]+$")) and
    (.tag | type == "string" and test("^v[0-9A-Za-z.+-]+$")) and
    (.commit | type == "string" and test("^[0-9a-f]{40}$")))' "$metadata" >/dev/null \
    || fail 'invalid or unsupported GoReleaser metadata'
version=$(jq -r '.version' "$metadata")
tag=$(jq -r '.tag' "$metadata")
commit=$(jq -r '.commit' "$metadata")
head_commit=$(git -C "$root" rev-parse --verify 'HEAD^{commit}') || fail 'cannot resolve HEAD'
[[ $commit == "$head_commit" ]] || fail 'metadata commit differs from HEAD'

# Accept the configured default snapshot template or a stable release only.
# nFPM v2.49.0 splits semver prerelease using ~, and RPM replaces its hyphens.
base_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$'
if [[ $version == *-SNAPSHOT-* ]]; then
    base=${version%-SNAPSHOT-*}
    short=${version##*-SNAPSHOT-}
    [[ $base =~ $base_pattern && $tag == "v$base" && $short =~ ^[0-9a-f]{7,40}$ && $commit == "$short"* ]] \
        || fail 'unsupported snapshot version, tag or short commit in metadata'
    prerelease=${version#"${version%%-*}"-}
    upstream=${version%%-*}
    deb_version="$upstream~$prerelease"
    rpm_version="$upstream~${prerelease//-/_}"
else
    [[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ && $tag == "v$version" ]] \
        || fail 'unsupported release version or tag in metadata'
    deb_version=$version
    rpm_version=$version
fi
case $(uname -m) in
    x86_64) native_arch=amd64 ;;
    aarch64) native_arch=arm64 ;;
    *) fail 'unsupported host architecture for native version check' ;;
esac
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-release.XXXXXXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf -- "$work"' EXIT

one_artifact() {
    local pattern=$1
    local -a matches
    mapfile -t matches < <(compgen -G "$dist/$pattern")
    [[ ${#matches[@]} -eq 1 && -f ${matches[0]} ]] || fail "expected exactly one artifact matching $pattern"
    artifact=${matches[0]}
}
check_sum() {
    local path=$1 name actual expected
    name=$(basename -- "$path")
    expected=$(awk -v name="$name" '$2 == name || $2 == "*" name {print $1}' "$checksums")
    [[ $expected =~ ^[0-9a-fA-F]{64}$ ]] || fail "missing, duplicate or invalid checksum for $name"
    actual=$(sha256sum -- "$path")
    [[ ${actual%% *} == "${expected,,}" ]] || fail "checksum mismatch: $name"
}
check_machine() {
    local binary=$1 machine=$2
    readelf -h "$binary" | grep -Eq "Machine:[[:space:]]*${machine}[[:space:]]*$" || fail "wrong ELF architecture: $binary"
}
check_file() { cmp -s -- "$1" "$2" || fail "content differs: $1 versus $2"; }
check_deb_field() { [[ $(dpkg-deb -f "$1" "$2") == "$3" ]] || fail "wrong Debian $2: $1"; }
check_rpm_field() { [[ $(rpm -qp --qf "$2" "$1") == "$3" ]] || fail "wrong RPM metadata: $1"; }
check_executable_mode() {
    local entry=$1 label=$2
    [[ $entry != *$'\n'* && $entry =~ ^-..x..x..x([[:space:]]|$) ]] \
        || fail "binary is not executable by owner, group and others: $label"
}
check_no_local() {
    if grep -Eq '^\.?/?usr/local(/|$)' <<< "$1"; then
        fail "package contains /usr/local: $2"
    fi
}

for arch in amd64 arm64; do
    case $arch in
        amd64) rpmarch=x86_64; machine='Advanced Micro Devices X86-64' ;;
        arm64) rpmarch=aarch64; machine=AArch64 ;;
    esac
    one_artifact "wirelogd_*_linux_${arch}.tar.gz"; archive=$artifact
    one_artifact "wirelogd_*_linux_${arch}.deb"; deb=$artifact
    one_artifact "wirelogd_*_linux_${arch}.rpm"; rpmfile=$artifact
    for file in "$archive" "$deb" "$rpmfile"; do check_sum "$file"; done
    [[ $(basename -- "$archive") == "wirelogd_${version}_linux_${arch}.tar.gz" &&
       $(basename -- "$deb") == "wirelogd_${version}_linux_${arch}.deb" &&
       $(basename -- "$rpmfile") == "wirelogd_${version}_linux_${arch}.rpm" ]] \
        || fail "artifact filename version differs from metadata: $arch"

    # Check the archive's original mode before extracting or chmodding it.
    check_executable_mode "$(tar -tvzf "$archive" wirelogd)" "$archive"
    # Run only the host-architecture binary, with default config and logging.
    tar -xOzf "$archive" wirelogd > "$work/archive-$arch"
    tar -xOzf "$archive" README.md > "$work/readme-$arch"
    tar -xOzf "$archive" LICENSE > "$work/license-$arch"
    check_file "$work/readme-$arch" "$root/README.md"
    check_file "$work/license-$arch" "$root/LICENSE"
    check_machine "$work/archive-$arch" "$machine"
    if [[ $arch == "$native_arch" ]]; then
        chmod 700 "$work/archive-$arch"
        actual=$(env -i LC_ALL=C timeout 10 "$work/archive-$arch" -version) \
            || fail "native binary -version failed: $arch"
        [[ $actual == "wirelogd version $version" ]] || fail "native binary version mismatch: $arch"
    else
        printf 'note: %s binary version behavior not executed on %s host\n' "$arch" "$native_arch"
    fi
    check_deb_field "$deb" Package wirelogd
    check_deb_field "$deb" Version "$deb_version"
    check_deb_field "$deb" Architecture "$arch"
    check_deb_field "$deb" Maintainer 'XLion <xlion@xlion.tw>'
    check_deb_field "$deb" Homepage 'https://github.com/xlionjuan/wirelogd'
    [[ $(dpkg-deb -f "$deb" Depends) == *passwd* ]] || fail 'Debian dependency passwd missing'
    [[ $(dpkg-deb -f "$deb" Depends) == *init-system-helpers* ]] || fail 'Debian dependency init-system-helpers missing'
    deb_files=$(dpkg-deb --fsys-tarfile "$deb" | tar -tf -)
    check_no_local "$deb_files" "$deb"
    deb_binary=$(dpkg-deb --fsys-tarfile "$deb" | tar -tvf - ./usr/bin/wirelogd)
    check_executable_mode "$deb_binary" "$deb"
    mkdir -p -- "$work/deb-$arch" "$work/deb-control-$arch" "$work/rpm-$arch"
    dpkg-deb -x "$deb" "$work/deb-$arch"
    dpkg-deb -e "$deb" "$work/deb-control-$arch"
    d=$work/deb-$arch
    check_file "$d/usr/bin/wirelogd" "$work/archive-$arch"
    check_machine "$d/usr/bin/wirelogd" "$machine"
    check_file "$d/lib/systemd/system/wirelogd.service" "$root/contrib/wirelogd.service"
    check_file "$d/usr/share/wirelogd/config.json" "$root/contrib/config.json"
    check_file "$d/usr/share/man/man1/wirelogd.1" "$root/man/wirelogd.1"
    check_file "$d/usr/share/licenses/wirelogd/LICENSE" "$root/LICENSE"
    [[ ! -e "$d/etc/wirelogd/wirelogd.json" && ! -e "$d/usr/lib/sysusers.d/wirelogd.conf" ]] || fail 'unexpected Debian payload'
    for pair in preinst:preinstall postinst:postinstall postrm:postremove; do
        check_file "$work/deb-control-$arch/${pair%%:*}" "$root/contrib/${pair##*:}-deb.sh"
    done
    grep -Fxq 'ExecStart=/usr/bin/wirelogd -config /etc/wirelogd/wirelogd.json' "$d/lib/systemd/system/wirelogd.service" || fail 'incorrect Debian ExecStart'

    check_rpm_field "$rpmfile" '%{NAME}' wirelogd
    check_rpm_field "$rpmfile" '%{VERSION}-%{RELEASE}' "$rpm_version-1"
    check_rpm_field "$rpmfile" '%{EPOCHNUM}' 0
    check_rpm_field "$rpmfile" '%{ARCH}' "$rpmarch"
    check_rpm_field "$rpmfile" '%{URL}' 'https://github.com/xlionjuan/wirelogd'
    check_rpm_field "$rpmfile" '%{PACKAGER}' 'XLion <xlion@xlion.tw>'
    check_rpm_field "$rpmfile" '%{BUILDHOST}' wirelogd
    rpm_files=$(rpm -qpl "$rpmfile")
    check_no_local "$rpm_files" "$rpmfile"
    rpm_binary=$(rpm -qp --qf '[%{FILENAMES} %{FILEMODES:perms}\n]' "$rpmfile" | awk '$1 == "/usr/bin/wirelogd" {print $2}')
    check_executable_mode "$rpm_binary" "$rpmfile"
    rpm -qp --requires "$rpmfile" | grep -Fxq systemd-sysusers || fail 'RPM dependency systemd-sysusers missing'
    rpm -qp --requires "$rpmfile" | grep -Fxq /usr/bin/getent || fail 'RPM dependency /usr/bin/getent missing'
    rpm -qp --qf '[%{FILENAMES} %{FILEFLAGS}\n]' "$rpmfile" | awk '$1 == "/etc/wirelogd/wirelogd.json" && $2 % 2 == 1 && int($2 / 16) % 2 == 1 {found=1} END {exit !found}' || fail 'RPM config is not config|noreplace'
    for pair in PREIN:preinstall POSTIN:postinstall PREUN:preremove POSTUN:postremove; do
        actual=$(rpm -qp --qf "%{${pair%%:*}}" "$rpmfile")
        expected=$(<"$root/contrib/${pair##*:}-rpm.sh")
        [[ $actual == "$expected" ]] || fail "RPM script differs: ${pair%%:*}"
    done
    (cd -- "$work/rpm-$arch" && rpm2cpio "$rpmfile" | cpio -id --quiet --no-absolute-filenames)
    r=$work/rpm-$arch
    check_file "$r/usr/bin/wirelogd" "$work/archive-$arch"
    check_machine "$r/usr/bin/wirelogd" "$machine"
    check_file "$r/usr/lib/systemd/system/wirelogd.service" "$root/contrib/wirelogd.service"
    check_file "$r/etc/wirelogd/wirelogd.json" "$root/contrib/config.json"
    check_file "$r/usr/lib/sysusers.d/wirelogd.conf" "$root/contrib/wirelogd-rpm-sysusers.conf"
    check_file "$r/usr/share/man/man1/wirelogd.1" "$root/man/wirelogd.1"
    check_file "$r/usr/share/licenses/wirelogd/LICENSE" "$root/LICENSE"
    [[ ! -e "$r/usr/share/wirelogd/config.json" ]] || fail 'unexpected RPM payload'
    grep -Fxq 'ExecStart=/usr/bin/wirelogd -config /etc/wirelogd/wirelogd.json' "$r/usr/lib/systemd/system/wirelogd.service" || fail 'incorrect RPM ExecStart'
    printf 'verified %s: tar.gz, deb, rpm\n' "$arch"
done
