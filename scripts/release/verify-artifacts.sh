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
  snapshot_commit=${version##*-SNAPSHOT-}
  [[ $base =~ $base_pattern && $tag == "v$base" && $snapshot_commit =~ ^[0-9a-f]{7,40}$ && $commit == "$snapshot_commit"* ]] \
      || fail 'unsupported snapshot version, tag or short commit in metadata'
  prerelease=${version#"${version%%-*}"-}
  upstream=${version%%-*}
  deb_version="$upstream~$prerelease"
  rpm_version="$upstream~${prerelease//-/_}"
else
  # A stable release is the base pattern without any prerelease tail.
  [[ $version =~ $base_pattern && $version != *-* && $tag == "v$version" ]] \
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

# BEGIN metadata checks
one_artifact() {
  local pattern=$1
  local -a matches
  # Isolate glob settings and return the path without losing any characters.
  IFS= read -r -d '' artifact < <(
    set +f
    unset GLOBIGNORE || exit 1
    shopt -u dotglob failglob nocaseglob
    shopt -s nullglob
    IFS=
    # Glob only the filename pattern so the directory is matched literally.
    # shellcheck disable=SC2206
    matches=("$dist"/$pattern)
    [[ ${#matches[@]} -eq 1 && -f ${matches[0]} ]] || exit 1
    printf '%s\0' "${matches[0]}"
  ) || fail "expected exactly one artifact matching $pattern"
}
check_checksum_manifest() {
  local manifest=$1 version=$2
  awk -v version="$version" '
    BEGIN {
      split("amd64 arm64", arches)
      split("tar.gz deb rpm", extensions)
      for (arch in arches)
        for (ext in extensions)
          expected["wirelogd_" version "_linux_" arches[arch] "." extensions[ext]] = 1
    }
    {
      hash = substr($0, 1, 64)
      name = substr($0, 67)
      if (length(hash) != 64 || hash ~ /[^[:xdigit:]]/ || substr($0, 65, 2) != "  " || !(name in expected))
        exit 1
      delete expected[name]
    }
    END { for (name in expected) exit 1 }
  ' "$manifest" || fail 'invalid checksums.txt: expected one SHA-256 entry with two spaces per release artifact'
}
check_sum() {
  local path=$1 name actual expected
  name=$(basename -- "$path")
  expected=$(awk -v name="$name" '$2 == name {print $1}' "$checksums")
  [[ $expected =~ ^[0-9a-fA-F]{64}$ ]] || fail "missing, duplicate or invalid checksum for $name"
  actual=$(sha256sum < "$path") || fail "cannot hash $name"
  [[ ${actual%% *} == "${expected,,}" ]] || fail "checksum mismatch: $name"
}
check_deb_depends() {
  local package=$1 arch=$2 raw dep found_passwd=0 found_helpers=0
  local -a tokens
  raw=$(dpkg-deb -f "$package" Depends) || fail 'cannot query Debian dependencies'
  IFS=',' read -r -a tokens <<< "${raw//$'\n'/ }"
  for dep in "${tokens[@]}"; do
    # An alternative group can be satisfied without any particular member.
    if [[ $dep == *\|* ]]; then continue; fi
    dep=${dep%%(*}
    dep="${dep#"${dep%%[![:space:]]*}"}"
    dep="${dep%"${dep##*[![:space:]]}"}"
    case $dep in
      passwd|"passwd:$arch") found_passwd=1 ;;
      init-system-helpers|"init-system-helpers:$arch") found_helpers=1 ;;
    esac
  done
  [[ $found_passwd == 1 && $found_helpers == 1 ]] \
      || fail "Debian dependencies must require passwd and init-system-helpers standalone (got: '$raw')"
}
check_field() {
  local actual expected=$1
  shift
  actual=$("$@") || fail "cannot query package metadata: $*"
  [[ $actual == "$expected" ]] || fail "wrong package metadata: $* (expected '$expected', got '$actual')"
}
normalize_paths() {
  awk '{
    n=split($0,parts,"/"); depth=0
    for (i=1;i<=n;i++) {
      if (parts[i]=="" || parts[i]==".") continue
      if (parts[i]=="..") { if (depth>0) depth--; continue }
      stack[++depth]=parts[i]
    }
    path=""; for (i=1;i<=depth;i++) path=path "/" stack[i]
    print path
  }'
}
reject_path_pattern() {
  local paths=$1 pattern=$2 message=$3 rc=0
  grep -Eq "$pattern" <<< "$paths" || rc=$?
  case $rc in
    0) fail "$message" ;;
    1) return 0 ;;
    *) fail "cannot check package paths: grep exit $rc" ;;
  esac
}
check_package_paths() {
  local paths
  paths=$(normalize_paths <<< "$1") || fail 'cannot normalize package paths'
  reject_path_pattern "$paths" "$2" "$3"
}
check_rpm_file_metadata() {
  local package=$1 path=$2 mode=${3:-100644}
  rpm -qp --qf '[%{FILENAMES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILEMODES:octal}\n]' "$package" |
    awk -F '\t' -v path="$path" -v mode="$mode" '$1 == path {count++; if ($2 != "root" || $3 != "root" || $4 != mode) bad=1} END {exit !(count == 1 && !bad)}' \
    || fail "wrong RPM owner, group or mode: $path"
}
check_deb_file_metadata() {
  local listing=$1 path=$2 mode=${3:--rw-r--r--}
  awk -v path="$path" -v mode="$mode" '
    function norm(s, a,n,i,d,stack,out) {
      n=split(s,a,"/"); d=0
      for(i=1;i<=n;i++) { if(a[i]=="" || a[i]==".") continue; if(a[i]=="..") {if(d>0)d--; continue} stack[++d]=a[i] }
      out=""; for(i=1;i<=d;i++) out=out "/" stack[i]; return out
    }
    norm($6)==norm(path) {count++; if ($1 != mode || $2 != "0/0") bad=1}
    END {exit !(count == 1 && !bad)}' <<< "$listing" \
    || fail "wrong Debian owner, group or mode: $path"
}
# END metadata checks
check_machine() {
  local binary=$1 machine=$2
  readelf -h "$binary" | grep -E "Machine:[[:space:]]*${machine}[[:space:]]*$" >/dev/null || fail "wrong ELF architecture: $binary"
}
check_file() { cmp -s -- "$1" "$2" || fail "content differs: $1 versus $2"; }
check_executable_mode() {
  local entry=$1 label=$2
  [[ $entry != *$'\n'* && $entry =~ ^-..x..x..x([[:space:]]|$) ]] \
      || fail "binary is not executable by owner, group and others: $label"
}

check_checksum_manifest "$checksums" "$version"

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
  check_field wirelogd dpkg-deb -f "$deb" Package
  check_field "$deb_version" dpkg-deb -f "$deb" Version
  check_field "$arch" dpkg-deb -f "$deb" Architecture
  check_field 'XLion <xlion@xlion.tw>' dpkg-deb -f "$deb" Maintainer
  check_field 'https://github.com/xlionjuan/wirelogd' dpkg-deb -f "$deb" Homepage
  check_field 'Wirelogd is a logging daemon for WireGuard.' dpkg-deb -f "$deb" Description
  check_deb_depends "$deb" "$arch"
  deb_files=$(dpkg-deb --fsys-tarfile "$deb" | tar -tf -) || fail 'cannot list Debian package files'
  check_package_paths "$deb_files" '^/usr/local(/|$)' "package contains /usr/local: $deb"
  check_package_paths "$deb_files" '^/etc/wirelogd/(config\.json|wirelogd\.json)(/|$)' 'unexpected Debian live or legacy config payload'
  deb_metadata=$(dpkg-deb --fsys-tarfile "$deb" | tar --numeric-owner -tvf -) || fail 'cannot list Debian package file metadata'
  check_deb_file_metadata "$deb_metadata" ./usr/bin/wirelogd -rwxr-xr-x
  check_deb_file_metadata "$deb_metadata" ./usr/lib/systemd/system/wirelogd.service
  check_deb_file_metadata "$deb_metadata" ./usr/share/wirelogd/config.json
  check_deb_file_metadata "$deb_metadata" ./usr/share/man/man1/wirelogd.1
  check_deb_file_metadata "$deb_metadata" ./usr/share/licenses/wirelogd/LICENSE
  for dir in usr usr/bin usr/lib usr/lib/systemd usr/lib/systemd/system usr/share usr/share/wirelogd usr/share/man usr/share/man/man1 usr/share/licenses usr/share/licenses/wirelogd; do
    check_deb_file_metadata "$deb_metadata" "./$dir/" drwxr-xr-x
  done
  deb_control_metadata=$(dpkg-deb --ctrl-tarfile "$deb" | tar --numeric-owner -tvf -) || fail 'cannot list Debian control file metadata'
  for script in preinst postinst postrm; do
    check_deb_file_metadata "$deb_control_metadata" "./$script" -rwxr-xr-x
  done
  mkdir -p -- "$work/deb-$arch" "$work/deb-control-$arch" "$work/rpm-$arch"
  dpkg-deb -x "$deb" "$work/deb-$arch"
  dpkg-deb -e "$deb" "$work/deb-control-$arch"
  deb_tree=$work/deb-$arch
  check_file "$deb_tree/usr/bin/wirelogd" "$work/archive-$arch"
  check_machine "$deb_tree/usr/bin/wirelogd" "$machine"
  check_file "$deb_tree/usr/lib/systemd/system/wirelogd.service" "$root/contrib/wirelogd.service"
  check_file "$deb_tree/usr/share/wirelogd/config.json" "$root/contrib/config.json"
  check_file "$deb_tree/usr/share/man/man1/wirelogd.1" "$root/man/wirelogd.1"
  check_file "$deb_tree/usr/share/licenses/wirelogd/LICENSE" "$root/LICENSE"
  [[ ! -e "$deb_tree/etc/wirelogd/wirelogd.json" && ! -e "$deb_tree/usr/lib/sysusers.d/wirelogd.conf" ]] || fail 'unexpected Debian payload'
  for pair in preinst:preinstall postinst:postinstall postrm:postremove; do
    check_file "$work/deb-control-$arch/${pair%%:*}" "$root/contrib/${pair##*:}-deb.sh"
  done
  grep -Fxq 'ExecStart=/usr/bin/wirelogd -config /etc/wirelogd/wirelogd.json' "$deb_tree/usr/lib/systemd/system/wirelogd.service" || fail 'incorrect Debian ExecStart'

  check_field wirelogd rpm -qp --qf '%{NAME}' "$rpmfile"
  check_field "$rpm_version-1" rpm -qp --qf '%{VERSION}-%{RELEASE}' "$rpmfile"
  check_field 0 rpm -qp --qf '%{EPOCHNUM}' "$rpmfile"
  check_field "$rpmarch" rpm -qp --qf '%{ARCH}' "$rpmfile"
  check_field 'https://github.com/xlionjuan/wirelogd' rpm -qp --qf '%{URL}' "$rpmfile"
  check_field 'XLion <xlion@xlion.tw>' rpm -qp --qf '%{PACKAGER}' "$rpmfile"
  check_field wirelogd rpm -qp --qf '%{BUILDHOST}' "$rpmfile"
  check_field GPLv3 rpm -qp --qf '%{LICENSE}' "$rpmfile"
  check_field 'Wirelogd is a logging daemon for WireGuard.' rpm -qp --qf '%{SUMMARY}' "$rpmfile"
  check_field 'Wirelogd is a logging daemon for WireGuard.' rpm -qp --qf '%{DESCRIPTION}' "$rpmfile"
  rpm_files=$(rpm -qpl "$rpmfile") || fail 'cannot list RPM package files'
  check_package_paths "$rpm_files" '^/usr/local(/|$)' "package contains /usr/local: $rpmfile"
  check_rpm_file_metadata "$rpmfile" /etc/wirelogd/wirelogd.json
  check_rpm_file_metadata "$rpmfile" /usr/lib/systemd/system/wirelogd.service
  check_rpm_file_metadata "$rpmfile" /usr/lib/sysusers.d/wirelogd.conf
  check_rpm_file_metadata "$rpmfile" /usr/bin/wirelogd 100755
  rpm -qp --requires "$rpmfile" | grep -Fx systemd-sysusers >/dev/null || fail 'RPM dependency systemd-sysusers missing'
  rpm -qp --requires "$rpmfile" | grep -Fx /usr/bin/getent >/dev/null || fail 'RPM dependency /usr/bin/getent missing'
  rpm -qp --qf '[%{FILENAMES} %{FILEFLAGS}\n]' "$rpmfile" | awk '$1 == "/etc/wirelogd/wirelogd.json" && $2 % 2 == 1 && int($2 / 16) % 2 == 1 {found=1} END {exit !found}' || fail 'RPM config is not config|noreplace'
  for pair in PREIN:preinstall POSTIN:postinstall PREUN:preremove POSTUN:postremove; do
    actual=$(rpm -qp --qf "%{${pair%%:*}}" "$rpmfile")
    expected=$(<"$root/contrib/${pair##*:}-rpm.sh")
    [[ $actual == "$expected" ]] || fail "RPM script differs: ${pair%%:*}"
  done
  (cd -- "$work/rpm-$arch" && rpm2cpio "$rpmfile" | cpio -id --quiet --no-absolute-filenames)
  rpm_tree=$work/rpm-$arch
  check_file "$rpm_tree/usr/bin/wirelogd" "$work/archive-$arch"
  check_machine "$rpm_tree/usr/bin/wirelogd" "$machine"
  check_file "$rpm_tree/usr/lib/systemd/system/wirelogd.service" "$root/contrib/wirelogd.service"
  check_file "$rpm_tree/etc/wirelogd/wirelogd.json" "$root/contrib/config.json"
  check_file "$rpm_tree/usr/lib/sysusers.d/wirelogd.conf" "$root/contrib/wirelogd-rpm-sysusers.conf"
  check_file "$rpm_tree/usr/share/man/man1/wirelogd.1" "$root/man/wirelogd.1"
  check_file "$rpm_tree/usr/share/licenses/wirelogd/LICENSE" "$root/LICENSE"
  [[ ! -e "$rpm_tree/usr/share/wirelogd/config.json" ]] || fail 'unexpected RPM payload'
  grep -Fxq 'ExecStart=/usr/bin/wirelogd -config /etc/wirelogd/wirelogd.json' "$rpm_tree/usr/lib/systemd/system/wirelogd.service" || fail 'incorrect RPM ExecStart'
  printf 'verified %s: tar.gz, deb, rpm\n' "$arch"
done
