#!/usr/bin/env bash
# Isolated tests of the verifier's metadata checks; no package is installed.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
# Extract the checks to avoid running the verifier's main program.
# shellcheck disable=SC1090
source <(awk '/^# BEGIN metadata checks$/ {copy=1; next} /^# END metadata checks$/ {copy=0} copy' "$root/scripts/release/verify-artifacts.sh")
fail() { printf '%s\n' "$*" >&2; exit 1; }
command -v check_field >/dev/null || fail 'missing package field check'
command -v check_package_paths >/dev/null || fail 'missing package path check'
command -v check_rpm_file_metadata >/dev/null || fail 'missing RPM file metadata check'

expect_ok() { if ! ( "$@" ) >/dev/null 2>&1; then echo "unexpected rejection: $*" >&2; exit 1; fi; }
expect_bad() { if ( "$@" ) >/dev/null 2>&1; then echo "unexpected acceptance: $*" >&2; exit 1; fi; }

deb_config_pattern='^/etc/wirelogd/(config\.json|wirelogd\.json)(/|$)'
usr_local_pattern='^/usr/local(/|$)'
expect_ok check_package_paths $'./usr/share/wirelogd/config.json\n./usr/bin/wirelogd' "$deb_config_pattern" fixture
expect_bad check_package_paths './etc/wirelogd/config.json' "$deb_config_pattern" fixture
expect_bad check_package_paths './etc/wirelogd/wirelogd.json' "$deb_config_pattern" fixture
expect_bad check_package_paths './etc/wirelogd/config.json/' "$deb_config_pattern" fixture
expect_bad check_package_paths './etc/wirelogd/config.json/child' "$deb_config_pattern" fixture
expect_bad check_package_paths './etc/wirelogd/wirelogd.json/' "$deb_config_pattern" fixture
expect_bad check_package_paths './etc/wirelogd/wirelogd.json/child' "$deb_config_pattern" fixture
expect_bad check_package_paths './etc/wirelogd/./config.json' "$deb_config_pattern" fixture
expect_bad check_package_paths './etc/wirelogd/x/../config.json' "$deb_config_pattern" fixture
expect_bad check_package_paths './usr/./local/bin/wirelogd' "$usr_local_pattern" fixture
expect_ok check_package_paths './etc/wirelogd/config.json.backup' "$deb_config_pattern" fixture
expect_ok check_package_paths './etc/wirelogd/config.json.backup/child' "$deb_config_pattern" fixture

# Mock the rpm query output, including missing, duplicated, and altered entries.
# The extracted verifier helper invokes this function indirectly.
# shellcheck disable=SC2329
rpm() {
  [[ $# == 4 && $1 == -qp && $2 == --qf && $3 == '[%{FILENAMES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILEMODES:octal}\n]' && $4 == fixture.rpm ]] || return 1
  printf '%s\n' "$rpm_fixture"
}
path=/etc/wirelogd/wirelogd.json
rpm_fixture=$'/etc/wirelogd/wirelogd.json\troot\troot\t100644'
expect_ok check_rpm_file_metadata fixture.rpm "$path"
rpm_fixture=$'/etc/wirelogd/wirelogd.json\tadmin\troot\t100644'
expect_bad check_rpm_file_metadata fixture.rpm "$path"
rpm_fixture=$'/etc/wirelogd/wirelogd.json\troot\tadmin\t100644'
expect_bad check_rpm_file_metadata fixture.rpm "$path"
rpm_fixture=$'/etc/wirelogd/wirelogd.json\troot\troot\t100666'
expect_bad check_rpm_file_metadata fixture.rpm "$path"
rpm_fixture=$'/etc/wirelogd/wirelogd.json\troot\troot\t120777'
expect_bad check_rpm_file_metadata fixture.rpm "$path"
rpm_fixture=$'/etc/wirelogd/wirelogd.json\troot\troot\t100644\n/etc/wirelogd/wirelogd.json\troot\troot\t100644'
expect_bad check_rpm_file_metadata fixture.rpm "$path"
rpm_fixture=''
expect_bad check_rpm_file_metadata fixture.rpm "$path"
path=/usr/lib/systemd/system/wirelogd.service
rpm_fixture=$'/usr/lib/systemd/system/wirelogd.service\troot\troot\t100644'
expect_ok check_rpm_file_metadata fixture.rpm "$path"
rpm_fixture=$'/usr/lib/systemd/system/wirelogd.service\troot\troot\t100755'
expect_bad check_rpm_file_metadata fixture.rpm "$path"
path=/usr/bin/wirelogd
rpm_fixture=$'/usr/bin/wirelogd\troot\troot\t100755'
expect_ok check_rpm_file_metadata fixture.rpm "$path" 100755
rpm_fixture=$'/usr/bin/wirelogd\troot\troot\t100777'
expect_bad check_rpm_file_metadata fixture.rpm "$path" 100755
rpm_fixture=$'/usr/bin/wirelogd\troot\troot\t104755'
expect_bad check_rpm_file_metadata fixture.rpm "$path" 100755
path=/usr/lib/sysusers.d/wirelogd.conf
rpm_fixture=$'/usr/lib/sysusers.d/wirelogd.conf\troot\troot\t100644'
expect_ok check_rpm_file_metadata fixture.rpm "$path"
rpm_fixture=$'/usr/lib/sysusers.d/wirelogd.conf\troot\troot\t100666'
expect_bad check_rpm_file_metadata fixture.rpm "$path"
command -v check_deb_file_metadata >/dev/null || fail 'missing Debian file metadata check'
path=./usr/lib/systemd/system/wirelogd.service
deb_fixture='-rw-r--r-- 0/0 123 2026-01-01 00:00 ./usr/lib/systemd/system/wirelogd.service'
expect_ok check_deb_file_metadata "$deb_fixture" "$path"
expect_bad check_deb_file_metadata "${deb_fixture/0\/0/1\/0}" "$path"
expect_bad check_deb_file_metadata "${deb_fixture/0\/0/0\/1}" "$path"
expect_bad check_deb_file_metadata "${deb_fixture/-rw-r--r--/-rw-rw-rw-}" "$path"
expect_bad check_deb_file_metadata "${deb_fixture/-rw-r--r--/lrwxrwxrwx}" "$path"
expect_bad check_deb_file_metadata '' "$path"
expect_bad check_deb_file_metadata "$deb_fixture"$'\n'"$deb_fixture" "$path"
expect_bad check_deb_file_metadata "$deb_fixture"$'\n''lrwxrwxrwx 0/0 0 2026-01-01 00:00 ./usr/lib/systemd/system/wirelogd.service -> target' "$path"
expect_bad check_deb_file_metadata "$deb_fixture"$'\n''hrw-r--r-- 0/0 0 2026-01-01 00:00 ./usr/lib/systemd/system/wirelogd.service link to target' "$path"
expect_bad check_deb_file_metadata "$deb_fixture"$'\n''-rw-r--r-- 0/0 123 2026-01-01 00:00 ./usr/lib/systemd/./system/wirelogd.service' "$path"
path=./usr/share/wirelogd/config.json
deb_fixture='-rw-r--r-- 0/0 123 2026-01-01 00:00 ./usr/share/wirelogd/config.json'
expect_ok check_deb_file_metadata "$deb_fixture" "$path"
expect_bad check_deb_file_metadata "${deb_fixture/-rw-r--r--/-rw-rw-rw-}" "$path"
expect_ok check_deb_file_metadata '-rwxr-xr-x 0/0 123 2026-01-01 00:00 ./usr/bin/wirelogd' ./usr/bin/wirelogd -rwxr-xr-x
expect_bad check_deb_file_metadata '-rwxrwxrwx 0/0 123 2026-01-01 00:00 ./usr/bin/wirelogd' ./usr/bin/wirelogd -rwxr-xr-x
expect_ok check_deb_file_metadata 'drwxr-xr-x 0/0 0 2026-01-01 00:00 ./usr/share/wirelogd/' ./usr/share/wirelogd/ drwxr-xr-x
expect_bad check_deb_file_metadata 'drwx------ 0/0 0 2026-01-01 00:00 ./usr/share/wirelogd/' ./usr/share/wirelogd/ drwxr-xr-x

# Strict checksums.txt manifest: every line is <64-hex><two spaces><filename>
# and the six expected artifact filenames each appear exactly once.
command -v check_checksum_manifest >/dev/null || fail 'missing checksum manifest check'
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-metadata.XXXXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
checksums=$work/checksums.txt
fixture_version=1.2.3
h=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
archive_name=wirelogd_${fixture_version}_linux_amd64.tar.gz
lines=(
  "$h  $archive_name"
  "$h  wirelogd_${fixture_version}_linux_amd64.deb"
  "$h  wirelogd_${fixture_version}_linux_amd64.rpm"
  "$h  wirelogd_${fixture_version}_linux_arm64.tar.gz"
  "$h  wirelogd_${fixture_version}_linux_arm64.deb"
  "$h  wirelogd_${fixture_version}_linux_arm64.rpm"
)
manifest_with() {
  local index=$1 value=$2
  local -a copy=("${lines[@]}")
  copy[index]=$value
  printf '%s\n' "${copy[@]}" > "$checksums"
}
printf '%s\n' "${lines[@]}" > "$checksums"
expect_ok check_checksum_manifest "$checksums" "$fixture_version"
printf '%s\n' "${lines[@]:1}" "${h^^}  $archive_name" > "$checksums"
expect_ok check_checksum_manifest "$checksums" "$fixture_version"
for invalid_line in "$h  $archive_name  extra-field" "$h $archive_name" "$h   $archive_name" \
  "$h"$'\t '"$archive_name" "$h  $archive_name " "abc123  $archive_name" '' \
  "$h  wirelogd_${fixture_version}_extra.txt" "${lines[1]}"; do
  manifest_with 0 "$invalid_line"
  expect_bad check_checksum_manifest "$checksums" "$fixture_version"
done
# Replace a hex digit without changing the hash length or the manifest layout.
manifest_with 0 "g${h:1}  $archive_name"
expect_bad check_checksum_manifest "$checksums" "$fixture_version"
printf '%s\n' "${lines[@]:1}" > "$checksums"
expect_bad check_checksum_manifest "$checksums" "$fixture_version"
printf '%s\n' "${lines[@]}" '' > "$checksums"
expect_bad check_checksum_manifest "$checksums" "$fixture_version"
printf '%s\n' "${lines[@]}" "${lines[0]}" > "$checksums"
expect_bad check_checksum_manifest "$checksums" "$fixture_version"
printf '%s\0\n' "${lines[0]}" > "$checksums"
printf '%s\n' "${lines[@]:1}" >> "$checksums"
expect_bad check_checksum_manifest "$checksums" "$fixture_version"

dist=$work/'dist[check]*?\literal'
mkdir -- "$dist"
pattern='wirelogd_*_linux_amd64.tar.gz'
expect_bad one_artifact "$pattern"
: > "$dist/$archive_name"
artifact=''
one_artifact "$pattern"
[[ $artifact == "$dist/$archive_name" ]] || fail 'wrong artifact path'
(
  set +e
  GLOBIGNORE=unrelated
  shopt -s nullglob failglob nocaseglob
  caller_flags=$- caller_shopt=$BASHOPTS
  one_artifact "$pattern"
  [[ $- == "$caller_flags" && $BASHOPTS == "$caller_shopt" && ${GLOBIGNORE-} == unrelated ]] \
      || fail 'artifact lookup changed caller glob or shell options'
)
manifest_with 0 "${h^^}  $archive_name"
expect_ok check_sum "$artifact"
printf '%s\n' "${lines[@]}" > "$checksums"
expect_ok check_sum "$artifact"
printf '%s\n' 'changed artifact' > "$artifact"
expect_bad check_sum "$artifact"
: > "$dist/wirelogd_other_linux_amd64.tar.gz"
expect_bad one_artifact "$pattern"

# Debian Depends: required standalone dependencies only; alternatives and
# near names must not count.
command -v check_deb_depends >/dev/null || fail 'missing Debian depends check'
# Mock the Depends query at the same boundary the verifier uses for real DEBs.
# shellcheck disable=SC2329
dpkg-deb() {
  [[ $# == 3 && $1 == -f && $2 == fixture.deb && $3 == Depends ]] || return 1
  printf '%s\n' "$depends_fixture"
  return "$depends_status"
}
depends_status=0
for depends_fixture in 'passwd, init-system-helpers' \
  'passwd:amd64, init-system-helpers' \
  'passwd, init-system-helpers:amd64 (>= 1.07~)' \
  'passwd (>= 1:4.13), init-system-helpers (>= 1.07~)' \
  $' libc6 | libc, init-system-helpers,\n passwd '; do
  expect_ok check_deb_depends fixture.deb amd64
done
depends_fixture='passwd:arm64, init-system-helpers:arm64'
expect_ok check_deb_depends fixture.deb arm64
for depends_fixture in '' 'base-passwd, other-init-system-helpers' \
  'passwd | adduser, init-system-helpers' 'adduser | passwd, init-system-helpers' \
  'passwd, init-system-helpers | systemd-sysv' 'passwd' 'init-system-helpers' \
  'passwd:arm64, init-system-helpers' 'passwd, init-system-helpers:arm64' \
  'other-passwd, init-system-helpers' 'passwd, other-init-system-helpers'; do
  expect_bad check_deb_depends fixture.deb amd64
done
depends_fixture='passwd, init-system-helpers'
depends_status=2
expect_bad check_deb_depends fixture.deb amd64

# Ensure expected stdout does not mask failed queries and grep errors.
dpkg-deb() { printf '%s\n' wirelogd; return 2; }
expect_bad check_field wirelogd dpkg-deb -f fixture.deb Package
rpm() { printf '%s\n' wirelogd; return 2; }
expect_bad check_field wirelogd rpm -qp --qf '%{NAME}' fixture.rpm
grep() { return 2; }
expect_bad check_package_paths './usr/bin/wirelogd' "$deb_config_pattern" fixture
expect_bad check_package_paths './usr/bin/wirelogd' "$usr_local_pattern" fixture
printf '%s\n' 'artifact metadata fixture tests passed'
