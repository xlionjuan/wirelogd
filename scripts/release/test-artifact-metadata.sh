#!/usr/bin/env bash
# Isolated tests of the verifier's metadata checks; no package is installed.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
# Extract only the pure checks to avoid running the verifier's main program.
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

# Ensure expected stdout does not mask failed queries and grep errors.
dpkg-deb() { printf '%s\n' wirelogd; return 2; }
expect_bad check_field wirelogd dpkg-deb -f fixture.deb Package
rpm() { printf '%s\n' wirelogd; return 2; }
expect_bad check_field wirelogd rpm -qp --qf '%{NAME}' fixture.rpm
grep() { return 2; }
expect_bad check_package_paths './usr/bin/wirelogd' "$deb_config_pattern" fixture
expect_bad check_package_paths './usr/bin/wirelogd' "$usr_local_pattern" fixture
printf '%s\n' 'artifact metadata fixture tests passed'
