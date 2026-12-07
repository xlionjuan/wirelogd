#!/bin/sh
# Side-effect-free guard checks; all fixtures are private to TMPDIR.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-prefix-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
ln -s /usr "$work/usr-alias"
ln -s /usr/bin "$work/bin-alias"
mkdir -p "$work/custom"
ln -s /usr/bin "$work/custom/bin"
mkdir -p "$work/safe"
ln -s "$work/safe" "$work/safe-alias"
check() {
  expected=$1; prefix=$2; operation=$3; expected_output=$4
  status=0
  output=$(sh contrib/check-install-prefix.sh "$prefix" "$operation" 2>&1) || status=$?
  expected_status=0
  if [ "$expected" = reject ]; then
    expected_status=1
  fi
  if [ "$status" -ne "$expected_status" ] || [ "$output" != "$expected_output" ]; then
    printf 'FAIL %s %s: exit %s (expected %s); output: %s (expected: %s)\n' \
      "$operation" "$prefix" "$status" "$expected_status" "$output" "$expected_output" >&2
    exit 1
  fi
  printf 'PASS %s %s: %s\n' "$operation" "$prefix" "$expected"
}
# /bin/.. resolves to / on non-merged systems and /usr when /bin is /usr/bin.
# On lookup failure, let check report the guard's actual status and diagnostic.
bin_parent_diagnostic="error: invalid prefix '/bin/..': destination resolves within /usr/bin; pass /usr explicitly"
if bin_parent=$(realpath -m -- /bin/.. 2>/dev/null); then
  if [ "$bin_parent" = / ]; then
    bin_parent_diagnostic="error: invalid prefix '/bin/..': resolves to /"
  fi
fi
for operation in install uninstall; do
  check reject /bin/.. "$operation" "$bin_parent_diagnostic"
  check reject /usr/.. "$operation" "error: invalid prefix '/usr/..': resolves to /"
  check reject /usr/..//usr "$operation" "error: invalid prefix '/usr/..//usr': destination resolves within /usr/bin; pass /usr explicitly"
  check reject "$work/usr-alias" "$operation" "error: invalid prefix '$work/usr-alias': destination resolves within /usr/bin; pass /usr explicitly"
  check reject "$work/custom" "$operation" "error: invalid prefix '$work/custom': destination resolves within /usr/bin; pass /usr explicitly"
  check reject "$work/bin-alias/.." "$operation" "error: invalid prefix '$work/bin-alias/..': destination resolves within /usr/bin; pass /usr explicitly"
  check reject / "$operation" "error: invalid prefix '/': refusing / and //-leading prefixes, which resolve into the distribution's merged /usr tree (//bin is /usr/bin)"
  check reject //bin "$operation" "error: invalid prefix '//bin': refusing / and //-leading prefixes, which resolve into the distribution's merged /usr tree (//bin is /usr/bin)"
  check reject relative "$operation" "error: invalid prefix 'relative': it must start with /"
  check reject '/usr/a&b' "$operation" "error: invalid prefix '/usr/a&b': use a non-empty absolute path of letters, digits and / . _ + -"
  check allow /usr "$operation" ''
  check allow /usr/local "$operation" ''
  check allow /usr/locality "$operation" ''
  check allow /opt/wl "$operation" ''
  check allow "$work/safe-alias" "$operation" ''
  check allow "$work/other" "$operation" ''
done
