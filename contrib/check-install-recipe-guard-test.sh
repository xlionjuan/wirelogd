#!/bin/sh
# Test rendered recipe guard preambles only; no deployment commands run.
set -eu
for operation in install uninstall; do
  for prefix in /usr /usr/local /opt/wl /usr/bin/wirelogd-local; do
    script=$(just --dry-run "$operation" "$prefix" 2>&1 >/dev/null)
    preamble=$(printf '%s\n' "$script" | awk '/sh contrib\/check-install-prefix.sh/ { print; found=1; exit } { print } END { if (!found) exit 1 }')
    # Refuse to execute any new pre-guard command: this test must never deploy.
    printf '%s\n' "$preamble" | while IFS= read -r line; do
      case "$line" in
        ''|'#!'*|'#'*|'set -e'|"prefix='$prefix'"|"sh contrib/check-install-prefix.sh \"\$prefix\" $operation") ;;
        *) printf 'unsafe pre-guard line: %s\n' "$line" >&2; exit 1 ;;
      esac
    done
    status=0
    output=$(printf '%s\n' "$preamble" "printf '%s\\n' 'REACHED_AFTER_GUARD'" | sh 2>&1) || status=$?
    if [ "$prefix" = /usr/bin/wirelogd-local ]; then
      expected="error: invalid prefix '$prefix': destination resolves within /usr/bin; pass /usr explicitly"
      [ "$status" -eq 1 ] && [ "$output" = "$expected" ] || { printf 'FAIL %s %s: %s %s\n' "$operation" "$prefix" "$status" "$output" >&2; exit 1; }
    else
      [ "$status" -eq 0 ] && [ "$output" = REACHED_AFTER_GUARD ] || { printf 'FAIL %s %s: %s %s\n' "$operation" "$prefix" "$status" "$output" >&2; exit 1; }
    fi
    printf 'PASS rendered %s preamble %s\n' "$operation" "$prefix"
  done
done
