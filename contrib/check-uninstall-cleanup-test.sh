#!/bin/sh
# File cleanup during uninstall must complete even when the systemd
# manager fails the daemon-reload; the manager error is reported after
# the files are removed, not before them.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-uninstall-cleanup.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
script=$(just --dry-run uninstall 2>&1 >/dev/null)
[ -n "$script" ]
prefix=$work/prefix
etc=$work/etc
run=$work/run
script=$(printf '%s\n' "$script" \
  | sed -e "s|/usr/local|$prefix|g" \
        -e "s|/etc/systemd/system/wirelogd.service|$etc/systemd/system/wirelogd.service|g" \
        -e "s|/run/systemd/system|$run/systemd/system|g")
mkdir -p "$work/bin"
cat > "$work/bin/systemctl" <<'EOF'
#!/bin/sh
case "$1" in
  daemon-reload) exit 42 ;;
  *) exit 0 ;;
esac
EOF
chmod 0755 "$work/bin/systemctl"
mkdir -p "$prefix/bin" "$prefix/share/man/man1" "$prefix/share/wirelogd" \
  "$etc/systemd/system" "$run/systemd/system"
printf '#!/bin/sh\n' > "$prefix/bin/wirelogd"
cp man/wirelogd.1 "$prefix/share/man/man1/wirelogd.1"
cp contrib/config.json "$prefix/share/wirelogd/config.json"
printf '[Unit]\nDescription=wirelogd\n' > "$etc/systemd/system/wirelogd.service"
status=0
output=$(PATH="$work/bin:$PATH" sh -c "$script" 2>&1) || status=$?
failed=0
if [ "$status" -ne 42 ]; then
  printf 'FAIL uninstall exit %s (manager failure must be reported): %s\n' "$status" "$output" >&2
  failed=1
fi
for file in \
  "$etc/systemd/system/wirelogd.service" \
  "$prefix/bin/wirelogd" \
  "$prefix/share/man/man1/wirelogd.1" \
  "$prefix/share/wirelogd/config.json"; do
  if [ -e "$file" ] || [ -L "$file" ]; then
    printf 'FAIL uninstall left %s behind after the manager failure\n' "$file" >&2
    failed=1
  fi
done
if [ "$failed" -eq 0 ]; then
  printf 'PASS uninstall completes file cleanup before reporting the manager failure\n'
fi
exit "$failed"
