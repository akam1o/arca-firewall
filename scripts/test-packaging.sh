#!/usr/bin/env bash
# Run the package maintainer scripts and the Debian changelog generator
# against a scratch root with stand-in ip, systemctl and chown commands.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/bin"

cat >"$TMP/bin/ip" <<'FAKE'
#!/bin/sh
case "$*" in
  "-4 -o route show default") cat "$FAKE_HOST/route4" ;;
  "-6 -o route show default") cat "$FAKE_HOST/route6" ;;
  *) exit 1 ;;
esac
FAKE
cat >"$TMP/bin/systemctl" <<'FAKE'
#!/bin/sh
echo "systemctl $*" >>"$FAKE_HOST/calls"
if [ "$1" = is-active ]; then
  grep -qx "$3" "$FAKE_HOST/active"
fi
FAKE
cat >"$TMP/bin/chown" <<'FAKE'
#!/bin/sh
echo "chown $*" >>"$FAKE_HOST/calls"
FAKE
cat >"$TMP/bin/sysctl" <<'FAKE'
#!/bin/sh
echo "sysctl $*" >>"$FAKE_HOST/calls"
[ ! -e "$FAKE_HOST/readonly-proc" ]
FAKE
chmod 755 "$TMP/bin/ip" "$TMP/bin/systemctl" "$TMP/bin/chown" "$TMP/bin/sysctl"

shells=(sh)
if command -v dash >/dev/null 2>&1; then
  shells+=(dash)
fi
fails=0
checks=0

# reset: a host on which the package files were just unpacked.
reset() {
  FAKE_HOST="$TMP/host"
  rm -rf "$FAKE_HOST"
  mkdir -p "$FAKE_HOST/etc/arca-firewall" "$FAKE_HOST/usr/share/arca-firewall"
  cp "$ROOT/packaging/debian/config.json" "$FAKE_HOST/usr/share/arca-firewall/config.json"
  : >"$FAKE_HOST/calls" >"$FAKE_HOST/active" >"$FAKE_HOST/route4" >"$FAKE_HOST/route6"
  export FAKE_HOST
  conf="$FAKE_HOST/etc/arca-firewall/config.json"
}

# maint <script> <args...>: run a maintainer script as dpkg would.
maint() {
  local script=$1
  shift
  : >"$FAKE_HOST/calls"
  set +e
  env PATH="$TMP/bin:$PATH" DPKG_ROOT="$FAKE_HOST" "$shell" "$ROOT/packaging/scripts/arca-firewall.$script" "$@" \
    </dev/null >"$FAKE_HOST/stdout" 2>"$FAKE_HOST/stderr"
  rc=$?
  set -e
}

bad() {
  echo "FAIL [$shell] $name: $*" >&2
  sed 's/^/  stderr: /' "$FAKE_HOST/stderr" >&2
  sed 's/^/  call: /' "$FAKE_HOST/calls" >&2
  fails=$((fails + 1))
}
status() { checks=$((checks + 1)); [ "$rc" -eq "$1" ] || bad "exit status $rc, want $1"; }
called() { checks=$((checks + 1)); grep -Fxq -- "$1" "$FAKE_HOST/calls" || bad "missing call: $1"; }
not_called() { checks=$((checks + 1)); ! grep -Fq -- "$1" "$FAKE_HOST/calls" || bad "unexpected call: $1"; }
says() { checks=$((checks + 1)); grep -Fq -- "$1" "$FAKE_HOST/stdout" "$FAKE_HOST/stderr" || bad "output lacks: $1"; }
mode() { checks=$((checks + 1)); [ "$(ls -ld "$2" | cut -c1-10)" = "$1" ] || bad "$2 is $(ls -ld "$2" | cut -c1-10), want $1"; }
interfaces() { checks=$((checks + 1)); grep -Fxq -- "  \"interfaces\": {$1}," "$conf" || bad "config interfaces are not {$1}"; }
valid_json() { checks=$((checks + 1)); python3 -c 'import json, sys; json.load(open(sys.argv[1]))' "$conf" || bad "config is not JSON"; }

for shell in "${shells[@]}"; do
  name="first install on a host with default routes"
  reset
  echo "default via 192.0.2.1 dev ens3 proto dhcp src 192.0.2.10 metric 100 " >"$FAKE_HOST/route4"
  {
    echo "default via fe80::1 dev ens3 proto ra metric 100 pref medium"
    echo "default metric 1024 pref medium\\      nexthop via fe80::2 dev bond0.100 weight 1 \\      nexthop via fe80::3 dev ens5 weight 1 "
    echo 'default via fe80::4 dev bad"name metric 2048'
  } >"$FAKE_HOST/route6"
  maint postinst configure ""
  status 0
  interfaces '"bond0.100": "mgmt", "ens3": "mgmt", "ens5": "mgmt"'
  valid_json
  mode "-rw-------" "$conf"
  mode "drwxr-x---" "$FAKE_HOST/etc/arca-firewall"
  says "it permits SSH to this host on: bond0.100 ens3 ens5"
  called "chown root:root $FAKE_HOST/etc/arca-firewall $conf"
  called "systemctl daemon-reload"
  called "sysctl -q -p $FAKE_HOST/usr/lib/sysctl.d/80-arca-firewall.conf"
  not_called "systemctl enable"
  not_called "systemctl start"
  not_called "systemctl restart"

  name="first install on a host without a default route"
  reset
  maint postinst configure ""
  status 0
  interfaces ""
  valid_json
  mode "-rw-------" "$conf"
  says "no interface in zone mgmt"
  says "before you start arca-firewalld"
  not_called "systemctl start"
  not_called "systemctl enable"

  name="install where sysctl cannot be applied"
  reset
  touch "$FAKE_HOST/readonly-proc"
  maint postinst configure ""
  status 0
  called "sysctl -q -p $FAKE_HOST/usr/lib/sysctl.d/80-arca-firewall.conf"
  called "systemctl daemon-reload"

  name="upgrade keeps the configuration"
  reset
  echo "default via 192.0.2.1 dev ens3" >"$FAKE_HOST/route4"
  echo '{"schema_version": 1, "hostname": "site-fw"}' >"$conf"
  chmod 644 "$conf"
  chmod 755 "$FAKE_HOST/etc/arca-firewall"
  echo arca-firewalld.service >"$FAKE_HOST/active"
  maint postinst configure 0.48.0
  status 0
  checks=$((checks + 1))
  [ "$(cat "$conf")" = '{"schema_version": 1, "hostname": "site-fw"}' ] || bad "configuration was rewritten"
  mode "-rw-------" "$conf"
  mode "drwxr-x---" "$FAKE_HOST/etc/arca-firewall"
  called "systemctl restart arca-firewalld.service"
  not_called "systemctl start"
  not_called "systemctl enable"

  name="failed upgrade is not configured"
  reset
  maint postinst abort-upgrade 0.48.0
  status 0
  checks=$((checks + 1))
  [ ! -e "$conf" ] || bad "configuration was created"
  not_called "chown"
  not_called "sysctl"

  name="remove stops every service"
  reset
  maint prerm remove
  status 0
  called "systemctl stop arca-firewalld.service"
  called "systemctl stop arca-firewall-vpp-ifaces.service"
  called "systemctl stop arcafw-witness.service"

  name="upgrade does not stop services"
  reset
  maint prerm upgrade 1.0.0
  status 0
  not_called "systemctl stop"
done

shell=bash
name="changelog"
maintainer="arca-firewall maintainers <maintainers@example.org>"
cat >"$TMP/CHANGELOG.md" <<'MD'
# Changelog

## [Unreleased]

- Not released.

## [2.0.0] - 2028-02-29

### Added

- A later release.

## [1.0.0] - 2027-01-01

### Changed

- First change
  continued on a second line.
* Second change.

### Fixed

- A fix.

## [0.50.0] - 2026-12-31

- Older release.

## [0.49.0] - 2026-11-30

[1.0.0]: https://example.org/v1.0.0
MD
FAKE_HOST="$TMP/host"
: >"$FAKE_HOST/calls"
cat >"$TMP/want" <<'TXT'
arca-firewall (1.0.0-1.debian12) unstable; urgency=medium

  [ Changed ]
  * First change
    continued on a second line.
  * Second change.

  [ Fixed ]
  * A fix.

 -- arca-firewall maintainers <maintainers@example.org>  Fri, 01 Jan 2027 00:00:00 +0000

arca-firewall (0.50.0) unstable; urgency=medium

  * Older release.

 -- arca-firewall maintainers <maintainers@example.org>  Thu, 31 Dec 2026 00:00:00 +0000

TXT
checks=$((checks + 1))
if ! bash "$ROOT/scripts/deb-changelog.sh" "$TMP/CHANGELOG.md" 1.0.0 1.0.0-1.debian12 "$maintainer" >"$TMP/got" 2>"$FAKE_HOST/stderr" ||
  ! diff -u "$TMP/want" "$TMP/got" >&2; then
  bad "Debian changelog differs"
fi
checks=$((checks + 1))
[ "$(bash "$ROOT/scripts/deb-changelog.sh" "$TMP/CHANGELOG.md" 2.0.0 2.0.0 "$maintainer" | tail -n 2 | head -n 1)" = \
  " -- $maintainer  Thu, 31 Dec 2026 00:00:00 +0000" ] || bad "last entry of the 2.0.0 changelog"
checks=$((checks + 1))
[ "$(bash "$ROOT/scripts/deb-changelog.sh" "$TMP/CHANGELOG.md" 2.0.0 2.0.0 "$maintainer" | sed -n 6p)" = \
  " -- $maintainer  Tue, 29 Feb 2028 00:00:00 +0000" ] || bad "leap day of the 2.0.0 changelog"
for missing in 1.0.1 0.49.0 Unreleased; do
  checks=$((checks + 1))
  if bash "$ROOT/scripts/deb-changelog.sh" "$TMP/CHANGELOG.md" "$missing" "$missing" "$maintainer" >"$TMP/got" 2>"$FAKE_HOST/stderr"; then
    bad "version $missing was accepted"
  elif [ -s "$TMP/got" ] || ! grep -Fq "version $missing" "$FAKE_HOST/stderr"; then
    bad "version $missing: no clear error"
  fi
done

# The entry of the version being packaged may carry no date; it takes the build date.
printf '## [3.0.0]\n\n- Undated release.\n\n## [2.5.0]\n\n- Undated older release.\n\n' >"$TMP/undated.md"
cat "$TMP/CHANGELOG.md" >>"$TMP/undated.md"
checks=$((checks + 1))
got=$(bash "$ROOT/scripts/deb-changelog.sh" "$TMP/undated.md" 3.0.0 3.0.0-1 "$maintainer" 2028-03-01)
[ "$(printf '%s\n' "$got" | sed -n 5p)" = " -- $maintainer  Wed, 01 Mar 2028 00:00:00 +0000" ] || bad "undated entry does not take the build date"
checks=$((checks + 1))
case $got in *"(2.5.0)"*) bad "older undated entry was printed" ;; esac
checks=$((checks + 1))
if bash "$ROOT/scripts/deb-changelog.sh" "$TMP/undated.md" 3.0.0 3.0.0-1 "$maintainer" >"$TMP/got" 2>"$FAKE_HOST/stderr"; then
  bad "undated entry was accepted without a build date"
elif [ -s "$TMP/got" ] || ! grep -Fq "has no date" "$FAKE_HOST/stderr"; then
  bad "undated entry without a build date: no clear error"
fi
# An entry longer than the 8192-byte sprintf buffer of mawk is printed whole.
{
  printf '## [4.0.0]\n\n'
  i=0
  while [ "$i" -lt 200 ]; do
    printf -- '- Change %03d with a description that fills the line up to the end.\n' "$i"
    i=$((i + 1))
  done
} >"$TMP/long.md"
checks=$((checks + 1))
got=$(bash "$ROOT/scripts/deb-changelog.sh" "$TMP/long.md" 4.0.0 4.0.0-1 "$maintainer" 2028-03-01 2>"$FAKE_HOST/stderr") || got=
[ "$(printf '%s\n' "$got" | grep -c '^  \* Change [0-9]* with a description that fills the line up to the end\.$')" = 200 ] &&
  [ "$(printf '%s\n' "$got" | tail -n 1)" = " -- $maintainer  Wed, 01 Mar 2028 00:00:00 +0000" ] ||
  bad "long changelog entry was not printed whole"
checks=$((checks + 1))
bash "$ROOT/scripts/deb-changelog.sh" "$ROOT/CHANGELOG.md" "$(cat "$ROOT/VERSION")" 0-1 "$maintainer" 2028-03-01 |
  grep -q '^  \* ' || bad "CHANGELOG.md has no usable entry for the version in VERSION"

if [ "$fails" -ne 0 ]; then
  echo "FAIL: packaging: $fails of $checks checks failed" >&2
  exit 1
fi
echo "PASS: maintainer scripts and Debian changelog (${shells[*]}; $checks checks)"
