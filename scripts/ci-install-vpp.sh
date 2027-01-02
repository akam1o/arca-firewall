#!/usr/bin/env bash
# Install the pinned VPP 26.10 packages. Run only in a disposable Debian CI
# container: it replaces sysctl with a stub and installs packages as root.
#
# FD.io publishes VPP 26.10 for Debian 12 (bookworm) only, so Debian 13 installs
# the same bookworm builds. On Debian 12 apt verifies the repository with the
# packagecloud key whose fingerprint is given in FDIO_KEY_FINGERPRINT. Debian 13
# apt (sqv) rejects that key because its self-signatures use SHA-1, so there the
# package files are fetched directly. On both, every package file must match
# scripts/vpp-packages.sha256 before it is installed.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO=https://packagecloud.io/fdio/release
PINS="$ROOT/scripts/vpp-packages.sha256"
export DEBIAN_FRONTEND=noninteractive

fail() { echo "error: $*" >&2; exit 1; }

# shellcheck disable=SC1091
codename="$(. /etc/os-release; echo "${VERSION_CODENAME:-}")"
mapfile -t paths < <(awk '{print $2}' "$PINS")
[ "${#paths[@]}" -gt 0 ] || fail "$PINS lists no packages"

# Unprivileged CI containers cannot apply sysctl settings; the VPP postinst
# applies /etc/sysctl.d/80-vpp.conf and would abort without this stub.
for s in /usr/sbin/sysctl /sbin/sysctl; do
  [ -e "$s" ] || continue
  [ -e "$s.real" ] || mv "$s" "$s.real"
  printf '#!/bin/sh\nexit 0\n' >"$s"
  chmod +x "$s"
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
case "$codename" in
  bookworm)
    [ -n "${FDIO_KEY_FINGERPRINT:-}" ] || fail "FDIO_KEY_FINGERPRINT is not set"
    apt-get install -y gnupg
    export GNUPGHOME="$tmp/gnupg"
    mkdir -m 700 "$GNUPGHOME"
    curl -fsSL "$REPO/gpgkey" -o fdio.asc
    found="$(gpg --show-keys --with-colons fdio.asc | awk -F: '$1 == "pub" {primary = 1} $1 == "fpr" && primary {print $10; primary = 0}')"
    [ "$found" = "$FDIO_KEY_FINGERPRINT" ] ||
      fail "the FD.io repository key is '$found', expected '$FDIO_KEY_FINGERPRINT'"
    gpg --dearmor <fdio.asc >/usr/share/keyrings/fdio-release.gpg
    echo "deb [signed-by=/usr/share/keyrings/fdio-release.gpg] $REPO/debian/ bookworm main" >/etc/apt/sources.list.d/fdio.list
    apt-get update
    for path in "${paths[@]}"; do
      file="${path##*/}"
      apt-get download "${file%%_*}=$(cut -d_ -f2 <<<"$file")"
    done
    ;;
  trixie)
    for path in "${paths[@]}"; do
      curl -fsSLO "$REPO/debian/$path"
    done
    ;;
  *)
    fail "unsupported Debian release '$codename'"
    ;;
esac

debs=()
while read -r sum path; do
  file="${path##*/}"
  [ -f "$file" ] || fail "$file was not downloaded"
  echo "$sum  $file" | sha256sum -c -
  debs+=("./$file")
done <"$PINS"
apt-get install -y "${debs[@]}"
