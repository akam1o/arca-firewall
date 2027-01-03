#!/usr/bin/env bash
# Build the arca-firewall Debian package for linux/amd64.
#
# Requires Go (linux/amd64 build) and a built VPP plugin .so. By default the
# plugin is built with scripts/build-plugin.sh against the installed VPP 26.10
# development headers, or set PLUGIN_SO to an existing arca_fw_plugin.so.
#
# The package documentation carries the licenses of the linked Go modules, a
# Debian changelog made from CHANGELOG.md when that file exists (the version
# being built must have an entry) and LICENSE as the copyright file when that
# file exists. REQUIRE_LICENSE=1 makes a missing LICENSE an error.
#
# Usage: scripts/build-deb.sh [version]
# Output: dist/arca-firewall_<version>[-1.debian<major>]_amd64.deb
set -euo pipefail
# The files of the package take their modes from the build tree.
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-${VERSION:-$(cat "$ROOT/VERSION")}}"
DEB_VERSION="$VERSION"
if [[ -n ${DEBIAN_MAJOR:-} ]]; then
  [[ $DEBIAN_MAJOR =~ ^[0-9]+$ ]] || exit 2
  DEB_VERSION="${VERSION}-1.debian${DEBIAN_MAJOR}"
fi
COMMIT="${COMMIT:-$("$ROOT/scripts/build-commit.sh")}"
DIST_DIR="${DIST_DIR:-$ROOT/dist}"
PLUGIN_SO="${PLUGIN_SO:-}"
GO="${GO:-go}"

if [ ! -f "$ROOT/LICENSE" ] && [ "${REQUIRE_LICENSE:-0}" = 1 ]; then
  echo "error: $ROOT/LICENSE is missing; a release package must ship /usr/share/doc/arca-firewall/copyright" >&2
  exit 1
fi
if [ -z "$PLUGIN_SO" ]; then
  "$ROOT/scripts/build-plugin.sh" >&2
  PLUGIN_SO="$ROOT/build/arca_fw_plugin.so"
fi
if [ ! -f "$PLUGIN_SO" ]; then
  echo "error: plugin not found: $PLUGIN_SO" >&2
  exit 1
fi

STAGE="$ROOT/build/deb/arca-firewall_${VERSION}_amd64"
rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/lib/arca-firewall" \
  "$STAGE/usr/lib/x86_64-linux-gnu/vpp_plugins" \
  "$STAGE/usr/lib/systemd/system" \
  "$STAGE/usr/lib/sysctl.d" \
  "$STAGE/usr/share/arca-firewall" \
  "$STAGE/usr/share/doc/arca-firewall" \
  "$STAGE/etc/arca-firewall"
chmod 0750 "$STAGE/etc/arca-firewall"
DOC="$STAGE/usr/share/doc/arca-firewall"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" -o "$STAGE/usr/bin/arca-firewalld" "$ROOT/cmd/arca-firewalld"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" -o "$STAGE/usr/bin/arcafwctl" "$ROOT/cmd/arcafwctl"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" -o "$STAGE/usr/bin/arcafw-witness" "$ROOT/cmd/arcafw-witness"
install -m755 "$PLUGIN_SO" "$STAGE/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so"
install -m755 "$ROOT/packaging/scripts/arca-firewall-vpp-ifaces.sh" "$STAGE/usr/lib/arca-firewall/vpp-ifaces.sh"
install -m644 "$ROOT/packaging/systemd/arca-firewalld.service" "$STAGE/usr/lib/systemd/system/arca-firewalld.service"
install -m644 "$ROOT/packaging/systemd/arca-firewall-vpp-ifaces.service" "$STAGE/usr/lib/systemd/system/arca-firewall-vpp-ifaces.service"
install -m644 "$ROOT/packaging/systemd/arcafw-witness.service" "$STAGE/usr/lib/systemd/system/arcafw-witness.service"
install -m644 "$ROOT/packaging/sysctl/80-arca-firewall.conf" "$STAGE/usr/lib/sysctl.d/80-arca-firewall.conf"
install -m644 "$ROOT/packaging/debian/ha.env.example" "$DOC/ha.env.example"
install -m644 "$ROOT/packaging/debian/witness.env.example" "$DOC/witness.env.example"
install -m644 "$ROOT/packaging/debian/netconf.env.example" "$DOC/netconf.env.example"
install -m644 "$ROOT/packaging/debian/web.env.example" "$DOC/web.env.example"
install -m644 "$ROOT/configs/example.json" "$DOC/config.example.json"
# postinst creates /etc/arca-firewall/config.json from this template.
install -m644 "$ROOT/packaging/debian/config.json" "$STAGE/usr/share/arca-firewall/config.json"
cat > "$STAGE/etc/arca-firewall/vpp-ifaces.conf" <<'EOF'
# <linux-ifname> <vpp-ifname> [mac <mac>] [virtual-mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-ifname>] <address/prefix> [...]
# bond <bond-ifname> [mode <active|passive>] [mac <mac>] [virtual-mac <mac>] <address/prefix> [...]
# ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
# ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
EOF
install -m644 "$ROOT/README.md" "$DOC/README.md"
cat > "$DOC/vpp-ifaces.conf.example" <<'EOF'
# <linux-ifname> <vpp-ifname> [mac <mac>] [virtual-mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-ifname>] <address/prefix> [...]
# bond <bond-ifname> [mode <active|passive>] [mac <mac>] [virtual-mac <mac>] <address/prefix> [...]
# ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
# ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
EOF
GO="$GO" "$ROOT/scripts/third-party-notices.sh" >"$DOC/THIRD-PARTY-NOTICES"
if [ -f "$ROOT/LICENSE" ]; then
  install -m644 "$ROOT/LICENSE" "$DOC/copyright"
fi
if [ -f "$ROOT/CHANGELOG.md" ]; then
  "$ROOT/scripts/deb-changelog.sh" "$ROOT/CHANGELOG.md" "$VERSION" "$DEB_VERSION" \
    "$(sed -n 's/^Maintainer: //p' "$ROOT/packaging/debian/control")" \
    "$(date -u ${SOURCE_DATE_EPOCH:+-d "@$SOURCE_DATE_EPOCH"} +%F)" | gzip -9n >"$DOC/changelog.Debian.gz"
fi
install -m644 "$ROOT/packaging/debian/control" "$STAGE/DEBIAN/control"
sed -i.bak "s/^Version: .*/Version: $DEB_VERSION/" "$STAGE/DEBIAN/control" && rm -f "$STAGE/DEBIAN/control.bak"
install -m755 "$ROOT/packaging/scripts/arca-firewall.postinst" "$STAGE/DEBIAN/postinst"
install -m755 "$ROOT/packaging/scripts/arca-firewall.prerm" "$STAGE/DEBIAN/prerm"
install -m755 "$ROOT/packaging/scripts/arca-firewall.postrm" "$STAGE/DEBIAN/postrm"
# config.json is created by postinst and rewritten by the daemon on commit,
# so it is not a conffile; dpkg never replaces or removes an existing one.
cat > "$STAGE/DEBIAN/conffiles" <<'EOF'
/etc/arca-firewall/vpp-ifaces.conf
EOF

mkdir -p "$DIST_DIR"
# Pin archive and staged file timestamps across branch and tag builds.
if [[ -n ${SOURCE_DATE_EPOCH:-} ]]; then
  find "$STAGE" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi
dpkg-deb --build --root-owner-group "$STAGE" "$DIST_DIR/arca-firewall_${DEB_VERSION}_amd64.deb" >/dev/null
echo "$DIST_DIR/arca-firewall_${DEB_VERSION}_amd64.deb"
