#!/usr/bin/env bash
# Build the arca-firewall Debian package for linux/amd64.
#
# Requires Go (linux/amd64 build) and a built VPP plugin .so. By default the
# plugin is built with cmake against the installed VPP 26.10 development
# headers, or set PLUGIN_SO to an existing arca_fw_plugin.so.
#
# Usage: scripts/build-deb.sh [version]
# Output: dist/arca-firewall_<version>[-1.debian<major>]_amd64.deb
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-${VERSION:-$(cat "$ROOT/VERSION")}}"
DEB_VERSION="$VERSION"
if [[ -n ${DEBIAN_MAJOR:-} ]]; then
  [[ $DEBIAN_MAJOR =~ ^[0-9]+$ ]] || exit 2
  DEB_VERSION="${VERSION}-1.debian${DEBIAN_MAJOR}"
fi
DIST_DIR="${DIST_DIR:-$ROOT/dist}"
PLUGIN_SO="${PLUGIN_SO:-}"
GO="${GO:-go}"

if [ -z "$PLUGIN_SO" ]; then
  if [ ! -f "$ROOT/vpp-plugin/arca_fw.c" ]; then
    echo "error: vpp-plugin/arca_fw.c not found" >&2
    exit 1
  fi
  BUILD_DIR="$ROOT/build/vpp-plugin"
  cmake -S "$ROOT/vpp-plugin" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release >/dev/null
  cmake --build "$BUILD_DIR" -j >/dev/null
  for candidate in "$BUILD_DIR/vpp_plugins/arca_fw_plugin.so" "$ROOT/build/vpp_plugins/arca_fw_plugin.so" "$BUILD_DIR/arca_fw_plugin.so" "/vpp_plugins/arca_fw_plugin.so"; do
    if [ -f "$candidate" ]; then
      PLUGIN_SO="$candidate"
      break
    fi
  done
fi
if [ -z "$PLUGIN_SO" ] || [ ! -f "$PLUGIN_SO" ]; then
  echo "error: plugin .so not found (set PLUGIN_SO or install VPP dev headers/cmake)" >&2
  exit 1
fi

STAGE="$ROOT/build/deb/arca-firewall_${VERSION}_amd64"
rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/lib/arca-firewall" \
  "$STAGE/usr/lib/x86_64-linux-gnu/vpp_plugins" \
  "$STAGE/usr/lib/systemd/system" \
  "$STAGE/usr/share/doc/arca-firewall" \
  "$STAGE/etc/arca-firewall"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$STAGE/usr/bin/arca-firewalld" "$ROOT/cmd/arca-firewalld"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$STAGE/usr/bin/arcafwctl" "$ROOT/cmd/arcafwctl"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$STAGE/usr/bin/arcafw-witness" "$ROOT/cmd/arcafw-witness"
install -m755 "$PLUGIN_SO" "$STAGE/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so"
install -m755 "$ROOT/packaging/scripts/arca-firewall-vpp-ifaces.sh" "$STAGE/usr/lib/arca-firewall/vpp-ifaces.sh"
install -m644 "$ROOT/packaging/systemd/arca-firewalld.service" "$STAGE/usr/lib/systemd/system/arca-firewalld.service"
install -m644 "$ROOT/packaging/systemd/arca-firewall-vpp-ifaces.service" "$STAGE/usr/lib/systemd/system/arca-firewall-vpp-ifaces.service"
install -m644 "$ROOT/packaging/systemd/arcafw-witness.service" "$STAGE/usr/lib/systemd/system/arcafw-witness.service"
install -m644 "$ROOT/packaging/debian/ha.env.example" "$STAGE/usr/share/doc/arca-firewall/ha.env.example"
install -m644 "$ROOT/packaging/debian/witness.env.example" "$STAGE/usr/share/doc/arca-firewall/witness.env.example"
install -m644 "$ROOT/packaging/debian/netconf.env.example" "$STAGE/usr/share/doc/arca-firewall/netconf.env.example"
install -m644 "$ROOT/packaging/debian/web.env.example" "$STAGE/usr/share/doc/arca-firewall/web.env.example"
install -m644 "$ROOT/configs/example.json" "$STAGE/usr/share/doc/arca-firewall/config.example.json"
install -m644 "$ROOT/packaging/debian/config.json" "$STAGE/etc/arca-firewall/config.json"
cat > "$STAGE/etc/arca-firewall/vpp-ifaces.conf" <<'EOF'
# <linux-ifname> <vpp-ifname> [mac <mac>] [rx-queues <n>] <address/prefix> [<address/prefix> ...]
# ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
# ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
EOF
install -m644 "$ROOT/README.md" "$STAGE/usr/share/doc/arca-firewall/README.md"
cat > "$STAGE/usr/share/doc/arca-firewall/vpp-ifaces.conf.example" <<'EOF'
# <linux-ifname> <vpp-ifname> [mac <mac>] [rx-queues <n>] <address/prefix> [<address/prefix> ...]
# ens19 host-ens19 192.0.2.1/24 2001:db8:1::1/64
# ens20 host-ens20 198.51.100.1/24 2001:db8:2::1/64
EOF
install -m644 "$ROOT/packaging/debian/control" "$STAGE/DEBIAN/control"
sed -i.bak "s/^Version: .*/Version: $DEB_VERSION/" "$STAGE/DEBIAN/control" && rm -f "$STAGE/DEBIAN/control.bak"
install -m755 "$ROOT/packaging/scripts/arca-firewall.postinst" "$STAGE/DEBIAN/postinst"
install -m755 "$ROOT/packaging/scripts/arca-firewall.prerm" "$STAGE/DEBIAN/prerm"
install -m755 "$ROOT/packaging/scripts/arca-firewall.postrm" "$STAGE/DEBIAN/postrm"
# conffiles: preserve user configuration and state files
cat > "$STAGE/DEBIAN/conffiles" <<'EOF'
/etc/arca-firewall/config.json
/etc/arca-firewall/vpp-ifaces.conf
EOF

mkdir -p "$DIST_DIR"
# Pin archive and staged file timestamps across branch and tag builds.
if [[ -n ${SOURCE_DATE_EPOCH:-} ]]; then
  find "$STAGE" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi
dpkg-deb --build --root-owner-group "$STAGE" "$DIST_DIR/arca-firewall_${DEB_VERSION}_amd64.deb" >/dev/null
echo "$DIST_DIR/arca-firewall_${DEB_VERSION}_amd64.deb"
