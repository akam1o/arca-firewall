#!/usr/bin/env bash
# Build the VPP plugin against the installed VPP development package. CI,
# `make vpp-plugin` and scripts/build-deb.sh all build the plugin through this
# script, so warning flags and the generated binary API are the same everywhere.
#
# Requires cmake, a C compiler, python3-ply and vpp-dev.
# Output: build/arca_fw_plugin.so and <build dir>/arca_fw.api.json
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${VPP_BUILD_DIR:-$ROOT/build/vpp-plugin}"

cmake -S "$ROOT/vpp-plugin" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD_DIR" --target arca_fw_plugin -j "$(getconf _NPROCESSORS_ONLN)"

so="$BUILD_DIR/vpp_plugins/arca_fw_plugin.so"
if [ ! -s "$so" ] || [ ! -s "$BUILD_DIR/arca_fw.api.json" ]; then
  echo "error: the build did not produce $so and $BUILD_DIR/arca_fw.api.json" >&2
  exit 1
fi
# Without ARCA_FW_HAVE_GENERATED_API the handlers compile to nothing and the
# plugin loads with no binary API. The generated message table names every
# message as <name>_<crc>.
if ! grep -aEq 'arca_fw_stats_reply_[0-9a-f]{8}' "$so"; then
  echo "error: $so was built without the generated binary API" >&2
  exit 1
fi
mkdir -p "$ROOT/build"
cp "$so" "$ROOT/build/arca_fw_plugin.so"
echo "$ROOT/build/arca_fw_plugin.so"
