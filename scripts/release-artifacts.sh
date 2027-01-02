#!/usr/bin/env bash
# Assemble release assets: Debian package(s), validation reports, SBOM, license
# review, SHA256SUMS, manifest and optional Sigstore signatures.
#
# Usage:
#   scripts/release-artifacts.sh --artifacts-dir <dir> --version <v>
#     [--report-dir <dir>] [--output-dir <dir>] [--sign]
#
# --sign requires cosign and a signing identity (keyless OIDC in GitHub Actions
# or COSIGN_KEY configured by the operator). It also requires lab-evidence.json
# and lab-logs.tar.gz in the report directory.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION=""
ARTIFACTS_DIR=""
REPORT_DIR="$ROOT/build/validation-report"
OUTPUT_DIR="$ROOT/release-assets"
SIGN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --artifacts-dir) ARTIFACTS_DIR="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --report-dir) REPORT_DIR="${2:-}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:-}"; shift 2 ;;
    --sign) SIGN=1; shift ;;
    *) echo "usage: $0 --artifacts-dir <dir> --version <v> [--report-dir <dir>] [--output-dir <dir>] [--sign]" >&2; exit 2 ;;
  esac
done
if [ -z "$ARTIFACTS_DIR" ] || [ -z "$VERSION" ]; then
  echo "error: --artifacts-dir and --version are required" >&2
  exit 2
fi
case "$OUTPUT_DIR" in /*) ;; *) OUTPUT_DIR="$PWD/$OUTPUT_DIR" ;; esac
case "$REPORT_DIR" in /*) ;; *) REPORT_DIR="$PWD/$REPORT_DIR" ;; esac
case "$ARTIFACTS_DIR" in /*) ;; *) ARTIFACTS_DIR="$PWD/$ARTIFACTS_DIR" ;; esac
if [ ! -d "$ARTIFACTS_DIR" ]; then echo "error: artifacts dir not found: $ARTIFACTS_DIR" >&2; exit 1; fi
if [ ! -d "$REPORT_DIR" ]; then echo "error: validation report dir not found: $REPORT_DIR" >&2; exit 1; fi
rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR"

shopt -s nullglob
debs=("$ARTIFACTS_DIR"/*.deb)
shopt -u nullglob
if [ "${#debs[@]}" -eq 0 ]; then echo "error: no .deb found in $ARTIFACTS_DIR" >&2; exit 1; fi
for f in "${debs[@]}"; do
  cp "$f" "$OUTPUT_DIR/"
done
for f in validation-report.json validation-report.xml validation-report.md; do
  if [ -f "$REPORT_DIR/$f" ]; then cp "$REPORT_DIR/$f" "$OUTPUT_DIR/"; fi
done
if [ ! -f "$OUTPUT_DIR/validation-report.json" ]; then
  echo "error: validation-report.json missing in $REPORT_DIR" >&2
  exit 1
fi
if [[ $SIGN == 1 ]]; then
  cp "$REPORT_DIR/lab-evidence.json" "$REPORT_DIR/lab-logs.tar.gz" "$OUTPUT_DIR/"
  python3 "$ROOT/scripts/check-release-assets.py" "$OUTPUT_DIR" "$VERSION" "$(git -C "$ROOT" rev-parse HEAD)"
fi
# Generate SBOM and license review for the release.
GO="${GO:-go}" bash "$ROOT/scripts/generate-sbom.sh" \
  --version "$VERSION" --output "$OUTPUT_DIR/sbom.cdx.json" >/dev/null
GO="${GO:-go}" bash "$ROOT/scripts/license-review.sh" \
  --report "$OUTPUT_DIR/license-review.md" >/dev/null
if [ -f "$ROOT/integrations/terraform-provider-arca-firewall/go.mod" ]; then
  GO="${GO:-go}" bash "$ROOT/scripts/generate-sbom.sh" \
    --version "$VERSION" --component terraform-provider-arca-firewall \
    --module-dir "$ROOT/integrations/terraform-provider-arca-firewall" \
    --output "$OUTPUT_DIR/sbom-terraform-provider.cdx.json" >/dev/null
fi

cd "$OUTPUT_DIR"
shopt -s nullglob
assets=(*.deb *.json *.xml *.md *.tar.gz)
shopt -u nullglob
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -- "${assets[@]}" >SHA256SUMS
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 -- "${assets[@]}" >SHA256SUMS
else
  echo "error: sha256sum or shasum is required" >&2; exit 1
fi
python3 - "$VERSION" <<'PY'
import hashlib, json, sys
from pathlib import Path
version = sys.argv[1]
files = []
for p in sorted(Path('.').iterdir()):
    if not p.is_file() or p.name in ('SHA256SUMS', 'release-manifest.json'):
        continue
    files.append({
        'name': p.name,
        'size': p.stat().st_size,
        'sha256': hashlib.sha256(p.read_bytes()).hexdigest(),
    })
manifest = {'version': version, 'files': files}
Path('release-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
PY
if [ "$SIGN" -eq 1 ]; then
  if ! command -v cosign >/dev/null 2>&1; then
    echo "error: --sign requires cosign" >&2
    exit 1
  fi
  for f in "${assets[@]}" release-manifest.json SHA256SUMS; do
    cosign sign-blob --yes --bundle "${f}.sigstore.json" "$f" >/dev/null
  done
fi
echo "release assets: $OUTPUT_DIR"
ls -1 "$OUTPUT_DIR"
