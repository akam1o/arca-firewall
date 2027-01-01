#!/usr/bin/env bash
# Generate a CycloneDX 1.5 SBOM for the Go build dependencies and runtime
# components. Usage: scripts/generate-sbom.sh [--output <file>] [--version <v>]
#                              [--module-dir <dir>] [--component <name>]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO="${GO:-go}"
PYTHON="${PYTHON:-python3}"
OUTPUT="$ROOT/build/release/sbom.cdx.json"
VERSION=""
MODULE_DIR="$ROOT"
COMPONENT="arca-firewall"
while [ $# -gt 0 ]; do
  case "$1" in
    --output) OUTPUT="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --module-dir) MODULE_DIR="${2:-}"; shift 2 ;;
    --component) COMPONENT="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--output <file>] [--version <v>] [--module-dir <dir>] [--component <name>]" >&2; exit 2 ;;
  esac
done
if ! command -v "$GO" >/dev/null 2>&1; then echo "error: Go not found" >&2; exit 1; fi
if [ -z "$VERSION" ]; then
  VERSION="$(awk '/^VERSION \?=/{print $3}' "$ROOT/Makefile" 2>/dev/null || true)"
  VERSION="${VERSION:-0.0.0}"
fi
case "$OUTPUT" in /*) ;; *) OUTPUT="$PWD/$OUTPUT" ;; esac
mkdir -p "$(dirname "$OUTPUT")"
cd "$MODULE_DIR"
deps="$("$GO" list -deps -f '{{if .Module}}{{if .Module.Dir}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}{{end}}{{end}}' ./... 2>/dev/null | sort -u)"
"$PYTHON" - "$OUTPUT" "$VERSION" "$COMPONENT" "$deps" <<'PY'
import hashlib, json, os, re, sys, uuid
from datetime import datetime, timezone
from pathlib import Path

out_path, version, component_name, deps_text = sys.argv[1:5]

def detect_license(directory):
    p = Path(directory)
    candidates = sorted([*p.glob('LICENSE*'), *p.glob('COPYING*'), *p.glob('LICENCE*')])
    if not candidates:
        return None
    text = candidates[0].read_text(errors='ignore')[:20000]
    if 'Apache License' in text and 'Version 2.0' in text:
        return 'Apache-2.0'
    if 'Mozilla Public License' in text and '2.0' in text:
        return 'MPL-2.0'
    if 'GNU AFFERO GENERAL PUBLIC LICENSE' in text.upper():
        return 'AGPL-3.0-only'
    if 'GNU LESSER GENERAL PUBLIC LICENSE' in text.upper():
        return 'LGPL-3.0-or-later'
    if 'GNU GENERAL PUBLIC LICENSE' in text.upper():
        return 'GPL-3.0-or-later' if 'Version 3' in text else 'GPL-2.0-only'
    if 'MIT License' in text or ('Permission is hereby granted, free of charge' in text and 'THE SOFTWARE IS PROVIDED "AS IS"' in text):
        return 'MIT'
    if 'Permission to use, copy, modify, and/or distribute this software for any purpose' in text:
        return 'ISC'
    if 'Redistribution and use in source and binary forms' in text:
        if 'Neither the name' in text or 'endorse or promote' in text:
            return 'BSD-3-Clause'
        return 'BSD-2-Clause'
    if 'This is free and unencumbered software released into the public domain' in text:
        return 'Unlicense'
    return 'NOASSERTION'

components = []
seen = set()
for line in deps_text.splitlines():
    if not line.strip():
        continue
    path, ver, directory = (line.split('|', 2) + ['', ''])[:3]
    if not ver or not directory or path == component_name:
        continue
    if (path, ver) in seen:
        continue
    seen.add((path, ver))
    lic = detect_license(directory)
    comp = {
        'type': 'library',
        'bom-ref': f'pkg:golang/{path}@{ver}',
        'name': path,
        'version': ver,
        'purl': f'pkg:golang/{path}@{ver}',
        'properties': [{'name': 'arca:scope', 'value': 'go-build-dependency'}],
    }
    if lic and lic != 'NOASSERTION':
        comp['licenses'] = [{'license': {'id': lic}}]
    components.append(comp)

# Runtime/external components not linked into the Go binaries.
for name, ver, purl, lic, note in [
    ('VPP', '26.10', 'pkg:deb/debian/vpp@26.10', 'Apache-2.0', 'VPP host runtime and plugin API/headers'),
    ('Go toolchain', '1.27', 'pkg:generic/go@1.27', 'BSD-3-Clause', 'build toolchain (static binaries do not include runtime packages)'),
]:
    components.append({
        'type': 'framework' if name == 'VPP' else 'platform',
        'bom-ref': purl,
        'name': name,
        'version': ver,
        'purl': purl,
        'licenses': [{'license': {'id': lic}}],
        'properties': [{'name': 'arca:scope', 'value': note}],
    })

main_ref = f'pkg:generic/{component_name}@{version}'
bom = {
    'bomFormat': 'CycloneDX',
    'specVersion': '1.5',
    'serialNumber': 'urn:uuid:' + str(uuid.uuid5(uuid.NAMESPACE_URL, f'arca-firewall:{component_name}:{version}')),
    'version': 1,
    'metadata': {
        'timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'tools': [{'vendor': 'arca-firewall', 'name': 'scripts/generate-sbom.sh', 'version': version}],
        'component': {
            'type': 'application',
            'bom-ref': main_ref,
            'name': component_name,
            'version': version,
            'properties': [{'name': 'arca:license-status', 'value': 'project-license-not-declared-in-repository'}],
        },
    },
    'components': sorted(components, key=lambda c: (c['name'], c['version'])),
    'dependencies': [{'ref': main_ref, 'dependsOn': sorted(c['bom-ref'] for c in components)}],
}
Path(out_path).write_text(json.dumps(bom, indent=2) + '\n', encoding='utf-8')
print(f'SBOM: {out_path} ({len(components)} components)')
PY
