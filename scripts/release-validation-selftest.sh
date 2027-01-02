#!/usr/bin/env bash
# Self-test for release-validation report generation and mandatory blocking.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
set +e
"$ROOT/scripts/release-validation.sh" --self-test --version 0.0.0-selftest --report-dir "$TMP" >"$TMP/out.txt" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
  echo "FAIL: self-test with skipped/failed mandatory checks exited 0" >&2
  cat "$TMP/out.txt" >&2
  exit 1
fi
for f in validation-report.json validation-report.xml validation-report.md; do
  [ -s "$TMP/$f" ] || { echo "FAIL: missing $f" >&2; exit 1; }
done
grep -q '"release_ready": false' "$TMP/validation-report.json"
grep -q '"name": "self-test-mandatory-skip"' "$TMP/validation-report.json"
grep -q '"status": "SKIP"' "$TMP/validation-report.json"
grep -q 'mandatory check SKIP' "$TMP/validation-report.xml"
grep -q 'NOT READY' "$TMP/validation-report.md"
grep -q 'self-test-mandatory-skip' "$TMP/validation-report.md"
echo "PASS: release-validation self-test blocks on skipped/failed mandatory checks"

# Version check: the tag and the Ansible collection must match VERSION.
V="$TMP/version"
mkdir -p "$V/scripts" "$V/integrations/ansible"
cp "$ROOT/scripts/check-version.sh" "$V/scripts/"
echo 1.2.3 >"$V/VERSION"
echo "version: 1.2.3" >"$V/integrations/ansible/galaxy.yml"
[ "$(bash "$V/scripts/check-version.sh" v1.2.3)" = 1.2.3 ]
if bash "$V/scripts/check-version.sh" v1.2.4 >"$V/out" 2>&1 || ! grep -q "expected tag 'v1.2.3'" "$V/out"; then
  echo "FAIL: a tag that differs from VERSION was accepted" >&2
  exit 1
fi
echo "version: 1.2.2" >"$V/integrations/ansible/galaxy.yml"
if bash "$V/scripts/check-version.sh" >"$V/out" 2>&1 || ! grep -q "galaxy.yml has version '1.2.2'" "$V/out"; then
  echo "FAIL: an Ansible collection version that differs from VERSION was accepted" >&2
  exit 1
fi
echo "PASS: version check rejects a mismatched tag and collection version"
python3 "$ROOT/scripts/test-validation-profiles.py"
bash "$ROOT/scripts/test-vpp-ifaces.sh"
bash "$ROOT/scripts/test-packaging.sh"
python3 - "$ROOT/scripts/check-ips-delivery.py" <<'PY'
import itertools, runpy, sys
check = runpy.run_path(sys.argv[1])["check"]
rows = [dict(family=f, mode=m, packet=p, verdict=v, sent=1,
             received=int(v == "allow"), dropped=int(v == "deny"))
        for f, m, p, v in itertools.product(("ipv4", "ipv6"), ("routed", "bridged"),
                                             ("udp", "syn"), ("allow", "deny"))]
check(rows)
for bad in ([], rows[:-1], rows + rows[:1], [dict(rows[0], received=0)] + rows[1:],
            [dict(rows[0], sent=2)] + rows[1:], rows[:-1] + [dict(rows[-1], received=1)]):
    try:
        check(bad)
    except ValueError:
        continue
    raise SystemExit("invalid IPS measurements accepted")
print("PASS: IPS delivery matrix and negative cases")
PY

# Release artifact assembly: checksums, manifest, SBOM and license report.
ART="$TMP/artifacts"
mkdir -p "$ART"
printf 'candidate' >"$ART/arca-firewall_0.0.0-selftest_amd64.deb"
GO="${GO:-go}" bash "$ROOT/scripts/release-artifacts.sh" \
  --artifacts-dir "$ART" --version 0.0.0-selftest \
  --report-dir "$TMP" --output-dir "$TMP/release-assets" >/dev/null
for f in SHA256SUMS release-manifest.json sbom.cdx.json sbom-terraform-provider.cdx.json license-review.md validation-report.json; do
  [ -s "$TMP/release-assets/$f" ] || { echo "FAIL: release asset missing $f" >&2; exit 1; }
done
python3 - "$TMP/release-assets" <<'PY2'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
bom = json.loads((root / 'sbom.cdx.json').read_text())
assert bom['bomFormat'] == 'CycloneDX' and bom['specVersion'] == '1.5'
assert any(c['name'] == 'VPP' for c in bom['components'])
manifest = json.loads((root / 'release-manifest.json').read_text())
for item in manifest['files']:
    data = (root / item['name']).read_bytes()
    assert hashlib.sha256(data).hexdigest() == item['sha256']
assert any(line.endswith('arca-firewall_0.0.0-selftest_amd64.deb') for line in (root / 'SHA256SUMS').read_text().splitlines())
print('PASS: release artifact checksums, manifest and SBOM')
PY2
