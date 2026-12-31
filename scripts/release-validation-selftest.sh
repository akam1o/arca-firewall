#!/usr/bin/env bash
# Self-test for release-validation report generation and mandatory blocking.
set -euo pipefail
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
