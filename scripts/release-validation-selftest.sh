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
