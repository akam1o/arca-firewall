#!/usr/bin/env bash
# Release validation for arca-firewall (local/CI checks).
#
# Usage:
#   scripts/release-validation.sh [--profile development|ci|release] [--evidence-dir <dir>]
#     [--version <version>] [--report-dir <dir>] [--self-test]
#
# Environment:
#   GO                             Go command (default: go)
#   PYTHON                         Python command (default: python3)
#   KEEP_TMP                       set to 1 to keep the cross-build temporary directory
#   ARCA_VALIDATION_FORCE_SKIP     comma-separated mandatory check names to mark SKIP (tests)
#   ARCA_ROUTER_DIR                optional arca-router checkout for CLI comparison
#
# Local checks cannot authorize publication. Reports are written as JSON, JUnit XML
# and Markdown to the report directory.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO="${GO:-go}"
PYTHON="${PYTHON:-python3}"
VERSION="$(cat "$ROOT/VERSION")"
PROFILE=development
EVIDENCE_DIR="$ROOT/build/evidence"
REPORT_DIR="$ROOT/build/validation-report"
SELF_TEST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFILE="${2:?missing profile}"; shift 2 ;;
    --evidence-dir) EVIDENCE_DIR="${2:?missing evidence directory}"; shift 2 ;;
    --version) VERSION="${2:?missing version}"; shift 2 ;;
    --report-dir) REPORT_DIR="${2:?missing report directory}"; shift 2 ;;
    --self-test) SELF_TEST=1; shift ;;
    *) echo "usage: $0 [--profile development|ci|release] [--evidence-dir DIR] [--version VERSION] [--report-dir DIR] [--self-test]" >&2; exit 2 ;;
  esac
done

cd "$ROOT"
case "$PROFILE" in development|ci|release) ;; *) echo "invalid profile: $PROFILE" >&2; exit 2;; esac
export PROFILE EVIDENCE_DIR SELF_TEST
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "error: Python is required to run and report the validation: $PYTHON" >&2
  exit 1
fi
mkdir -p "$REPORT_DIR" || exit 1
rm -f "$REPORT_DIR"/validation-report.{json,md,xml} || exit 1
TMP_RECORDS="$(mktemp)"
TMPDIR_RC="$(mktemp -d)"
export GO_TESTS_DIR="$TMPDIR_RC/go-tests"
cleanup() {
  rm -f "$TMP_RECORDS"
  if [ "${KEEP_TMP:-0}" != "1" ]; then
    rm -rf "$TMPDIR_RC"
  fi
}
trap cleanup EXIT

record() {
  local name="$1" mandatory="$2" status="$3" duration="$4" reason="$5" command="$6"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$mandatory" "$status" "$duration" "$reason" "$command" >>"$TMP_RECORDS"
  printf '[%s] %s: %s (mandatory=%s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$status" "$name" "$mandatory"
  if [ -n "$reason" ]; then
    printf '    reason: %s\n' "$reason"
  fi
}

is_forced_skip() {
  local name="$1"
  case ",${ARCA_VALIDATION_FORCE_SKIP:-}," in
    *",$name,"*) return 0 ;;
    *) return 1 ;;
  esac
}

run_check() {
  local name="$1" mandatory="$2"; shift 2
  local cmd="$*"
  if is_forced_skip "$name"; then
    record "$name" "$mandatory" "SKIP" "0" "forced skip by ARCA_VALIDATION_FORCE_SKIP" "$cmd"
    return 0
  fi
  local t0 t1 rc
  t0=$(date +%s)
  echo "==> ${name}: ${cmd}"
  "$@"
  rc=$?
  t1=$(date +%s)
  local dur=$((t1 - t0))
  if [ "$rc" -eq 0 ]; then
    record "$name" "$mandatory" "PASS" "$dur" "" "$cmd"
  else
    record "$name" "$mandatory" "FAIL" "$dur" "exit code ${rc}" "$cmd"
  fi
}

# Go tests are judged per test: a failed test or a SKIP that the profile does
# not declare in scripts/expected-skips.json fails the check.
run_go_tests() {
  local name="$1" dir="$2"; shift 2
  local cmd="$GO test -json $* (in $dir)"
  if is_forced_skip "$name"; then
    record "$name" "true" "SKIP" "0" "forced skip by ARCA_VALIDATION_FORCE_SKIP" "$cmd"
    return 0
  fi
  local t0 t1 rc reason
  t0=$(date +%s)
  echo "==> ${name}: ${cmd}"
  "$PYTHON" scripts/go-test-report.py --go "$GO" --dir "$dir" --profile "$PROFILE" \
    --summary "$GO_TESTS_DIR/$name.json" -- "$@"
  rc=$?
  t1=$(date +%s)
  if [ "$rc" -eq 0 ]; then
    record "$name" "true" "PASS" "$((t1 - t0))" "" "$cmd"
  else
    reason="$("$PYTHON" -c 'import json, sys; print(json.load(open(sys.argv[1]))["reason"])' "$GO_TESTS_DIR/$name.json" 2>/dev/null)"
    record "$name" "true" "FAIL" "$((t1 - t0))" "${reason:-exit code ${rc}}" "$cmd"
  fi
}

if [ "$SELF_TEST" -eq 1 ]; then
  # Synthetic checks exercise report generation and mandatory blocking rules.
  record "self-test-pass" "true" "PASS" "0" "" "synthetic"
  record "self-test-mandatory-skip" "true" "SKIP" "0" "simulated missing prerequisite" "synthetic"
  record "self-test-optional-skip" "false" "SKIP" "0" "optional lab check not run" "synthetic"
  record "self-test-mandatory-fail" "true" "FAIL" "0" "simulated failure" "synthetic"
elif [[ $PROFILE == development ]]; then
  if ! command -v "$GO" >/dev/null 2>&1; then
    record "go-test" "true" "NOT RUN" "0" "Go command not found: $GO" "$GO test ./..."
    record "go-vet" "true" "NOT RUN" "0" "Go command not found: $GO" "$GO vet ./..."
  else
    run_go_tests "go-test" "." -count=1 ./...
    run_check "go-vet" "true" "$GO" vet ./...
  fi

  check_gofmt() {
    if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
      local unformatted
      unformatted=$(git ls-files -z '*.go' | xargs -0 "$("$GO" env GOROOT)/bin/gofmt" -l) || return 1
      if [ -z "$unformatted" ]; then
        return 0
      fi
      echo "$unformatted"
      return 1
    fi
    return 2
  }
  if ! command -v "$GO" >/dev/null 2>&1; then
    record "gofmt-check" "true" "NOT RUN" "0" "Go command not found: $GO" "gofmt-check"
  elif is_forced_skip "gofmt-check"; then
    record "gofmt-check" "true" "SKIP" "0" "forced skip by ARCA_VALIDATION_FORCE_SKIP" "gofmt-check"
  else
    t0=$(date +%s)
    check_gofmt
    rc=$?
    t1=$(date +%s)
    if [ "$rc" -eq 0 ]; then
      record "gofmt-check" "true" "PASS" "$((t1 - t0))" "" "gofmt-check"
    elif [ "$rc" -eq 2 ]; then
      record "gofmt-check" "true" "SKIP" "$((t1 - t0))" "not a git worktree" "gofmt-check"
    else
      record "gofmt-check" "true" "FAIL" "$((t1 - t0))" "unformatted Go files" "gofmt-check"
    fi
  fi

  check_cross_build() {
    local ok=1
    for cmd in arca-firewalld arcafwctl arcafw-witness; do
      echo "==> cross-build: $cmd (linux/amd64)"
      if ! CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -trimpath \
          -ldflags "-s -w -X main.version=${VERSION}" \
          -o "$TMPDIR_RC/$cmd" "./cmd/$cmd"; then
        ok=0
      fi
    done
    [ "$ok" -eq 1 ]
  }
  if ! command -v "$GO" >/dev/null 2>&1; then
    record "cross-build-linux-amd64" "true" "NOT RUN" "0" "Go command not found: $GO" "cross-build"
  else
    run_check "cross-build-linux-amd64" "true" check_cross_build
  fi

  if [ -d "integrations/terraform-provider-arca-firewall" ]; then
    run_go_tests "terraform-provider-tests" "integrations/terraform-provider-arca-firewall" -count=1 ./...
  else
    record "terraform-provider-tests" "true" "SKIP" "0" "integrations/terraform-provider-arca-firewall missing" "terraform provider tests"
  fi

  check_ansible() {
    local pyfiles=()
    while IFS= read -r f; do
      [ -n "$f" ] && pyfiles+=("$f")
    done < <(find integrations/ansible -name '*.py' -print 2>/dev/null || true)
    if [ "${#pyfiles[@]}" -eq 0 ]; then
      return 2
    fi
    # Compile in memory; py_compile would leave __pycache__ in the tree.
    "$PYTHON" -c 'import sys
for path in sys.argv[1:]:
    compile(open(path, encoding="utf-8").read(), path, "exec")' "${pyfiles[@]}"
  }
  if ! command -v "$PYTHON" >/dev/null 2>&1; then
    record "ansible-py-compile" "true" "SKIP" "0" "Python command not found: $PYTHON" "ansible-py-compile"
  elif is_forced_skip "ansible-py-compile"; then
    record "ansible-py-compile" "true" "SKIP" "0" "forced skip by ARCA_VALIDATION_FORCE_SKIP" "ansible-py-compile"
  else
    t0=$(date +%s)
    check_ansible
    rc=$?
    t1=$(date +%s)
    if [ "$rc" -eq 0 ]; then
      record "ansible-py-compile" "true" "PASS" "$((t1 - t0))" "" "ansible-py-compile"
    elif [ "$rc" -eq 2 ]; then
      record "ansible-py-compile" "true" "SKIP" "$((t1 - t0))" "no Ansible Python files" "ansible-py-compile"
    else
      record "ansible-py-compile" "true" "FAIL" "$((t1 - t0))" "Python syntax error" "ansible-py-compile"
    fi
  fi

  if ! command -v "$GO" >/dev/null 2>&1; then
    record "license-review" "true" "NOT RUN" "0" "Go command not found: $GO" "scripts/license-review.sh"
    record "sbom-generate" "true" "NOT RUN" "0" "Go command not found: $GO" "scripts/generate-sbom.sh"
  else
    run_check "license-review" "true" bash scripts/license-review.sh --report "$TMPDIR_RC/license-review.md"
    run_check "sbom-generate" "true" bash scripts/generate-sbom.sh --version "$VERSION" --output "$TMPDIR_RC/sbom.cdx.json"
  fi

  check_shell_syntax() {
    local ok=1
    for f in scripts/*.sh; do
      [ -f "$f" ] || continue
      if ! bash -n "$f"; then
        ok=0
      fi
    done
    for f in packaging/scripts/*; do
      [ -f "$f" ] || continue
      if ! sh -n "$f"; then
        ok=0
      fi
    done
    [ "$ok" -eq 1 ]
  }
  run_check "shell-syntax" "true" check_shell_syntax

  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    run_check "git-diff-check" "true" git diff --check
  else
    record "git-diff-check" "true" "SKIP" "0" "not a git worktree" "git diff --check"
  fi

  if [ -x scripts/cli-consistency-validation.sh ]; then
    run_check "cli-consistency" "true" scripts/cli-consistency-validation.sh
  else
    record "cli-consistency" "true" "NOT RUN" "0" "scripts/cli-consistency-validation.sh missing" "cli-consistency-validation.sh"
  fi
fi

GIT_COMMIT="unknown"
GIT_DIRTY="false"
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  if ! status=$(git status --porcelain 2>/dev/null) || [ -n "$status" ]; then
    GIT_DIRTY="true"
  fi
fi
GO_VERSION="not found"
if command -v "$GO" >/dev/null 2>&1; then
  GO_VERSION="$("$GO" version 2>/dev/null | head -1 || echo unknown)"
fi
OS_TEXT="$(uname -srm 2>/dev/null || echo unknown)"
HOST_TEXT="$(hostname 2>/dev/null || echo unknown)"
GENERATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export REPORT_VERSION="$VERSION" REPORT_GENERATED_AT="$GENERATED_AT" REPORT_OS="$OS_TEXT"
export REPORT_HOST="$HOST_TEXT" REPORT_GO="$GO_VERSION" REPORT_GIT_COMMIT="$GIT_COMMIT"
export REPORT_GIT_DIRTY="$GIT_DIRTY" REPORT_DIR="$REPORT_DIR" TMP_RECORDS="$TMP_RECORDS"

"$PYTHON" - <<'PYREPORT'
import json, os, sys, xml.etree.ElementTree as ET
from pathlib import Path

records = []
with open(os.environ["TMP_RECORDS"], encoding="utf-8") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t")
        while len(parts) < 6:
            parts.append("")
        name, mandatory, status, duration, reason, command = parts[:6]
        records.append({
            "name": name,
            "mandatory": mandatory == "true",
            "status": status,
            "duration_seconds": int(duration or 0),
            "reason": reason,
            "command": command,
        })
sys.path.insert(0,"scripts")
from validation_profiles import evaluate, expected_skips
profile = os.environ["PROFILE"]
evidence = Path(os.environ["EVIDENCE_DIR"])
go_tests = {p.stem: json.loads(p.read_text()) for p in sorted(Path(os.environ["GO_TESTS_DIR"]).glob("*.json"))}
if profile != "development":
    # These profiles judge the Go results recorded by the development and race runs.
    try:
        go_tests = json.loads((evidence / "development-report/validation-report.json").read_text())["go_tests"]
        go_tests["go-race"] = json.loads((evidence / "development-report/go-race.json").read_text())
    except (OSError, ValueError, KeyError, TypeError):
        go_tests = {}
if os.environ["SELF_TEST"] != "1":
    records = evaluate(profile, records, evidence,
                       os.environ["REPORT_VERSION"], os.environ["REPORT_GIT_COMMIT"],
                       os.environ["REPORT_GIT_DIRTY"] == "true")
mandatory = [r for r in records if r["mandatory"]]
optional = [r for r in records if not r["mandatory"]]
blocking = [r for r in mandatory if r["status"] != "PASS"]
checks_passed = bool(mandatory) and not blocking
ready = profile == "release" and checks_passed and os.environ["SELF_TEST"] == "0"

def count(rows, status):
    return sum(1 for r in rows if r["status"] == status)

summary = {
    "mandatory_total": len(mandatory),
    "mandatory_passed": count(mandatory, "PASS"),
    "mandatory_failed": count(mandatory, "FAIL"),
    "mandatory_skipped": count(mandatory, "SKIP"),
    "mandatory_not_run": count(mandatory, "NOT RUN"),
    "optional_total": len(optional),
    "optional_passed": count(optional, "PASS"),
    "optional_failed": count(optional, "FAIL"),
    "optional_skipped": count(optional, "SKIP"),
    "optional_not_run": count(optional, "NOT RUN"),
}
env = {
    "os": os.environ["REPORT_OS"],
    "hostname": os.environ["REPORT_HOST"],
    "go_version": os.environ["REPORT_GO"],
    "git_commit": os.environ["REPORT_GIT_COMMIT"],
    "git_dirty": os.environ["REPORT_GIT_DIRTY"] == "true",
    "generated_at": os.environ["REPORT_GENERATED_AT"],
}
report = {
    "product": "arca-firewall",
    "version": os.environ["REPORT_VERSION"],
    "generated_at": os.environ["REPORT_GENERATED_AT"],
    "environment": env,
    "release_ready": ready,
    "profile": profile,
    "checks_passed": checks_passed,
    "summary": summary,
    "blocking": [f"{r['name']}: {r['status']} ({r['reason'] or 'mandatory check'})" for r in blocking],
    "checks": records,
    "go_tests": go_tests,
}
outdir = Path(os.environ["REPORT_DIR"])
outdir.mkdir(parents=True, exist_ok=True)
(outdir / "validation-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

# JUnit XML
suite = ET.Element("testsuite", {
    "name": "arca-firewall release validation",
    "tests": str(len(records)),
    "failures": str(len(blocking)),
    "errors": "0",
    "skipped": str(sum(1 for r in records if r["status"] in ("SKIP", "NOT RUN"))),
    "time": str(sum(r["duration_seconds"] for r in records)),
    "timestamp": os.environ["REPORT_GENERATED_AT"],
})
props = ET.SubElement(suite, "properties")
for k, v in env.items():
    ET.SubElement(props, "property", {"name": k, "value": str(v).lower() if isinstance(v, bool) else str(v)})
for r in records:
    tc = ET.SubElement(suite, "testcase", {
        "name": r["name"], "classname": "arca-firewall.release-validation",
        "time": str(r["duration_seconds"]),
    })
    if r["mandatory"]:
        ET.SubElement(tc, "property", {"name": "mandatory", "value": "true"})
    if r["status"] == "FAIL":
        ET.SubElement(tc, "failure", {"message": r["reason"] or "check failed"}).text = r["command"]
    elif r["status"] in ("SKIP", "NOT RUN"):
        if r["mandatory"]:
            ET.SubElement(tc, "failure", {"message": f"mandatory check {r['status']}: {r['reason']}"}).text = r["command"]
        else:
            ET.SubElement(tc, "skipped", {"message": r["reason"] or r["status"]})
ET.ElementTree(suite).write(outdir / "validation-report.xml", encoding="utf-8", xml_declaration=True)

# Markdown
lines = []
lines.append(f"# Release validation report — arca-firewall {os.environ['REPORT_VERSION']}")
lines.append("")
lines.append(f"**Release readiness: {'READY' if ready else 'NOT READY'} ({profile})**")
lines.append("")
lines.append(f"- Generated: {env['generated_at']}")
lines.append(f"- OS: {env['os']}")
lines.append(f"- Host: {env['hostname']}")
lines.append(f"- Go: {env['go_version']}")
lines.append(f"- Git: {env['git_commit']} (dirty={str(env['git_dirty']).lower()})")
lines.append("")
lines.append("## Summary")
lines.append("")
lines.append("| Scope | Total | PASS | FAIL | SKIP | NOT RUN |")
lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
lines.append(f"| Mandatory | {summary['mandatory_total']} | {summary['mandatory_passed']} | {summary['mandatory_failed']} | {summary['mandatory_skipped']} | {summary['mandatory_not_run']} |")
lines.append(f"| Optional | {summary['optional_total']} | {summary['optional_passed']} | {summary['optional_failed']} | {summary['optional_skipped']} | {summary['optional_not_run']} |")
lines.append("")
if blocking:
    lines.append("## Blocking checks")
    lines.append("")
    for b in report["blocking"]:
        lines.append(f"- {b}")
    lines.append("")
lines.append("## Checks")
lines.append("")
lines.append("| Check | Mandatory | Status | Duration (s) | Reason | Command |")
lines.append("| --- | --- | --- | ---: | --- | --- |")
for r in records:
    cmd = r["command"].replace("|", "\\|")
    reason = r["reason"].replace("|", "\\|")
    lines.append(f"| {r['name']} | {'yes' if r['mandatory'] else 'no'} | {r['status']} | {r['duration_seconds']} | {reason} | `{cmd}` |")
lines.append("")
if go_tests:
    declared = expected_skips("development" if profile == "development" else "ci")
    lines.append("## Go tests")
    lines.append("")
    lines.append("| Run | PASS | FAIL | SKIP |")
    lines.append("| --- | ---: | ---: | ---: |")
    for name, run in go_tests.items():
        lines.append(f"| {name} | {run['pass']} | {run['fail']} | {run['skip']} |")
    lines.append("")
    for name, run in go_tests.items():
        for test in run["failed"]:
            lines.append(f"- {name}: FAIL {test}")
        for test in run["skipped"]:
            lines.append(f"- {name}: SKIP {test} ({'declared' if test in declared else 'UNEXPECTED'})")
    lines.append("")
(outdir / "validation-report.md").write_text("\n".join(lines), encoding="utf-8")

print("release-validation: pass=%d fail=%d skip=%d notrun=%d ready=%s version=%s" % (
    summary["mandatory_passed"] + summary["optional_passed"],
    summary["mandatory_failed"] + summary["optional_failed"],
    summary["mandatory_skipped"] + summary["optional_skipped"],
    summary["mandatory_not_run"] + summary["optional_not_run"],
    "true" if ready else "false",
    os.environ["REPORT_VERSION"],
))
print(f"reports: {outdir}/validation-report.json {outdir}/validation-report.xml {outdir}/validation-report.md")
sys.exit(0 if checks_passed else 1)
PYREPORT
