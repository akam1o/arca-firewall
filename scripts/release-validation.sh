#!/usr/bin/env bash
# Release candidate validation for arca-firewall (local/CI checks).
#
# Usage:
#   scripts/release-validation.sh [--version <version>]
#
# Environment:
#   GO            Go command (default: go)
#   PYTHON        Python command (default: python3)
#   KEEP_TMP      set to 1 to keep the cross-build temporary directory
#
# This script performs host-independent validation. Run the host/lab checks
# separately on Debian 12/13 with VPP using scripts/operational-baseline.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO="${GO:-go}"
PYTHON="${PYTHON:-python3}"
VERSION="0.45.0"
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--version <version>]" >&2; exit 2 ;;
  esac
done

PASS=0
FAIL=0
say() {
  local status="$1"; shift
  local line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] ${status}: $*"
  echo "$line"
  if [ "$status" = "PASS" ]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
}
run_step() {
  local name="$1"; shift
  local t0 t1 rc
  t0=$(date +%s)
  echo "==> ${name}: $*"
  if "$@"; then
    t1=$(date +%s)
    say PASS "${name} ($((t1 - t0))s)"
  else
    rc=$?
    t1=$(date +%s)
    say FAIL "${name} (rc=${rc}, $((t1 - t0))s)"
    return "$rc"
  fi
}

cd "$ROOT"

if ! command -v "$GO" >/dev/null 2>&1; then
  echo "error: Go command not found: $GO" >&2
  exit 1
fi

run_step "go-test" "$GO" test ./...
run_step "go-vet" "$GO" vet ./...

# Formatting check on tracked Go files.
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  unformatted=$(git ls-files '*.go' | xargs "$GO" fmt -n 2>/dev/null | sed '/^$/d' || true)
  if [ -z "$unformatted" ]; then
    say PASS "gofmt-check"
  else
    echo "$unformatted"
    say FAIL "gofmt-check"
  fi
else
  say PASS "gofmt-check (skipped: not a git worktree)"
fi

TMPDIR_RC=$(mktemp -d)
if [ "${KEEP_TMP:-0}" != "1" ]; then
  trap 'rm -rf "$TMPDIR_RC"' EXIT
fi
cross_ok=1
for cmd in arca-firewalld arcafwctl arcafw-witness; do
  echo "==> cross-build: $cmd (linux/amd64)"
  if ! CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" \
      -o "$TMPDIR_RC/$cmd" "./cmd/$cmd"; then
    cross_ok=0
  fi
done
if [ "$cross_ok" -eq 1 ]; then
  say PASS "cross-build-linux-amd64"
else
  say FAIL "cross-build-linux-amd64"
fi

if [ -d "integrations/terraform-provider-arca-firewall" ]; then
  run_step "terraform-provider-tests" bash -c "cd integrations/terraform-provider-arca-firewall && '$GO' test ./..."
else
  say PASS "terraform-provider-tests (skipped: directory missing)"
fi

if [ -d "integrations/ansible" ] && command -v "$PYTHON" >/dev/null 2>&1; then
  pyfiles=()
  while IFS= read -r f; do
    [ -n "$f" ] && pyfiles+=("$f")
  done < <(find integrations/ansible -name '*.py' -print 2>/dev/null || true)
  if [ "${#pyfiles[@]}" -gt 0 ]; then
    run_step "ansible-py-compile" "$PYTHON" -m py_compile "${pyfiles[@]}"
  else
    say PASS "ansible-py-compile (no python files)"
  fi
else
  say PASS "ansible-py-compile (skipped)"
fi

bash_syntax_ok=1
for f in scripts/*.sh; do
  [ -f "$f" ] || continue
  if ! bash -n "$f"; then
    bash_syntax_ok=0
  fi
done
if [ "$bash_syntax_ok" -eq 1 ]; then
  say PASS "shell-syntax"
else
  say FAIL "shell-syntax"
fi

if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if git diff --check; then
    say PASS "git-diff-check"
  else
    say FAIL "git-diff-check"
  fi
fi

echo "release-validation: pass=${PASS} fail=${FAIL} version=${VERSION}"
[ "$FAIL" -eq 0 ]
