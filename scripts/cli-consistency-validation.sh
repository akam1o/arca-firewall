#!/usr/bin/env bash
# Junos-style CLI consistency validation for v0.48.4.
#
# Runs arca-firewall's shared CLI acceptance tests and, when the arca-router
# checkout is available, runs the matching arca-router CLI tests for comparison.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO="${GO:-go}"
ROUTER_DIR="${ARCA_ROUTER_DIR:-$ROOT/../arca-router}"
cd "$ROOT"

echo "==> arca-firewall shared CLI tests"
"$GO" test ./internal/cli ./cmd/arcafwctl ./internal/daemon -count=1 \
  -run 'TestSharedSchema|TestNormalizeContext|TestApplyContext|TestParentContext|TestSharedCLIAlignment|TestShell|TestCLIConsistency|TestConfirmedCommit|TestConfigHistory|TestSRXCommandsLockCommitRollback'

if [ -d "$ROUTER_DIR/cmd/arca" ]; then
  echo "==> arca-router shared CLI tests ($ROUTER_DIR)"
  (cd "$ROUTER_DIR" && "$GO" test ./cmd/arca -count=1 \
    -run 'TestInteractiveEditPaths|TestInteractiveCompletionAndHelp|TestConfirmedCommitCLI|TestRecovery')
else
  echo "SKIP: arca-router checkout not found at $ROUTER_DIR (set ARCA_ROUTER_DIR to run comparison)"
fi
echo "cli-consistency-validation: PASS"
