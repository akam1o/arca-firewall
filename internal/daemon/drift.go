package daemon

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

type driftBackend interface {
	ConfigurationDrift(config.Config) []dataplane.Drift
	ReconcileTarget(config.Config, string) error
}

type driftReview struct {
	text, token string
	targets     []string
	unknown     bool
}

func (e *Engine) reviewLocked() (driftReview, error) {
	dp, ok := e.DP.(driftBackend)
	if !ok {
		return driftReview{}, fmt.Errorf("configuration drift unavailable on this backend")
	}
	cfg := e.activeConfigLocked()
	rows := dp.ConfigurationDrift(cfg)
	if len(rows) == 0 {
		return driftReview{}, fmt.Errorf("empty drift report")
	}
	var r driftReview
	var b strings.Builder
	seen := map[string]bool{}
	for _, row := range rows {
		if row.Error != "" || row.Expected == "" || row.Actual == "" {
			fmt.Fprintf(&b, "%s: unknown %s\n", row.Target, row.Error)
			r.unknown = true
			continue
		}
		if row.Expected == row.Actual {
			fmt.Fprintf(&b, "%s: in-sync\n", row.Target)
			continue
		}
		fmt.Fprintf(&b, "%s: drift expected=%s observed=%s\n", row.Target, row.Expected, row.Actual)
		target := strings.SplitN(row.Target, "-", 2)[0]
		if !seen[target] {
			r.targets = append(r.targets, target)
			seen[target] = true
		}
	}
	if !r.unknown && len(r.targets) > 0 {
		r.token = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s %v", candidateHashLocked(cfg), rows))))
		fmt.Fprintf(&b, "Review digest: %s\n", r.token)
	}
	r.text = b.String()
	return r, nil
}

func (e *Engine) driftPreviewLocked() (string, error) {
	r, err := e.reviewLocked()
	return r.text, err
}

func (e *Engine) reconcileLocked(tokens []string, author string) (string, error) {
	if len(tokens) == 3 {
		return e.driftPreviewLocked()
	}
	if len(tokens) != 5 || tokens[3] != "confirm" {
		return "", fmt.Errorf("usage: request system reconcile [confirm <review-digest>]")
	}
	if _, enabled := e.roleForAuthorLocked(author); !enabled {
		return "", fmt.Errorf("reconcile requires RBAC enabled")
	}
	if err := e.checkDirectWriteLocked(author); err != nil {
		return "", err
	}
	if e.FailClosed {
		return "", fmt.Errorf("cannot reconcile while fail-closed")
	}
	if e.HAStatus != nil {
		if _, enabled, active := e.HAStatus(); enabled && !active {
			return "", fmt.Errorf("cannot reconcile on standby")
		}
	}
	cfg := e.Committed.Clone()
	if err := e.validateCommitLocked(cfg); err != nil {
		return "", err
	}
	r, err := e.reviewLocked()
	if err != nil {
		return "", err
	}
	if r.unknown {
		return "", fmt.Errorf("unknown backend state; review configuration-drift")
	}
	if r.token == "" || tokens[4] != r.token {
		return "", fmt.Errorf("stale or missing review digest; run show system configuration-drift")
	}
	dp := e.DP.(driftBackend)
	var applied []string
	for _, target := range r.targets {
		if err := dp.ReconcileTarget(cfg, target); err != nil {
			return "", fmt.Errorf("%s reconcile failed; applied=%v; recheck configuration-drift", target, applied)
		}
		applied = append(applied, target)
	}
	after, err := e.reviewLocked()
	if err != nil || after.unknown || len(after.targets) > 0 {
		return "", fmt.Errorf("verification failed after applying %v; recheck configuration-drift", applied)
	}
	return "reconciled " + strings.Join(applied, ", ") + "; verified in-sync", nil
}
