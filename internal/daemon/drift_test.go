package daemon

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

type driftDP struct {
	*fakeDP
	rows       []dataplane.Drift
	calls      []string
	fail, skip bool
}

func (d *driftDP) ConfigurationDrift(config.Config) []dataplane.Drift { return d.rows }
func (d *driftDP) ReconcileTarget(_ config.Config, target string) error {
	d.calls = append(d.calls, target)
	if d.fail {
		return errors.New("sensitive backend output")
	}
	if !d.skip {
		for i, r := range d.rows {
			if strings.HasPrefix(r.Target, target) {
				d.rows[i].Actual = r.Expected
			}
		}
	}
	return nil
}

func TestDriftReviewAndAudit(t *testing.T) {
	d := &driftDP{fakeDP: &fakeDP{}, rows: []dataplane.Drift{{Target: "vpp", Expected: "a", Actual: "b"}, {Target: "nftables", Expected: "c", Actual: "c"}}}
	e := setupWebRBACEngine(t, d.fakeDP)
	defer e.Close()
	e.DP = d
	cmd := func(user, line, want string) string {
		t.Helper()
		out, err := e.ExecuteForAuthorContext("lab", user, line, "operational", nil)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("%s: %s %v", line, out, err)
		}
		return out
	}
	const request = "request system reconcile"
	preview := cmd("viewer", "show system configuration-drift", "")
	if !strings.Contains(preview, "vpp: drift") || cmd("admin", request, "") != preview {
		t.Fatal(preview)
	}
	fields := strings.Fields(preview)
	apply := request + " confirm " + fields[len(fields)-1]
	cmd("viewer", apply, "permission denied")
	cmd("op", apply, "permission denied")
	e.lockOwner = "other"
	cmd("admin", apply, "locked")
	e.lockOwner = ""
	e.Candidate.Hostname = "edited"
	cmd("admin", apply, "uncommitted")
	e.Candidate = e.Committed.Clone()
	e.Pending = &PendingCommit{Applied: e.Committed.Clone()}
	cmd("admin", apply, "pending")
	e.Pending = nil
	e.FailClosed = true
	cmd("admin", apply, "fail-closed")
	e.FailClosed = false
	e.HAStatus = func() (string, bool, bool) { return "", true, false }
	cmd("admin", apply, "standby")
	e.HAStatus = nil
	d.rows[0].Error = "unreachable"
	cmd("admin", apply, "unknown")
	d.rows[0].Error = ""
	d.rows[0].Actual = "changed"
	cmd("admin", apply, "stale")
	if len(d.calls) != 0 {
		t.Fatal(d.calls)
	}
	d.rows[0].Actual = "b"
	d.fail = true
	cmd("admin", apply, "reconcile failed")
	d.fail = false
	d.skip = true
	cmd("admin", apply, "verification failed")
	d.skip = false
	revisions := len(e.Revisions)
	cmd("admin", apply, "")
	cmd("admin", apply, "stale")
	if len(e.Revisions) != revisions || strings.Join(d.calls, ",") != "vpp,vpp,vpp" {
		t.Fatal(d.calls)
	}
	state, err := os.ReadFile(e.StatePath)
	if err != nil || !strings.Contains(string(state), "verified in-sync") || strings.Contains(string(state), "sensitive backend") {
		t.Fatal("audit persistence or redaction failed", err)
	}
}
