package daemon

import (
	"io"
	"log"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func cfgHasZone(cfg config.Config, name string) bool {
	return hasZone(cfg.Zones, name)
}

// pendingEngine commits the basic configuration and then applies zone "first"
// with commit confirmed. It returns the confirmed configuration.
func pendingEngine(t *testing.T, dp *fakeDP, unit time.Duration) (*Engine, config.Config) {
	t.Helper()
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	t.Cleanup(e.Close)
	setBasic(t, e)
	executeAll(t, e, "commit", "set security zones security-zone first")
	e.mu.Lock()
	e.confirmUnit = unit
	confirmed := e.Committed.Clone()
	e.mu.Unlock()
	executeAll(t, e, "commit confirmed 1")
	return e, confirmed
}

func waitConfirmationEnd(t *testing.T, e *Engine) {
	t.Helper()
	for wait := time.Now().Add(10 * time.Second); time.Now().Before(wait); time.Sleep(5 * time.Millisecond) {
		e.mu.Lock()
		done := e.Pending == nil
		e.mu.Unlock()
		if done {
			return
		}
	}
	t.Fatal("the deadline timer did not end the confirmation")
}

func TestEditWhileConfirmedCommitIsPending(t *testing.T) {
	dp := &fakeDP{}
	e, confirmed := pendingEngine(t, dp, time.Hour)
	calls, rev, deadline := dp.applyCalls, e.currentRevisionLocked(), e.Pending.Deadline

	executeAll(t, e,
		"set security zones security-zone second",
		"delete security policies from-zone trust to-zone untrust policy allow-https",
	)
	if _, err := e.LoadFor("", "load set", "set security zones security-zone third\n"); err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfgHasZone(e.Candidate, "second") || !cfgHasZone(e.Candidate, "third") || len(e.Candidate.Policies) != 0 {
		t.Fatalf("candidate does not hold the edits: zones=%v policies=%d", e.Candidate.Zones, len(e.Candidate.Policies))
	}
	// Nothing of the edits is in operation, and the confirmation is as it was.
	if dp.applyCalls != calls || cfgHasZone(dp.applied, "second") || cfgHasZone(dp.applied, "third") || len(dp.applied.Policies) != 1 {
		t.Fatalf("an uncommitted edit reached the data plane: applies %d -> %d zones=%v", calls, dp.applyCalls, dp.applied.Zones)
	}
	if e.Pending == nil || !e.Pending.Deadline.Equal(deadline) || !sameConfig(e.Pending.Previous, confirmed) || !sameConfig(e.Committed, confirmed) || cfgHasZone(e.Pending.Applied, "second") {
		t.Fatal("an edit changed the pending confirmation")
	}
	if rev != e.currentRevisionLocked() {
		t.Fatalf("an edit changed the revision: %d -> %d", rev, e.currentRevisionLocked())
	}
	// show | compare is against the configuration in operation: it lists the
	// later edits and not what the confirmed commit applied.
	diff := mustShow(t, e, "show | compare", "configure")
	for _, want := range []string{"--- running, confirmation pending\n", "+        security-zone second;", "+        security-zone third;", "-            policy allow-https {"} {
		if !strings.Contains(diff, want) {
			t.Fatalf("show | compare lacks %q:\n%s", want, diff)
		}
	}
	for _, line := range strings.Split(diff, "\n") {
		if strings.Contains(line, "first") && !strings.HasPrefix(line, " ") {
			t.Fatalf("show | compare lists what the confirmed commit applied:\n%s", diff)
		}
	}
	if running := mustShow(t, e, "show configuration | display set", "operational"); strings.Contains(running, "second") || !strings.Contains(running, "first") {
		t.Fatalf("running configuration:\n%s", running)
	}
	status := mustShow(t, e, "show system status", "operational")
	for _, want := range []string{
		"Configuration: confirmed commit pending (rollback in ",
		"Rollback deadline: " + deadline.Format(time.RFC3339),
		"Configuration revision: " + strconv.Itoa(rev),
		"Candidate: uncommitted changes",
	} {
		if !strings.Contains(status, want) {
			t.Fatalf("show system status lacks %q:\n%s", want, status)
		}
	}
	if out := mustShow(t, e, "commit check", "configure"); out != "configuration check succeeds" || e.Pending == nil || !e.Pending.Deadline.Equal(deadline) || dp.applyCalls != calls {
		t.Fatalf("commit check changed the confirmation: %q", out)
	}

	// commit applies the edits and confirms the whole.
	executeAll(t, e, "commit")
	if e.Pending != nil || e.timer != nil {
		t.Fatal("commit did not end the confirmation")
	}
	for _, cfg := range []config.Config{e.Committed, dp.applied, e.Candidate} {
		if !cfgHasZone(cfg, "first") || !cfgHasZone(cfg, "second") || !cfgHasZone(cfg, "third") || len(cfg.Policies) != 0 {
			t.Fatalf("commit result: zones=%v policies=%d", cfg.Zones, len(cfg.Policies))
		}
	}
	if dp.applyCalls != calls+1 || e.currentRevisionLocked() != rev+1 {
		t.Fatalf("commit: applies %d -> %d, revision %d -> %d", calls, dp.applyCalls, rev, e.currentRevisionLocked())
	}
	status = mustShow(t, e, "show system status", "operational")
	if !strings.Contains(status, "Configuration: committed\n") || !strings.Contains(status, "Candidate: no uncommitted changes") || strings.Contains(status, "Rollback deadline") {
		t.Fatalf("show system status after the commit:\n%s", status)
	}
}

func TestDeadlineDiscardsEditsMadeAfterConfirmedCommit(t *testing.T) {
	dp := &fakeDP{}
	e, confirmed := pendingEngine(t, dp, 150*time.Millisecond)
	e.mu.Lock()
	calls := dp.applyCalls
	e.mu.Unlock()
	// The edit comes after the confirmed commit and is never committed.
	if _, err := e.Execute("set security zones security-zone second", "configure"); err != nil {
		t.Fatal(err)
	}
	waitConfirmationEnd(t, e)
	e.mu.Lock()
	defer e.mu.Unlock()
	// One apply, and it is the return to the confirmed configuration: the
	// edit was not put into operation on the way.
	if dp.applyCalls != calls+1 {
		t.Fatalf("applies after the confirmed commit: %d, want 1", dp.applyCalls-calls)
	}
	for name, cfg := range map[string]config.Config{"data plane": dp.applied, "committed": e.Committed, "candidate": e.Candidate} {
		if !sameConfig(cfg, confirmed) {
			t.Fatalf("%s is not the confirmed configuration after the deadline: zones=%v", name, cfg.Zones)
		}
	}
}

func TestRepeatedConfirmedCommitKeepsTheRestoreTarget(t *testing.T) {
	dp := &fakeDP{}
	e, confirmed := pendingEngine(t, dp, time.Hour)
	first := e.Pending.Deadline
	rev := e.currentRevisionLocked()
	executeAll(t, e, "set security zones security-zone second")
	e.mu.Lock()
	e.confirmUnit = 100 * time.Millisecond
	e.mu.Unlock()
	start := time.Now()
	out := mustShow(t, e, "commit confirmed 2", "configure")
	if !strings.Contains(out, "will roll back in 2 minute(s)") {
		t.Fatalf("commit confirmed: %q", out)
	}
	e.mu.Lock()
	if time.Since(start) < 200*time.Millisecond {
		if e.Pending == nil {
			t.Fatal("the second confirmed commit ended the confirmation")
		}
		// The time starts again; the restore target is still the last
		// confirmed configuration and not what the first one applied.
		if e.Pending.Deadline.Equal(first) || e.Pending.Minutes != 2 || e.Pending.Deadline.After(start.Add(time.Second)) {
			t.Fatalf("deadline not renewed: %v -> %v", first, e.Pending.Deadline)
		}
		if !sameConfig(e.Pending.Previous, confirmed) || !sameConfig(e.Committed, confirmed) || rev != e.currentRevisionLocked() {
			t.Fatal("the second confirmed commit moved the restore target")
		}
		if !cfgHasZone(dp.applied, "first") || !cfgHasZone(dp.applied, "second") {
			t.Fatalf("the second confirmed commit is not in operation: %v", dp.applied.Zones)
		}
	}
	e.mu.Unlock()
	waitConfirmationEnd(t, e)
	e.mu.Lock()
	defer e.mu.Unlock()
	for name, cfg := range map[string]config.Config{"data plane": dp.applied, "committed": e.Committed, "candidate": e.Candidate} {
		if !sameConfig(cfg, confirmed) {
			t.Fatalf("%s is not the confirmed configuration after the deadline: zones=%v", name, cfg.Zones)
		}
	}
}

func TestFailedCommitKeepsTheConfirmationPending(t *testing.T) {
	dp := &fakeDP{}
	e, confirmed := pendingEngine(t, dp, time.Hour)
	deadline, applied := e.Pending.Deadline, e.Pending.Applied.Clone()
	check := func(step string) {
		t.Helper()
		if e.Pending == nil || !e.Pending.Deadline.Equal(deadline) || e.timer == nil {
			t.Fatalf("%s: the confirmation is not pending with its deadline", step)
		}
		if !sameConfig(e.Pending.Previous, confirmed) || !sameConfig(e.Committed, confirmed) || !sameConfig(e.Pending.Applied, applied) || !sameConfig(dp.applied, applied) {
			t.Fatalf("%s: the confirmed or the running configuration changed", step)
		}
		if dp.failClosed || e.FailClosed {
			t.Fatalf("%s: forwarding stopped", step)
		}
	}
	// A candidate that the commit check refuses.
	executeAll(t, e,
		"set security screen ids-option edge icmp ping-of-death",
		"set security zones security-zone untrust screen edge",
	)
	calls := dp.applyCalls
	for _, cmd := range []string{"commit", "commit confirmed 3"} {
		if _, err := e.Execute(cmd, "configure"); err == nil || !strings.Contains(err.Error(), "configuration check failed") {
			t.Fatalf("%s: %v", cmd, err)
		}
		check(cmd + " with an invalid candidate")
	}
	if dp.applyCalls != calls {
		t.Fatal("a refused commit reached the data plane")
	}
	// A candidate that the data plane refuses: the running configuration is
	// restored and the confirmation stays.
	executeAll(t, e, "rollback 0", "set security zones security-zone second")
	for _, cmd := range []string{"commit", "commit confirmed 3"} {
		dp.failApply = true
		if _, err := e.Execute(cmd, "configure"); err == nil || !strings.Contains(err.Error(), "previous configuration restored") {
			t.Fatalf("%s: %v", cmd, err)
		}
		check(cmd + " with a failed apply")
		if !cfgHasZone(e.Candidate, "second") {
			t.Fatalf("%s: the candidate lost the edit", cmd)
		}
	}
	executeAll(t, e, "commit")
	if e.Pending != nil || !cfgHasZone(e.Committed, "first") || !cfgHasZone(e.Committed, "second") {
		t.Fatal("the commit after the failures did not confirm")
	}
}

func TestCommitEndsTheDeadline(t *testing.T) {
	dp := &fakeDP{}
	e, _ := pendingEngine(t, dp, 100*time.Millisecond)
	if _, err := e.Execute("set security zones security-zone second", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	confirmedInTime := cfgHasZone(e.Committed, "first")
	calls := dp.applyCalls
	e.mu.Unlock()
	if !confirmedInTime {
		t.Skip("the deadline passed before the commit; the host is too slow for this timing")
	}
	time.Sleep(300 * time.Millisecond)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.Pending != nil || dp.applyCalls != calls || !cfgHasZone(dp.applied, "first") || !cfgHasZone(dp.applied, "second") || !cfgHasZone(e.Committed, "second") {
		t.Fatalf("the deadline ran after the commit: applies %d -> %d zones=%v", calls, dp.applyCalls, dp.applied.Zones)
	}
}

func TestRollbackNumbersWhileConfirmedCommitIsPending(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	t.Cleanup(e.Close)
	executeAll(t, e,
		"set system host-name one", "commit comment first-commit",
		"set system host-name two", "commit comment second-commit",
		"set system host-name three",
	)
	if _, err := e.ExecuteForAuthorContext("", "alice", "commit confirmed 5", "configure", nil); err != nil {
		t.Fatal(err)
	}
	executeAll(t, e, "set system host-name four")
	host := func(cmd, want string) {
		t.Helper()
		executeAll(t, e, cmd)
		if e.Candidate.Hostname != want {
			t.Fatalf("%s: candidate host-name %q, want %q", cmd, e.Candidate.Hostname, want)
		}
		if e.Pending == nil || dp.applied.Hostname != "three" || e.Committed.Hostname != "two" {
			t.Fatalf("%s changed the confirmation: running %q committed %q", cmd, dp.applied.Hostname, e.Committed.Hostname)
		}
	}
	// Revision 0 is the configuration in operation, revision 1 the one the
	// deadline returns to.
	if out := mustShow(t, e, "show | compare rollback 0", "configure"); !strings.Contains(out, "- ") || !strings.Contains(out, "three") || !strings.Contains(out, "four") {
		t.Fatalf("show | compare rollback 0:\n%s", out)
	}
	if out := mustShow(t, e, "show | compare rollback 1", "configure"); !strings.Contains(out, "two") || !strings.Contains(out, "four") || strings.Contains(out, "three") {
		t.Fatalf("show | compare rollback 1:\n%s", out)
	}
	if out := mustShow(t, e, "rollback 0", "configure"); out != "candidate reset to the running configuration; the confirmed commit is still pending" {
		t.Fatalf("rollback 0: %q", out)
	}
	host("rollback 0", "three")
	host("rollback 1", "two")
	host("rollback 2", "one")
	host("rollback load 1", "two")
	host("rollback load 0", "three")
	commits := mustShow(t, e, "show system commit", "operational")
	lines := strings.Split(strings.TrimSpace(commits), "\n")
	if len(lines) < 4 {
		t.Fatalf("show system commit:\n%s", commits)
	}
	row0, row1, row2 := strings.Fields(lines[1]), strings.Fields(lines[2]), strings.Fields(lines[3])
	if row0[0] != "0" || row0[2] != "alice" || !strings.Contains(lines[1], "commit confirmed, rollback to revision 1 in ") {
		t.Fatalf("revision 0 is not the pending confirmed commit:\n%s", commits)
	}
	if row1[0] != "1" || row1[len(row1)-1] != "second-commit" || row2[0] != "2" || row2[len(row2)-1] != "first-commit" {
		t.Fatalf("the confirmed revisions are not numbered from 1:\n%s", commits)
	}
	// After the confirmation the numbers are the usual ones.
	executeAll(t, e, "commit")
	commits = mustShow(t, e, "show system commit", "operational")
	lines = strings.Split(strings.TrimSpace(commits), "\n")
	if f := strings.Fields(lines[1]); f[0] != "0" || strings.Contains(lines[1], "rollback to revision") {
		t.Fatalf("show system commit after the confirmation:\n%s", commits)
	}
	if f := strings.Fields(lines[2]); f[0] != "1" || f[len(f)-1] != "second-commit" {
		t.Fatalf("show system commit after the confirmation:\n%s", commits)
	}
	executeAll(t, e, "rollback 1")
	if e.Candidate.Hostname != "two" {
		t.Fatalf("rollback 1 after the confirmation: %q", e.Candidate.Hostname)
	}
	if out := mustShow(t, e, "rollback 0", "configure"); out != "candidate reset to committed configuration" || e.Candidate.Hostname != "three" {
		t.Fatalf("rollback 0 after the confirmation: %q %q", out, e.Candidate.Hostname)
	}
}

func TestRollbackWithoutRevisionCancelsTheConfirmedCommit(t *testing.T) {
	dp := &fakeDP{}
	e, confirmed := pendingEngine(t, dp, time.Hour)
	executeAll(t, e, "set security zones security-zone second")
	if out := mustShow(t, e, "rollback", "configure"); out != "rollback complete" {
		t.Fatalf("rollback: %q", out)
	}
	for name, cfg := range map[string]config.Config{"data plane": dp.applied, "committed": e.Committed, "candidate": e.Candidate} {
		if !sameConfig(cfg, confirmed) {
			t.Fatalf("%s is not the confirmed configuration after rollback: zones=%v", name, cfg.Zones)
		}
	}
	if e.Pending != nil || e.timer != nil {
		t.Fatal("rollback left the confirmation pending")
	}
}

func TestPendingConfirmationAndEditsAcrossARestart(t *testing.T) {
	dp := &fakeDP{}
	e, confirmed := pendingEngine(t, dp, time.Hour)
	executeAll(t, e, "set security zones security-zone second")
	e.mu.Lock()
	deadline := e.Pending.Deadline
	err := e.persistLocked()
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Within the deadline: the applied configuration is in operation again,
	// the candidate keeps its edit, and the restore target is the same.
	dp2 := &fakeDP{}
	e2, err := NewEngine(e.ConfigPath, e.StatePath, dp2, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e2.Close)
	if e2.Pending == nil || !e2.Pending.Deadline.Equal(deadline) || e2.timer == nil {
		t.Fatalf("the confirmation did not resume: %+v", e2.Pending)
	}
	if !cfgHasZone(dp2.applied, "first") || cfgHasZone(dp2.applied, "second") || !sameConfig(e2.Pending.Previous, confirmed) || !sameConfig(e2.Committed, confirmed) {
		t.Fatalf("restart within the deadline: running zones=%v", dp2.applied.Zones)
	}
	if !cfgHasZone(e2.Candidate, "second") {
		t.Fatalf("restart within the deadline lost the stored candidate: %v", e2.Candidate.Zones)
	}
	// Past the deadline: the confirmed configuration is in operation and the
	// candidate is that configuration.
	e2.mu.Lock()
	e2.Pending.Deadline = time.Now().Add(-time.Second)
	err = e2.persistLocked()
	e2.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	dp3 := &fakeDP{}
	e3, err := NewEngine(e2.ConfigPath, e2.StatePath, dp3, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e3.Close)
	if e3.Pending != nil {
		t.Fatal("restart past the deadline left the confirmation pending")
	}
	for name, cfg := range map[string]config.Config{"data plane": dp3.applied, "committed": e3.Committed, "candidate": e3.Candidate} {
		if !sameConfig(cfg, confirmed) {
			t.Fatalf("%s is not the confirmed configuration after a restart past the deadline: zones=%v", name, cfg.Zones)
		}
	}
}
