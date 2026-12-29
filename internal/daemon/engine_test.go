package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

type fakeDP struct {
	applied        config.Config
	failClosed     bool
	failClosedSeen bool
	failApply      bool
	failRestore    bool
	applyCalls     int
	restoreFails   bool
	counters       map[string]uint64
	sessions       []dataplane.Session
}

func (f *fakeDP) Apply(cfg, prev config.Config) error {
	f.applyCalls++
	if f.failClosed {
		f.failClosedSeen = true
	}
	if f.failApply {
		f.failApply = false
		return errors.New("injected apply failure")
	}
	if f.failRestore && f.applyCalls > 1 {
		return errors.New("injected restore failure")
	}
	f.applied = cfg.Clone()
	return nil
}
func (f *fakeDP) InstallFailClosed() error { f.failClosed = true; return nil }
func (f *fakeDP) ClearFailClosed() error   { f.failClosed = false; return nil }
func (f *fakeDP) Counters() (map[string]uint64, error) {
	return f.counters, nil
}
func (f *fakeDP) Sessions(c config.Config) ([]dataplane.Session, error) {
	return f.sessions, nil
}
func (f *fakeDP) ConntrackStats() (dataplane.ConntrackStats, error) {
	return dataplane.ConntrackStats{Count: 1, Max: 100}, nil
}

func newTestEngine(t *testing.T, dp *fakeDP) (*Engine, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	statePath := filepath.Join(dir, "state.json")
	hookDir := filepath.Join(dir, "hooks")
	_ = os.MkdirAll(hookDir, 0755)
	e, err := NewEngine(cfgPath, statePath, hookDir, dp, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e, dir
}

func setBasic(t *testing.T, e *Engine) {
	t.Helper()
	for _, cmd := range []string{
		"set zone trust", "set zone untrust",
		"set interface eth1 zone trust", "set interface eth2 zone untrust",
		"set policy trust untrust allow-https match protocol tcp destination-port 443 then permit",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
}

func TestStartupFailsClosedBeforeApplyingPolicy(t *testing.T) {
	dp := &fakeDP{}
	_, _ = newTestEngine(t, dp)
	if !dp.failClosedSeen {
		t.Fatal("fail-closed rule must be installed before applying policy at startup")
	}
	if dp.failClosed {
		t.Fatal("fail-closed rule should be cleared after successful startup apply")
	}
}

func TestCommitCheckDoesNotApply(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	setBasic(t, e)
	if _, err := e.Execute("commit check", "configure"); err != nil {
		t.Fatal(err)
	}
	if dp.applied.Policies != nil {
		t.Fatal("commit check must not apply")
	}
	out, err := e.Execute("commit", "configure")
	if err != nil || !strings.Contains(out, "commit complete") {
		t.Fatalf("commit: %q %v", out, err)
	}
	if len(dp.applied.Policies) != 1 {
		t.Fatal("policy not applied")
	}
}

func TestConfirmedCommitTimeoutRollback(t *testing.T) {
	dp := &fakeDP{}
	e, dir := newTestEngine(t, dp)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	// Add a rule that will be rolled back.
	if _, err := e.Execute("set policy trust untrust allow-http match protocol tcp destination-port 80 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit confirmed 5", "configure"); err != nil {
		t.Fatal(err)
	}
	if len(dp.applied.Policies) != 2 {
		t.Fatal("confirmed commit not applied")
	}
	if e.Pending == nil {
		t.Fatal("pending commit not recorded")
	}
	// Persisted state must contain the pending deadline.
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || !strings.Contains(string(data), "deadline") {
		t.Fatalf("state not persisted: %v", err)
	}
	// Simulate expiry.
	e.Pending.Deadline = time.Now().Add(-time.Second)
	if err := e.rollbackActiveLocked(); err != nil {
		t.Fatal(err)
	}
	if len(dp.applied.Policies) != 1 || e.Pending != nil {
		t.Fatal("rollback did not restore committed configuration")
	}
}

func TestConfirmedCommitConfirmedBeforeDeadline(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set policy trust untrust allow-http match protocol tcp destination-port 80 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit confirmed 5", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if e.Pending != nil {
		t.Fatal("pending commit should be confirmed")
	}
	if len(e.Committed.Policies) != 2 {
		t.Fatal("confirmed config not committed")
	}
}

func TestApplyFailureRestoresPrevious(t *testing.T) {
	dp := &fakeDP{}
	e, dir := newTestEngine(t, dp)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	before := dp.applied.Clone()
	if _, err := e.Execute("set policy trust untrust allow-http match protocol tcp destination-port 80 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "hooks", "fail-apply"), []byte("1"), 0644)
	if _, err := e.Execute("commit", "configure"); err == nil {
		t.Fatal("expected commit failure")
	}
	if len(dp.applied.Policies) != len(before.Policies) || dp.failClosed {
		t.Fatalf("previous config not restored: policies=%d failclosed=%v", len(dp.applied.Policies), dp.failClosed)
	}
}

func TestRestoreFailureStopsForwarding(t *testing.T) {
	dp := &fakeDP{}
	e, dir := newTestEngine(t, dp)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set policy trust untrust allow-http match protocol tcp destination-port 80 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "hooks", "fail-apply"), []byte("1"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "hooks", "fail-restore"), []byte("1"), 0644)
	if _, err := e.Execute("commit", "configure"); err == nil {
		t.Fatal("expected commit failure")
	}
	if !e.FailClosed || !dp.failClosed || e.LastError == "" {
		t.Fatalf("expected fail-closed and logged error, got failclosed=%v last=%q", e.FailClosed, e.LastError)
	}
}
