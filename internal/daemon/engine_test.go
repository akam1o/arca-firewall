package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/cli"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/routing"
	"github.com/akam1o/arca-firewall/internal/suricata"
)

type fakeDP struct {
	applied        config.Config
	failClosed     bool
	failClosedSeen bool
	failApply      bool
	failRestore    bool
	applyCalls     int
	counters       map[string]uint64
	sessions       []dataplane.Session
	events         []dataplane.SessionEvent
	leaseSeconds   int
	exported       string
	imported       string
	blocked        []string
	flowBlocks     []dataplane.FlowBlock
	inspectionDrop bool
	routes         []routing.RouteEntry
	syncedRoutes   []routing.RouteEntry
	routeSyncs     int
	readRoutesErr  error
	policyRoutes   []routing.PolicyRoute
	policySyncs    int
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
func (f *fakeDP) DrainEvents() ([]dataplane.SessionEvent, error) { return f.events, nil }
func (f *fakeDP) SetLease(seconds int) error                     { f.leaseSeconds = seconds; return nil }
func (f *fakeDP) ExportSessions() (string, error)                { return f.exported, nil }
func (f *fakeDP) ImportSessions(text string) error               { f.imported = text; return nil }
func (f *fakeDP) SyncSessions(text string) error                 { f.imported = text; return nil }
func (f *fakeDP) IPsecStatus(details bool) (string, error)       { return "No active IPsec SAs.\n", nil }
func (f *fakeDP) SetBlockedSources(sources []string) error {
	f.blocked = append([]string(nil), sources...)
	return nil
}
func (f *fakeDP) SetFlowBlocks(blocks []dataplane.FlowBlock) error {
	f.flowBlocks = append([]dataplane.FlowBlock(nil), blocks...)
	return nil
}
func (f *fakeDP) SetInspectionPolicy(drop bool) error {
	f.inspectionDrop = drop
	return nil
}
func (f *fakeDP) ReadRoutes() ([]routing.RouteEntry, error) {
	if f.readRoutesErr != nil {
		return nil, f.readRoutesErr
	}
	return append([]routing.RouteEntry(nil), f.routes...), nil
}
func (f *fakeDP) SyncRoutes(routes []routing.RouteEntry) error {
	f.routeSyncs++
	f.syncedRoutes = append([]routing.RouteEntry(nil), routes...)
	return nil
}
func (f *fakeDP) SyncPolicyRoutes(routes []routing.PolicyRoute) error {
	f.policySyncs++
	f.policyRoutes = append([]routing.PolicyRoute(nil), routes...)
	return nil
}

func newTestEngine(t *testing.T, dp *fakeDP) (*Engine, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	statePath := filepath.Join(dir, "state.json")
	e, err := NewEngine(cfgPath, statePath, dp, nil)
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
	e.mu.Lock()
	e.confirmUnit = 100 * time.Millisecond
	e.mu.Unlock()
	start := time.Now()
	if _, err := e.Execute("commit confirmed 1", "configure"); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	pending, applied := e.Pending != nil, len(dp.applied.Policies)
	e.mu.Unlock()
	// Persisted state must contain the pending deadline.
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || !strings.Contains(string(data), "deadline") {
		t.Fatalf("state not persisted: %v", err)
	}
	if time.Since(start) < 100*time.Millisecond && (!pending || applied != 2) {
		t.Fatalf("confirmed commit not active before its deadline: pending=%v policies=%d", pending, applied)
	}
	// The rollback must come from the deadline timer, with no further command.
	rolledBack := false
	for wait := time.Now().Add(10 * time.Second); time.Now().Before(wait); time.Sleep(10 * time.Millisecond) {
		e.mu.Lock()
		rolledBack = e.Pending == nil
		e.mu.Unlock()
		if rolledBack {
			break
		}
	}
	if !rolledBack {
		t.Fatal("deadline timer did not roll the confirmed commit back")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(dp.applied.Policies) != 1 || dp.applied.Policies[0].Name != "allow-https" {
		t.Fatalf("rollback did not restore committed configuration: %+v", dp.applied.Policies)
	}
	if len(e.Committed.Policies) != 1 || len(e.Candidate.Policies) != 1 {
		t.Fatalf("committed=%d candidate=%d policies after rollback", len(e.Committed.Policies), len(e.Candidate.Policies))
	}
	var st persistentState
	data, err = os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	if st.Pending != nil || len(st.Committed.Policies) != 1 {
		t.Fatalf("rollback not persisted: pending=%v policies=%d", st.Pending != nil, len(st.Committed.Policies))
	}
}

func TestConfirmedCommitRollbackFailureStopsForwarding(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set policy trust untrust allow-http match protocol tcp destination-port 80 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.confirmUnit = 50 * time.Millisecond
	e.mu.Unlock()
	if _, err := e.Execute("commit confirmed 1", "configure"); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	dp.failApply = true
	e.mu.Unlock()
	done := false
	for wait := time.Now().Add(10 * time.Second); time.Now().Before(wait); time.Sleep(10 * time.Millisecond) {
		e.mu.Lock()
		done = e.Pending == nil
		e.mu.Unlock()
		if done {
			break
		}
	}
	if !done {
		t.Fatal("deadline timer did not run")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !dp.failClosed || !e.FailClosed || !strings.Contains(e.LastError, "rollback apply failed") {
		t.Fatalf("failed rollback left forwarding open: dp=%v engine=%v last=%q", dp.failClosed, e.FailClosed, e.LastError)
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
	e, _ := newTestEngine(t, dp)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	before := dp.applied.Clone()
	if _, err := e.Execute("set policy trust untrust allow-http match protocol tcp destination-port 80 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.failApply = true
	if _, err := e.Execute("commit", "configure"); err == nil {
		t.Fatal("expected commit failure")
	}
	if len(dp.applied.Policies) != len(before.Policies) || dp.failClosed {
		t.Fatalf("previous config not restored: policies=%d failclosed=%v", len(dp.applied.Policies), dp.failClosed)
	}
}

func TestPolicyReferencesMatchAndDiagnostics(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	setBasic(t, e)
	for _, cmd := range []string{
		"set address-book corp-nets address 192.0.2.0/24",
		"set address-book server-net address 198.51.100.10",
		"set application https protocol tcp destination-port 443",
		"set application http protocol tcp destination-port 80",
		"set application-set web application https",
		"set application-set web application http",
		"delete policy trust untrust allow-https",
		"set policy trust untrust deny-http match application http then deny",
		"set policy trust untrust allow-web match application-set web source-address-book corp-nets destination-address-book server-net then permit",
		"set policy trust untrust allow-web-fallback match application https source-address 192.0.2.0/24 destination-address 198.51.100.0/24 then permit",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if out, err := e.Execute("commit check", "configure"); err != nil {
		t.Fatalf("commit check: %v", err)
	} else if !strings.Contains(out, "succeeds") {
		t.Fatalf("unexpected commit check output: %s", out)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}

	out, err := e.Execute("show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Action: permit",
		"Applied rule: trust/untrust/allow-web",
		"2 rules matched",
		"application-set web",
		"* 2. trust/untrust/allow-web",
		"  3. trust/untrust/allow-web-fallback",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("policy-match missing %q:\n%s", want, out)
		}
	}

	out, err = e.Execute("show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Action: deny") || !strings.Contains(out, "Applied rule: trust/untrust/deny-http") {
		t.Fatalf("unexpected HTTP policy-match:\n%s", out)
	}

	dp.sessions = []dataplane.Session{{
		Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000",
		Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/allow-web", Expires: 120,
	}}
	out, err = e.Execute("show security flow session", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "REASON") || !strings.Contains(out, "first-match (2 rules matched") {
		t.Fatalf("session reason missing:\n%s", out)
	}

	// Undefined references must be rejected before apply.
	_, err = e.Execute("set policy trust untrust bad-app match application missing-app then permit", "configure")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "undefined application") {
		t.Fatalf("expected undefined application error, got %v", err)
	}
	if _, err := e.Execute("commit", "configure"); err == nil || !strings.Contains(err.Error(), "undefined application") {
		t.Fatalf("expected commit rejection, got %v", err)
	}
	if _, err := e.Execute("rollback", "configure"); err != nil {
		t.Fatal(err)
	}

	if _, err := e.Execute("delete address-book corp-nets", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "undefined address-book") {
		t.Fatalf("expected undefined address-book error, got %v", err)
	}
	if _, err := e.Execute("rollback", "configure"); err != nil {
		t.Fatal(err)
	}

	if _, err := e.Execute("delete application https", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "undefined application") {
		t.Fatalf("expected undefined application-set member error, got %v", err)
	}
}

func TestBackupRestoreAndMetrics(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Version = "0.5.0"
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	backup, err := e.Backup()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"format": "arca-firewall-backup"`, `"version": 1`, `"checksum"`, `"allow-https"`} {
		if !strings.Contains(backup, want) {
			t.Fatalf("backup missing %q:\n%s", want, backup)
		}
	}
	if _, err := e.Execute("set policy trust untrust allow-http match protocol tcp destination-port 80 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if len(e.Committed.Policies) != 2 {
		t.Fatalf("expected 2 policies before restore, got %d", len(e.Committed.Policies))
	}
	if out, err := e.Restore(backup); err != nil || !strings.Contains(out, "restore complete") {
		t.Fatalf("restore: %q %v", out, err)
	}
	if len(e.Committed.Policies) != 1 || len(dp.applied.Policies) != 1 {
		t.Fatalf("restore did not restore committed/applied config: %d/%d", len(e.Committed.Policies), len(dp.applied.Policies))
	}
	// Checksum corruption is rejected without changing active configuration.
	bad := strings.Replace(backup, `"checksum": "`, `"checksum": "00`, 1)
	if _, err := e.Restore(bad); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("expected checksum error, got %v", err)
	}
	if len(e.Committed.Policies) != 1 {
		t.Fatal("failed restore changed committed config")
	}

	dp.counters = map[string]uint64{
		"arca-rule:trust|untrust|allow-https": 5,
		"arca-default-drop":                   2,
		"arca-input-default-drop":             1,
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`arca_firewall_build_info{version="0.5.0"} 1`,
		`arca_firewall_policy_hits_total{rule="trust/untrust/allow-https",from_zone="trust",to_zone="untrust",action="permit"} 5`,
		`arca_firewall_policy_decisions_total{action="permit"} 5`,
		`arca_firewall_default_drops_total 2`,
		`arca_firewall_management_default_drops_total 1`,
		`arca_firewall_sessions_active 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
}

func TestSessionEventsLogged(t *testing.T) {
	dp := &fakeDP{events: []dataplane.SessionEvent{{
		Seq: 1, Kind: "START", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000",
		Dst: "198.51.100.10", DstPort: "443", TransSrc: "192.0.2.10", TransSrcPort: "40000",
		TransDst: "198.51.100.10", TransDstPort: "443", Rule: "trust/untrust/allow-https", Timestamp: 123,
	}, {
		Seq: 2, Kind: "CLOSE", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000",
		Dst: "198.51.100.10", DstPort: "443", TransSrc: "192.0.2.10", TransSrcPort: "40000",
		TransDst: "198.51.100.10", TransDstPort: "443", Rule: "trust/untrust/allow-https", Reason: "tcp-close", Timestamp: 124,
	}}}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	e.PollEvents()
	if len(e.RecentEvents) != 2 {
		t.Fatalf("expected 2 events, got %d", len(e.RecentEvents))
	}
	out, err := e.Execute("show system events", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "START") || !strings.Contains(out, "CLOSE") || !strings.Contains(out, "tcp-close") {
		t.Fatalf("unexpected events output: %s", out)
	}
}

func TestRestoreFailureStopsForwarding(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set policy trust untrust allow-http match protocol tcp destination-port 80 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.failApply = true
	dp.failRestore = true
	if _, err := e.Execute("commit", "configure"); err == nil {
		t.Fatal("expected commit failure")
	}
	if !e.FailClosed || !dp.failClosed || e.LastError == "" {
		t.Fatalf("expected fail-closed and logged error, got failclosed=%v last=%q", e.FailClosed, e.LastError)
	}
}

func TestEngineDatastoreMethods(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	setBasic(t, e)
	if err := e.Commit(""); err != nil {
		t.Fatal(err)
	}
	running, err := e.GetDatastore("running")
	if err != nil || len(running.Policies) != 1 {
		t.Fatalf("running: %+v %v", running, err)
	}
	cand, err := e.GetDatastore("candidate")
	if err != nil {
		t.Fatal(err)
	}
	cand.Hostname = "changed"
	if err := e.SetCandidate("", cand); err != nil {
		t.Fatal(err)
	}
	if err := e.ValidateCandidate(); err != nil {
		t.Fatal(err)
	}
	if err := e.CommitConfirmed("", 5); err != nil {
		t.Fatal(err)
	}
	if e.Pending == nil {
		t.Fatal("pending commit not set")
	}
	if err := e.CancelCommit(""); err != nil {
		t.Fatal(err)
	}
	if e.Pending != nil || e.Committed.Hostname == "changed" {
		t.Fatalf("cancel commit did not roll back: pending=%v hostname=%q", e.Pending, e.Committed.Hostname)
	}
	if err := e.DiscardCandidate(""); err != nil {
		t.Fatal(err)
	}
}

func TestSuricataAlertsBlockAndExpire(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	for _, cmd := range []string{
		"set suricata enabled true",
		"set suricata eve-log /var/log/suricata/eve.json",
		"set suricata block-alerts true",
		"set suricata block-timeout 1",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	alert := suricata.Alert{
		Timestamp: "2026-01-01T00:00:00Z", EventType: "alert",
		SrcIP: "192.0.2.50", SrcPort: 12345, DstIP: "198.51.100.10", DstPort: 443, Proto: "TCP",
		Signature: "ET TEST alert", SignatureID: 2000001, Category: "Test", Severity: 2, Action: "allowed",
	}
	if err := e.HandleSuricataAlert(alert); err != nil {
		t.Fatal(err)
	}
	if len(dp.blocked) != 1 || dp.blocked[0] != "192.0.2.50" {
		t.Fatalf("blocked sources: %v", dp.blocked)
	}
	out, err := e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(out, "ET TEST alert") || !strings.Contains(out, "192.0.2.50") {
		t.Fatalf("show suricata: %q %v", out, err)
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`arca_firewall_suricata_alerts_total{signature="ET TEST alert",category="Test",severity="2"} 1`,
		`arca_firewall_suricata_blocked_sources 1`,
		`arca_firewall_suricata_blocks_total 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
	time.Sleep(1100 * time.Millisecond)
	e.ExpireSuricataBlocks()
	if len(dp.blocked) != 0 {
		t.Fatalf("block did not expire: %v", dp.blocked)
	}
}

func TestLegacyBackupChecksumWithoutSuricata(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	cfg := config.NewDefault()
	cfg.Hostname = "legacy"
	cfg.Zones = []string{"trust"}
	cfg.Interfaces = map[string]string{"eth1": "trust"}
	cfg.Normalize()
	legacyJSON, err := cfg.MarshalLegacy(1)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(legacyJSON)
	bundle := fmt.Sprintf(`{"format":"arca-firewall-backup","version":1,"checksum":"%x","config":%s}`, sum, strings.TrimSpace(string(legacyJSON)))
	if _, err := e.Restore(bundle); err != nil {
		t.Fatalf("legacy restore failed: %v", err)
	}
	if e.Committed.Hostname != "legacy" {
		t.Fatalf("hostname=%q", e.Committed.Hostname)
	}
}

func TestSharedConfigurationLock(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	if _, err := e.ExecuteFor("cli-1", "configure", "operational"); err != nil {
		t.Fatal(err)
	}
	if e.LockHolder() != "cli-1" {
		t.Fatalf("lock holder = %q", e.LockHolder())
	}
	if _, err := e.ExecuteFor("cli-2", "set zone trust", "configure"); err == nil || !strings.Contains(err.Error(), "locked by cli-1") {
		t.Fatalf("expected lock error, got %v", err)
	}
	if err := e.AcquireLock("netconf-1"); err == nil {
		t.Fatal("expected netconf lock acquisition to fail")
	}
	if _, err := e.ExecuteFor("cli-1", "exit", "configure"); err != nil {
		t.Fatal(err)
	}
	if e.LockHolder() != "" {
		t.Fatalf("lock not released: %q", e.LockHolder())
	}
	if err := e.AcquireLock("netconf-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteFor("cli-2", "set zone trust", "configure"); err == nil {
		t.Fatal("CLI edit should fail while NETCONF holds lock")
	}
	if err := e.ReleaseLock("netconf-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteFor("cli-2", "set zone trust", "configure"); err != nil {
		t.Fatal(err)
	}
}

func TestSRXCommandsLockCommitRollbackAndDisplaySet(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interface eth1",
		"set security zones security-zone untrust interface eth2",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security policies from-zone trust to-zone untrust policy deny-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy deny-https then deny",
	} {
		if out, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v (out=%q)", cmd, err, out)
		}
	}
	if _, err := e.Execute("commit check", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show configuration | display set", "configure")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"set security zones security-zone trust",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("display set missing %q:\n%s", want, out)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if len(dp.applied.Policies) != 2 || dp.applied.Policies[0].Name != "allow-https" {
		t.Fatalf("applied policies: %+v", dp.applied.Policies)
	}
	// Insert deny before allow, then commit: first-match decision changes.
	if _, err := e.Execute("insert security policies from-zone trust to-zone untrust policy deny-https before policy allow-https", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if dp.applied.Policies[0].Name != "deny-https" {
		t.Fatalf("insert not applied: %+v", dp.applied.Policies)
	}
	out, err = e.Execute("show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443", "operational")
	if err != nil || !strings.Contains(out, "Action: deny") || !strings.Contains(out, "deny-https") {
		t.Fatalf("policy-match after insert: %v\n%s", err, out)
	}
	// Deactivate deny: active view changes, candidate shows inactive status.
	if _, err := e.Execute("deactivate security policies from-zone trust to-zone untrust policy deny-https", "configure"); err != nil {
		t.Fatal(err)
	}
	// run show uses active config, plain show in configure shows candidate.
	out, err = e.Execute("run show security policies", "configure")
	if err != nil || strings.Contains(out, "inactive") {
		t.Fatalf("run show should show active config: %v\n%s", err, out)
	}
	out, err = e.Execute("show security policies", "configure")
	if err != nil || !strings.Contains(out, "inactive") {
		t.Fatalf("configure show should show candidate status: %v\n%s", err, out)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err = e.Execute("show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443", "operational")
	if err != nil || !strings.Contains(out, "Action: permit") || !strings.Contains(out, "allow-https") {
		t.Fatalf("policy-match after deactivate: %v\n%s", err, out)
	}
	// Rollback discards candidate edits.
	if _, err := e.Execute("rename security policies from-zone trust to-zone untrust policy allow-https to policy allow-https-new", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("rollback", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.Candidate.FindPolicy("trust/untrust/allow-https"); !ok {
		t.Fatal("rollback did not restore candidate")
	}
}

func TestLoadSetMergeOverrideAndLock(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interface eth1",
		"set security zones security-zone untrust interface eth2",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit check", "configure"); err != nil {
		t.Fatal(err)
	}
	if len(e.Candidate.Policies) != 1 || e.Candidate.Policies[0].Name != "p1" {
		t.Fatalf("load set candidate: %+v", e.Candidate.Policies)
	}
	// load merge adds a policy while preserving existing order.
	merge := "set security policies from-zone trust to-zone untrust policy p2 match protocol tcp destination-port 80\nset security policies from-zone trust to-zone untrust policy p2 then deny\n"
	if _, err := e.LoadFor("", "load merge", merge); err != nil {
		t.Fatal(err)
	}
	if len(e.Candidate.Policies) != 2 || e.Candidate.Policies[0].Name != "p1" || e.Candidate.Policies[1].Name != "p2" {
		t.Fatalf("load merge candidate: %+v", e.Candidate.Policies)
	}
	// load override replaces candidate.
	override := "set security zones security-zone trust\nset security zones security-zone untrust\nset security policies from-zone trust to-zone untrust policy p3 match protocol tcp destination-port 443\nset security policies from-zone trust to-zone untrust policy p3 then deny\n"
	if _, err := e.LoadFor("", "load override", override); err != nil {
		t.Fatal(err)
	}
	if len(e.Candidate.Policies) != 1 || e.Candidate.Policies[0].Name != "p3" {
		t.Fatalf("load override candidate: %+v", e.Candidate.Policies)
	}
	// Lock held by another owner rejects load.
	e.mu.Lock()
	e.lockOwner = "cli-other"
	e.mu.Unlock()
	if _, err := e.LoadFor("", "load set", base); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("expected lock error, got %v", err)
	}
}

func TestLoadSetPreservesCandidateAndErrorIsAtomic(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	extra := "set security policies from-zone trust to-zone untrust policy p2 match protocol tcp destination-port 80\nset security policies from-zone trust to-zone untrust policy p2 then deny\n"
	if _, err := e.LoadFor("", "load set", extra); err != nil {
		t.Fatal(err)
	}
	if len(e.Candidate.Policies) != 2 || e.Candidate.Policies[0].Name != "p1" || e.Candidate.Policies[1].Name != "p2" {
		t.Fatalf("load set did not preserve existing candidate: %+v", e.Candidate.Policies)
	}
	before := e.Candidate.RenderSet()
	bad := "set security zones security-zone untrust\nset security policies from-zone trust to-zone untrust policy p3 match bogus x\n"
	if _, err := e.LoadFor("", "load set", bad); err == nil {
		t.Fatal("expected load error")
	}
	if e.Candidate.RenderSet() != before {
		t.Fatal("failed load changed candidate")
	}
	// load override replaces the entire candidate.
	override := "set security zones security-zone trust\nset security zones security-zone untrust\nset security policies from-zone trust to-zone untrust policy p3 match protocol tcp destination-port 443\nset security policies from-zone trust to-zone untrust policy p3 then deny\n"
	if _, err := e.LoadFor("", "load override", override); err != nil {
		t.Fatal(err)
	}
	if len(e.Candidate.Policies) != 1 || e.Candidate.Policies[0].Name != "p3" {
		t.Fatalf("load override did not replace candidate: %+v", e.Candidate.Policies)
	}
}

func TestScopedShowAndRelativeReapplyNoDiff(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set system hostname fw",
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security address-book corp address 192.0.2.0/24",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy deny-http match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy deny-http then deny",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	ctx := []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust"}
	out, err := e.ExecuteForContext("", "show", "configure", ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "allow-web") || strings.Contains(out, "address-book") || strings.Contains(out, "hostname") {
		t.Fatalf("show not scoped to subtree:\n%s", out)
	}
	rel, err := e.ExecuteForContext("", "show | display set", "configure", ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rel, "set policy allow-web match") || strings.Contains(rel, "set security policies") {
		t.Fatalf("display set not relative to subtree:\n%s", rel)
	}
	// Reapply the relative commands at the same hierarchy level.
	for _, line := range strings.Split(strings.TrimSpace(rel), "\n") {
		full := cli.ApplyContext(line, ctx)
		if _, err := e.ExecuteForContext("", full, "configure", ctx); err != nil {
			t.Fatalf("reapply %q: %v", line, err)
		}
	}
	if diff := config.Diff(e.Committed, e.Candidate); diff != "" {
		t.Fatalf("reapplying relative commands changed candidate:\n%s", diff)
	}
}

func TestShowPipelineMatchExceptCount(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security policies from-zone trust to-zone untrust policy deny-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy deny-https then deny",
		"set security policies from-zone trust to-zone untrust policy allow-http match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy allow-http then permit",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show security policies | match allow | except allow-http\\s | count", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "Count: 1" {
		t.Fatalf("unexpected pipeline count: %q", out)
	}
	out, err = e.Execute("show security policies | match allow | count", "operational")
	if err != nil || strings.TrimSpace(out) != "Count: 2" {
		t.Fatalf("unexpected match count: %q %v", out, err)
	}
	out, err = e.Execute("show security policies | match allow-https | except deny", "operational")
	if err != nil || !strings.Contains(out, "allow-https") || strings.Contains(out, "deny-https") || strings.Contains(out, "allow-http ") {
		t.Fatalf("unexpected filtered output: %q %v", out, err)
	}
}

func TestCommitAndQuitOnlyExitsOnSuccess(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	owner := "cli-test"
	if _, err := e.ExecuteFor(owner, "configure", "operational"); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
	} {
		if _, err := e.ExecuteFor(owner, cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.ExecuteFor(owner, "commit and-quit", "configure"); err != nil {
		t.Fatal(err)
	}
	if e.LockHolder() != "" {
		t.Fatalf("commit and-quit did not release lock: %q", e.LockHolder())
	}
	if len(e.Committed.Policies) != 1 {
		t.Fatal("commit and-quit did not commit")
	}
	// Failure keeps the lock and candidate so the session stays in config mode.
	if _, err := e.ExecuteFor(owner, "configure", "operational"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteFor(owner, "set security policies from-zone missing to-zone untrust policy bad then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteFor(owner, "commit and-quit", "configure"); err == nil {
		t.Fatal("expected commit and-quit failure")
	}
	if e.LockHolder() != owner {
		t.Fatalf("failed commit and-quit released lock: %q", e.LockHolder())
	}
	if _, ok := e.Candidate.FindPolicy("missing/untrust/bad"); !ok {
		t.Fatal("failed commit and-quit lost candidate")
	}
	if _, err := e.ExecuteFor(owner, "exit", "configure"); err != nil {
		t.Fatal(err)
	}
	if e.LockHolder() != "" {
		t.Fatal("exit did not release lock")
	}
}

func TestCommandAbbreviationRules(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	if _, err := e.Execute("sh system status", "operational"); err != nil {
		t.Fatalf("unambiguous show abbreviation failed: %v", err)
	}
	if _, err := e.Execute("s system status", "operational"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous command abbreviation should fail, got %v", err)
	}
}

func TestEngineDNSAndScheduleDynamicRefresh(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	loc := time.FixedZone("test", 9*3600)
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, loc) // Monday 10:00
	e.Now = func() time.Time { return now }
	dnsIP := "203.0.113.10"
	e.DNSLookup = func(host string) ([]string, error) {
		if host == "app.example.com" {
			return []string{dnsIP}, nil
		}
		return nil, fmt.Errorf("unexpected host %s", host)
	}
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security address-book global address web dns-name app.example.com",
		"set security schedules work daily start-time 09:00 end-time 17:00 days mon tue wed thu fri",
		"set security policies from-zone trust to-zone untrust policy allow-web match application arca-https source-address web",
		"set security policies from-zone trust to-zone untrust policy allow-web scheduler-name work",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if got := e.Committed.DNSResolved["app.example.com"]; len(got) != 1 || got[0] != "203.0.113.10" {
		t.Fatalf("commit did not resolve DNS: %+v", e.Committed.DNSResolved)
	}
	appliedBefore := dp.applyCalls
	// Same DNS/schedule state: no reapply.
	e.RefreshDynamic()
	if dp.applyCalls != appliedBefore {
		t.Fatalf("unchanged dynamic state reapplied: %d -> %d", appliedBefore, dp.applyCalls)
	}
	// DNS change triggers reapply with new resolution.
	dnsIP = "203.0.113.99"
	e.RefreshDynamic()
	if dp.applyCalls != appliedBefore+1 {
		t.Fatalf("DNS change did not reapply: %d -> %d", appliedBefore, dp.applyCalls)
	}
	if got := dp.applied.DNSResolved["app.example.com"]; len(got) != 1 || got[0] != "203.0.113.99" {
		t.Fatalf("applied DNS not updated: %+v", dp.applied.DNSResolved)
	}
	// Schedule transition triggers reapply.
	appliedBefore = dp.applyCalls
	now = time.Date(2026, 12, 28, 18, 0, 0, 0, loc)
	e.RefreshDynamic()
	if dp.applyCalls != appliedBefore+1 {
		t.Fatalf("schedule transition did not reapply: %d -> %d", appliedBefore, dp.applyCalls)
	}
	appliedBefore = dp.applyCalls
	e.RefreshDynamic()
	if dp.applyCalls != appliedBefore {
		t.Fatalf("steady schedule state reapplied: %d -> %d", appliedBefore, dp.applyCalls)
	}
}

func TestShowPolicyDiagnosticsCommand(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-all match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-all then permit",
		"set security policies from-zone trust to-zone untrust policy shadowed match protocol tcp destination-port 443 source-address 192.0.2.0/24",
		"set security policies from-zone trust to-zone untrust policy shadowed then deny",
		"set security policies from-zone trust to-zone untrust policy unused match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy unused then deny",
		"set security policies from-zone trust to-zone untrust policy off match protocol udp destination-port 5000",
		"set security policies from-zone trust to-zone untrust policy off then permit",
		"deactivate security policies from-zone trust to-zone untrust policy off",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.counters = map[string]uint64{
		dataplane.RuleCommentPrefix + "trust|untrust|allow-all": 7,
	}
	out, err := e.Execute("show security policies diagnostics", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"trust/untrust/allow-all", "used",
		"trust/untrust/shadowed", "shadowed", "trust/untrust/allow-all",
		"trust/untrust/unused", "unused",
		"trust/untrust/off", "inactive",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("diagnostics missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show security policy-diagnostics", "operational")
	if err != nil || !strings.Contains(out, "shadowed") {
		t.Fatalf("policy-diagnostics alias failed: %v\n%s", err, out)
	}
}

func TestPollEventsHonorsPolicyLogFlags(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	var buf bytes.Buffer
	e.Logger = log.New(&buf, "", 0)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-init match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-init then permit",
		"set security policies from-zone trust to-zone untrust policy allow-init then log session-init",
		"set security policies from-zone trust to-zone untrust policy allow-close match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-close then permit",
		"set security policies from-zone trust to-zone untrust policy allow-close then log session-close",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.events = []dataplane.SessionEvent{
		{Kind: "START", Protocol: "tcp", Src: "192.0.2.10", Dst: "198.51.100.10", Rule: "trust/untrust/allow-init"},
		{Kind: "START", Protocol: "tcp", Src: "192.0.2.10", Dst: "198.51.100.10", Rule: "trust/untrust/allow-close"},
		{Kind: "CLOSE", Protocol: "tcp", Src: "192.0.2.10", Dst: "198.51.100.10", Rule: "trust/untrust/allow-init", Reason: "timeout"},
		{Kind: "CLOSE", Protocol: "tcp", Src: "192.0.2.10", Dst: "198.51.100.10", Rule: "trust/untrust/allow-close", Reason: "timeout"},
	}
	e.PollEvents()
	out := buf.String()
	if !strings.Contains(out, "session-init rule=trust/untrust/allow-init") {
		t.Fatalf("missing session-init log:\n%s", out)
	}
	if strings.Contains(out, "session-init rule=trust/untrust/allow-close") {
		t.Fatalf("unexpected session-init log for allow-close:\n%s", out)
	}
	if !strings.Contains(out, "session-close rule=trust/untrust/allow-close") {
		t.Fatalf("missing session-close log:\n%s", out)
	}
	if strings.Contains(out, "session-close rule=trust/untrust/allow-init") {
		t.Fatalf("unexpected session-close log for allow-init:\n%s", out)
	}
}

func TestShowZoneProtectionAndMetrics(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust protection max-sessions 100",
		"set security zones security-zone trust protection session-rate 20",
		"set security zones security-zone trust protection anti-spoof",
		"set security zones security-zone trust protection allowed-source 192.0.2.0/24",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.counters = map[string]uint64{
		dataplane.ZoneCounterKey("trust", "session-limit-drops"): 2,
		dataplane.ZoneCounterKey("trust", "rate-drops"):          3,
		dataplane.ZoneCounterKey("trust", "packet-drops"):        4,
		dataplane.ZoneCounterKey("trust", "spoof-drops"):         5,
	}
	out, err := e.Execute("show security zones protection", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "trust") || !strings.Contains(out, "192.0.2.0/24") || !strings.Contains(out, "ANTI-SPOOF") {
		t.Fatalf("zone protection output missing fields:\n%s", out)
	}
	var trustLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "trust ") {
			trustLine = line
		}
	}
	fields := strings.Fields(trustLine)
	if len(fields) < 12 || fields[6] != "on" || strings.Join(fields[len(fields)-4:], ",") != "2,3,4,5" {
		t.Fatalf("unexpected zone protection counters line: %q\n%s", trustLine, out)
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`arca_firewall_zone_drops_total{zone="trust",reason="session_limit"} 2`,
		`arca_firewall_zone_drops_total{zone="trust",reason="rate_limit"} 3`,
		`arca_firewall_zone_drops_total{zone="trust",reason="packet_rate"} 4`,
		`arca_firewall_zone_drops_total{zone="trust",reason="spoof"} 5`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
}

func TestShowPoliciesFiltersDetailAndStructured(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone mgmt",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https description allow web",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22",
		"set security policies from-zone mgmt to-zone local policy allow-ssh then permit",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.counters = map[string]uint64{dataplane.RuleCommentPrefix + "trust|untrust|allow-https": 11}
	out, err := e.Execute("show security policies from-zone trust to-zone untrust", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "allow-https") || strings.Contains(out, "allow-ssh") || !strings.Contains(out, "11") {
		t.Fatalf("policy zone filter failed:\n%s", out)
	}
	out, err = e.Execute("show security policies detail from-zone trust to-zone untrust", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Policy: trust/untrust/allow-https", "Description: allow web", "Hits: 11", "Diagnostic:"} {
		if !strings.Contains(out, want) {
			t.Errorf("policy detail missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show security policies from-zone trust to-zone untrust | display json", "operational")
	if err != nil {
		t.Fatal(err)
	}
	var parsed []map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("policy json invalid: %v\n%s", err, out)
	}
	if len(parsed) != 1 || parsed[0]["key"] != "trust/untrust/allow-https" || parsed[0]["hits"].(float64) != 11 {
		t.Fatalf("unexpected policy json: %+v", parsed)
	}
	out, err = e.Execute("show security policies from-zone untrust to-zone untrust | display json", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "[]" {
		t.Fatalf("policy json without a matching policy = %q, want []", out)
	}
	out, err = e.Execute("show security policies | display json | match \"key\" | count", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "Count: 2" {
		t.Fatalf("filters after display json = %q, want Count: 2", out)
	}
	out, err = e.Execute("show security policies | match allow-https | display json", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "allow-https") || strings.Contains(out, "allow-ssh") || strings.Contains(out, "{") {
		t.Fatalf("filter before display json kept other lines:\n%s", out)
	}
	out, err = e.Execute("show security policies | display xml | no-more", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "<policies>") || !strings.Contains(out, "<key>trust/untrust/allow-https</key>") {
		t.Fatalf("policy xml invalid:\n%s", out)
	}
}

func TestShowSessionsFiltersSummaryTopTalkersAndStructured(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	dp.sessions = []dataplane.Session{
		{Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/allow-https", Expires: 100, Packets: 10, Bytes: 1000},
		{Protocol: "tcp", Src: "192.0.2.20", SrcPort: "40001", Dst: "198.51.100.20", DstPort: "443", Rule: "trust/untrust/allow-https", Expires: 200, Packets: 2, Bytes: 200},
		{Protocol: "udp", Src: "192.0.2.10", SrcPort: "5000", Dst: "203.0.113.10", DstPort: "53", Rule: "trust/untrust/allow-dns", Expires: 30, Packets: 1, Bytes: 100},
	}
	out, err := e.Execute("show security flow session protocol tcp destination-port 443 source-prefix 192.0.2.0/24", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "192.0.2.10:40000") || !strings.Contains(out, "192.0.2.20:40001") || strings.Contains(out, "allow-dns") {
		t.Fatalf("session filter failed:\n%s", out)
	}
	out, err = e.Execute("show security flow session summary", "operational")
	if err != nil {
		t.Fatal(err)
	}
	var summaryLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "trust/untrust/allow-https ") {
			summaryLine = line
		}
	}
	if !strings.Contains(out, "trust/untrust/allow-https") || !strings.Contains(out, "tcp") || strings.Join(strings.Fields(summaryLine)[2:], ",") != "2,12,1200" {
		t.Fatalf("session summary failed: %q\n%s", summaryLine, out)
	}
	out, err = e.Execute("show security flow session top-talkers 1", "operational")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "192.0.2.10") || !strings.Contains(lines[1], "1100") {
		t.Fatalf("top talkers failed:\n%s", out)
	}
	out, err = e.Execute("show security flow session protocol udp | display json", "operational")
	if err != nil {
		t.Fatal(err)
	}
	var parsed []map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("session json invalid: %v\n%s", err, out)
	}
	if len(parsed) != 1 || parsed[0]["protocol"] != "udp" || parsed[0]["bytes"].(float64) != 100 {
		t.Fatalf("unexpected session json: %+v", parsed)
	}
}

func TestPacketTraceCommandWithObservedSession(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security nat snat snat1 from-zone trust to-zone untrust protocol tcp destination-port 443 translate source 198.51.100.1",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.sessions = []dataplane.Session{{
		Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "203.0.113.10", DstPort: "443",
		TransSrc: "198.51.100.1", TransSrcPort: "40001", TransDst: "203.0.113.10", TransDstPort: "443",
		Rule: "trust/untrust/allow-https", Expires: 60, Packets: 3, Bytes: 300,
	}}
	out, err := e.Execute("show security packet-trace in-interface eth1 to-zone untrust protocol tcp source 192.0.2.10 source-port 40000 destination 203.0.113.10 destination-port 443", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Predicted action: permit",
		"Applied rule: trust/untrust/allow-https",
		"NAT prediction: rule=snat1 kind=snat",
		"Observed session: rule=trust/untrust/allow-https",
		"Observed match: yes",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("packet trace missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show security flow trace from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 203.0.113.10 destination-port 80", "operational")
	if err != nil || !strings.Contains(out, "Predicted action: deny") {
		t.Fatalf("flow trace deny failed: %v\n%s", err, out)
	}
}

func TestEngineTelemetrySyslogAndIPFIX(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	sysConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sysConn.Close()
	ipfixConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ipfixConn.Close()
	sysPort := sysConn.LocalAddr().(*net.UDPAddr).Port
	ipfixPort := ipfixConn.LocalAddr().(*net.UDPAddr).Port
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		fmt.Sprintf("set telemetry syslog host 127.0.0.1 port %d protocol udp facility local0", sysPort),
		fmt.Sprintf("set telemetry ipfix collector 127.0.0.1 port %d protocol udp source-id 3 interval 1", ipfixPort),
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if e.Syslog == nil || e.IPFIX == nil {
		t.Fatalf("telemetry senders not configured: syslog=%v ipfix=%v", e.Syslog, e.IPFIX)
	}
	dp.events = []dataplane.SessionEvent{{Kind: "START", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/allow-https", Timestamp: 1700000000}}
	e.PollEvents()
	_ = sysConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	n, _, err := sysConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("syslog not received: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "session event=START rule=trust/untrust/allow-https") {
		t.Fatalf("unexpected syslog: %q", string(buf[:n]))
	}
	dp.sessions = []dataplane.Session{{Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/allow-https", Packets: 4, Bytes: 400}}
	e.ExportTelemetry()
	_ = ipfixConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = ipfixConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ipfix not received: %v", err)
	}
	if n < 16 || buf[0] != 0 || buf[1] != 10 {
		t.Fatalf("unexpected ipfix packet: n=%d header=%x", n, buf[:4])
	}
	out, err := e.Execute("show system telemetry", "operational")
	if err != nil || !strings.Contains(out, "IPFIX:") || !strings.Contains(out, "Syslog:") {
		t.Fatalf("show telemetry failed: %v\n%s", err, out)
	}
}

func TestConfigHistoryCommitCommentRollbackCompare(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
	}, "\n")
	if _, err := e.LoadForAuthor("", "alice", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("", "alice", "commit comment first commit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("", "bob", "set security policies from-zone trust to-zone untrust policy p2 match protocol tcp destination-port 80", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("", "bob", "set security policies from-zone trust to-zone untrust policy p2 then deny", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("", "bob", "commit comment second commit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show system commit", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"second commit", "first commit", "bob", "alice"} {
		if !strings.Contains(out, want) {
			t.Fatalf("show system commit missing %q:\n%s", want, out)
		}
	}
	if len(e.Revisions) < 3 {
		t.Fatalf("expected initial + 2 revisions, got %d", len(e.Revisions))
	}
	// Candidate edit then rollback 0 discards it.
	if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy p3 match protocol udp destination-port 5000", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("rollback 0", "configure"); err != nil {
		t.Fatal(err)
	}
	if len(e.Candidate.Policies) != 2 {
		t.Fatalf("rollback 0 did not discard candidate: %+v", e.Candidate.Policies)
	}
	// rollback 1 loads previous revision (only p1) into candidate; compare works.
	if _, err := e.Execute("rollback 1", "configure"); err != nil {
		t.Fatal(err)
	}
	if len(e.Candidate.Policies) != 1 || e.Candidate.Policies[0].Name != "p1" {
		t.Fatalf("rollback 1 candidate wrong: %+v", e.Candidate.Policies)
	}
	out, err = e.Execute("show | compare", "configure")
	if err != nil || !strings.Contains(out, "p2") {
		t.Fatalf("compare after rollback 1 failed: %v\n%s", err, out)
	}
	// Compare candidate against rollback 2 (initial) shows p1 addition.
	out, err = e.Execute("show | compare rollback 2", "configure")
	if err != nil || !strings.Contains(out, "p1") {
		t.Fatalf("compare rollback 2 failed: %v\n%s", err, out)
	}
	// Persisted history survives reload.
	e2, err := NewEngine(e.ConfigPath, e.StatePath, dp, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(e2.Revisions) != len(e.Revisions) || e2.Revisions[len(e2.Revisions)-1].Comment != "second commit" {
		t.Fatalf("revisions not persisted: %+v", e2.Revisions)
	}
}

func TestAuditLogRedactionAndRBAC(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	// Configure RBAC while no RBAC is enabled yet.
	for _, cmd := range []string{
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user alice role admin",
		"set system rbac user bob role operator",
		"set system rbac user carol role read-only",
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
	} {
		if _, err := e.ExecuteForAuthorContext("", "alice", cmd, "configure", nil); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.ExecuteForAuthorContext("", "alice", "commit comment rbac enabled", "configure", nil); err != nil {
		t.Fatal(err)
	}
	// read-only can show but cannot mutate.
	if _, err := e.ExecuteForAuthorContext("", "carol", "show system status", "operational", nil); err != nil {
		t.Fatalf("carol show failed: %v", err)
	}
	if _, err := e.ExecuteForAuthorContext("", "carol", "set zone extra", "configure", nil); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("carol mutation should be denied, got %v", err)
	}
	// operator can edit candidate but cannot commit.
	if _, err := e.ExecuteForAuthorContext("", "bob", "set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443", "configure", nil); err != nil {
		t.Fatalf("bob edit failed: %v", err)
	}
	if _, err := e.ExecuteForAuthorContext("", "bob", "set security policies from-zone trust to-zone untrust policy p1 then permit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("", "bob", "commit", "configure", nil); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("bob commit should be denied, got %v", err)
	}
	if _, err := e.ExecuteForAuthorContext("", "alice", "commit comment bob edit", "configure", nil); err != nil {
		t.Fatalf("alice commit failed: %v", err)
	}
	// Secret redaction in audit detail.
	secretCmd := "set ipsec profile site_b zone untrust interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 pre-shared-key supersecret123"
	if _, err := e.ExecuteForAuthorContext("", "alice", secretCmd, "configure", nil); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show system audit limit 100", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"alice", "bob", "carol", "permission denied", "commit", "set"} {
		if !strings.Contains(out, want) {
			t.Fatalf("audit missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "supersecret123") {
		t.Fatalf("audit leaked secret:\n%s", out)
	}
	if !strings.Contains(out, "pre-shared-key ********") {
		t.Fatalf("audit did not show redacted secret:\n%s", out)
	}
	// Authorize exported helper.
	if err := e.Authorize("carol", "commit"); err == nil {
		t.Fatal("Authorize should deny carol commit")
	}
	if err := e.Authorize("alice", "commit"); err != nil {
		t.Fatalf("Authorize alice commit: %v", err)
	}
}

func TestSuricataIDSvsIPSAndInspectionFailurePolicy(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e.Now = func() time.Time { return now }
	for _, cmd := range []string{
		"set suricata enabled true",
		"set suricata eve-log /var/log/suricata/eve.json",
		"set suricata mode ids",
		"set suricata failure-policy drop",
		"set suricata block-timeout 60",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	alert := suricata.Alert{
		Timestamp: "2026-01-01T00:00:00Z", EventType: "alert",
		SrcIP: "192.0.2.50", SrcPort: 12345, DstIP: "198.51.100.10", DstPort: 443, Proto: "TCP",
		Signature: "ET TEST inline", SignatureID: 2000002, Category: "Test", Severity: 2, Action: "allowed",
	}
	if err := e.HandleSuricataAlert(alert); err != nil {
		t.Fatal(err)
	}
	if len(dp.flowBlocks) != 0 || len(dp.blocked) != 0 {
		t.Fatalf("IDS mode must only log: flows=%v blocked=%v", dp.flowBlocks, dp.blocked)
	}
	// In IDS mode an inspection failure does not drop transit traffic.
	e.SetSuricataInspectionHealth(false, "eve log not found")
	if dp.inspectionDrop {
		t.Fatal("IDS mode must not apply failure drop")
	}
	e.SetSuricataInspectionHealth(true, "ok")

	for _, cmd := range []string{"set suricata mode ips", "set suricata failure-policy drop"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if err := e.HandleSuricataAlert(alert); err != nil {
		t.Fatal(err)
	}
	if len(dp.flowBlocks) != 1 {
		t.Fatalf("IPS mode should block triggering flow: %+v", dp.flowBlocks)
	}
	fb := dp.flowBlocks[0]
	if fb.Proto != "tcp" || fb.Src != "192.0.2.50" || fb.SrcPort != 12345 || fb.Dst != "198.51.100.10" || fb.DstPort != 443 {
		t.Fatalf("unexpected flow block: %+v", fb)
	}
	if len(dp.blocked) != 0 {
		t.Fatalf("block-alerts=false should not add source block: %v", dp.blocked)
	}
	out, err := e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(out, "Mode: ips") || !strings.Contains(out, "Blocked flows: 1") || !strings.Contains(out, "ET TEST inline") {
		t.Fatalf("show suricata: %q %v", out, err)
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`arca_firewall_suricata_mode{mode="ips"} 1`,
		`arca_firewall_suricata_blocked_flows 1`,
		`arca_firewall_suricata_flow_blocks_total 1`,
		`arca_firewall_suricata_inspection_healthy 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
	// IPS inspection failure with failure-policy drop installs the drop gate.
	e.SetSuricataInspectionHealth(false, "eve log not found")
	if !dp.inspectionDrop {
		t.Fatal("IPS failure-policy drop should enable inspection drop")
	}
	out, err = e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(out, "Inspection: unavailable (eve log not found)") {
		t.Fatalf("show suricata unavailable: %q %v", out, err)
	}
	status, err := e.Execute("show system status", "operational")
	if err != nil || !strings.Contains(status, "Suricata: enabled (mode=ips inspection=unavailable") {
		t.Fatalf("status: %q %v", status, err)
	}
	e.SetSuricataInspectionHealth(true, "ok")
	if dp.inspectionDrop {
		t.Fatal("inspection recovery should clear drop gate")
	}
	now = now.Add(61 * time.Second)
	e.ExpireSuricataBlocks()
	if len(dp.flowBlocks) != 0 {
		t.Fatalf("flow block did not expire: %+v", dp.flowBlocks)
	}
}

func TestThreatFeedDropsEntriesOfThePreviousURL(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e.Now = func() time.Time { return now }
	e.FeedFetch = func(url string) ([]byte, error) {
		if url == "https://example.invalid/old.txt" {
			return []byte("192.0.2.10\n"), nil
		}
		return nil, errors.New("injected feed failure")
	}
	for _, cmd := range []string{"set security threat-feed badhosts url https://example.invalid/old.txt interval 60", "commit"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	e.PollThreatFeeds()
	if strings.Join(dp.blocked, ",") != "192.0.2.10" {
		t.Fatalf("blocked after first update: %v", dp.blocked)
	}
	for _, cmd := range []string{"set security threat-feed badhosts url https://example.invalid/new.txt interval 60", "commit"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	e.PollThreatFeeds()
	if len(dp.blocked) != 0 {
		t.Fatalf("entries of the previous URL must not stay under the new one: %v", dp.blocked)
	}
	out, err := e.Execute("show security threat-feed", "operational")
	if err != nil || !strings.Contains(out, "https://example.invalid/new.txt") || !strings.Contains(out, "injected feed failure") {
		t.Fatalf("show threat-feed: %q %v", out, err)
	}
}

func TestThreatFeedRetainsLastGoodAndPersists(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e.Now = func() time.Time { return now }
	var fetchErr error
	fetchData := []byte("# feed\n192.0.2.10\n198.51.100.0/24\n2001:db8::1\n")
	e.FeedFetch = func(url string) ([]byte, error) {
		if fetchErr != nil {
			return nil, fetchErr
		}
		return fetchData, nil
	}
	for _, cmd := range []string{
		"set security threat-feed badhosts url https://example.invalid/feed.txt interval 60",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.PollThreatFeeds()
	wantBlocked := []string{"192.0.2.10", "198.51.100.0/24", "2001:db8::1"}
	if strings.Join(dp.blocked, ",") != strings.Join(wantBlocked, ",") {
		t.Fatalf("blocked after first update: %v", dp.blocked)
	}
	out, err := e.Execute("show security threat-feed", "operational")
	if err != nil || !strings.Contains(out, "badhosts") || !strings.Contains(out, "https://example.invalid/feed.txt") {
		t.Fatalf("show threat-feed: %q %v", out, err)
	}
	metrics, _ := e.Metrics()
	for _, want := range []string{
		`arca_firewall_threat_feed_entries{feed="badhosts"} 3`,
		`arca_firewall_threat_feed_updates_total{feed="badhosts",result="success"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
	// Failed update retains the last good entries and records an error.
	now = now.Add(61 * time.Second)
	fetchErr = errors.New("injected feed failure")
	e.PollThreatFeeds()
	if strings.Join(dp.blocked, ",") != strings.Join(wantBlocked, ",") {
		t.Fatalf("failed update must retain entries: %v", dp.blocked)
	}
	out, err = e.Execute("show security threat-feed", "operational")
	if err != nil || !strings.Contains(out, "injected feed failure") {
		t.Fatalf("show threat-feed after failure: %q %v", out, err)
	}
	metrics, _ = e.Metrics()
	for _, want := range []string{
		`arca_firewall_threat_feed_entries{feed="badhosts"} 3`,
		`arca_firewall_threat_feed_updates_total{feed="badhosts",result="error"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q after failure:\n%s", want, metrics)
		}
	}
	// Invalid feed content is also rejected without replacing entries.
	now = now.Add(61 * time.Second)
	fetchErr = nil
	fetchData = []byte("not-an-ip\n")
	e.PollThreatFeeds()
	if strings.Join(dp.blocked, ",") != strings.Join(wantBlocked, ",") {
		t.Fatalf("invalid feed must retain entries: %v", dp.blocked)
	}
	// A later successful update replaces entries.
	now = now.Add(61 * time.Second)
	fetchData = []byte("203.0.113.7\n")
	e.PollThreatFeeds()
	if strings.Join(dp.blocked, ",") != "203.0.113.7" {
		t.Fatalf("successful update did not replace entries: %v", dp.blocked)
	}
	// Persisted last-good feed entries are applied on restart.
	now = now.Add(61 * time.Second)
	fetchErr = errors.New("offline")
	e.PollThreatFeeds()
	dp2 := &fakeDP{}
	e2, err := NewEngine(e.ConfigPath, e.StatePath, dp2, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if e2 == nil || strings.Join(dp2.blocked, ",") != "203.0.113.7" {
		t.Fatalf("persisted feed not applied on restart: %v", dp2.blocked)
	}
}

func TestConfigurationFilesArePrivate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "etc", "config.json")
	statePath := filepath.Join(dir, "lib", "state.json")
	for _, path := range []string{cfgPath, statePath, cfgPath + ".tmp"} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("{}\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	e, err := NewEngine(cfgPath, statePath, &fakeDP{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mode := func(path string) os.FileMode {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	// Files written world-readable by an earlier release are tightened at
	// startup, before any commit rewrites them.
	if got := mode(cfgPath); got != 0600 {
		t.Fatalf("existing configuration mode = %04o, want 0600", got)
	}
	if got := mode(statePath); got != 0600 {
		t.Fatalf("existing state mode = %04o, want 0600", got)
	}
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	// The leftover 0644 temporary file must not decide the final mode.
	if got := mode(cfgPath); got != 0600 {
		t.Fatalf("committed configuration mode = %04o, want 0600", got)
	}
	if got := mode(statePath); got != 0600 {
		t.Fatalf("committed state mode = %04o, want 0600", got)
	}
	if _, err := os.Stat(cfgPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary configuration left behind: %v", err)
	}
}
