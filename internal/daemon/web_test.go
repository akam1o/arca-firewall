package daemon

import (
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/webui"
)

func setupWebRBACEngine(t *testing.T, dp *fakeDP) *Engine {
	t.Helper()
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	for _, cmd := range []string{
		"set zone trust", "set zone untrust",
		"set interface eth1 zone trust", "set interface eth2 zone untrust",
		"set policy trust untrust allow-web match protocol tcp destination-port 443 then permit",
		"set policy trust untrust deny-dns match protocol udp destination-port 53 then deny",
		"set nat snat snat1 from-zone trust to-zone untrust protocol tcp destination-port 443 source-address 192.0.2.0/24 translate source 198.51.100.1",
		"set ipsec profile site_b zone untrust interface eth2 local-address 198.51.100.1 remote-address 203.0.113.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 pre-shared-key supersecret123 initiator",
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user admin role admin",
		"set system rbac user op role operator",
		"set system rbac user viewer role read-only",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.sessions = []dataplane.Session{{
		Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000",
		Dst: "198.51.100.10", DstPort: "443", TransSrc: "198.51.100.1", TransSrcPort: "40000",
		Rule: "trust/untrust/allow-web", Expires: 120, Packets: 10, Bytes: 1000,
	}}
	return e
}

func TestWebSnapshotTracesSessionsAndRedactsSecrets(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	snap, err := e.WebSnapshot("viewer")
	if err != nil {
		t.Fatal(err)
	}
	if !snap.RBACEnabled || snap.Role != "read-only" {
		t.Fatalf("unexpected role: rbac=%v role=%q", snap.RBACEnabled, snap.Role)
	}
	if len(snap.Sessions) != 1 {
		t.Fatalf("sessions: %+v", snap.Sessions)
	}
	s := snap.Sessions[0]
	if s.PolicyAction != "permit" || s.PolicyMatch == "" || s.NATRule != "snat1" || s.NATKind != "snat" || s.NATTranslation != "source 198.51.100.1" {
		t.Fatalf("session not traced to policy/NAT: %+v", s)
	}
	if len(snap.Dashboard.TopSources) != 1 || snap.Dashboard.TopSources[0].Source != "192.0.2.10" {
		t.Fatalf("top sources: %+v", snap.Dashboard.TopSources)
	}
	var cell *webuiZonePair
	for i := range snap.ZoneMatrix {
		if snap.ZoneMatrix[i].From == "trust" && snap.ZoneMatrix[i].To == "untrust" {
			cell = &webuiZonePair{Permit: snap.ZoneMatrix[i].PermitRules, Total: snap.ZoneMatrix[i].TotalRules}
		}
	}
	if cell == nil || cell.Permit != 1 || cell.Total != 2 {
		t.Fatalf("zone matrix cell: %+v (%+v)", cell, snap.ZoneMatrix)
	}
	if strings.Contains(snap.Candidate, "supersecret123") || strings.Contains(snap.Committed, "supersecret123") || strings.Contains(snap.Diff, "supersecret123") {
		t.Fatalf("snapshot leaked pre-shared key:\n%s\n%s\n%s", snap.Candidate, snap.Committed, snap.Diff)
	}
	if !strings.Contains(snap.Candidate, "pre-shared-key ********") {
		t.Fatalf("candidate should show redacted PSK:\n%s", snap.Candidate)
	}
	if len(snap.Interfaces) != 2 || snap.Pending != nil || snap.System.Hostname == "" {
		t.Fatalf("unexpected snapshot system/interfaces: %+v %+v", snap.System, snap.Interfaces)
	}
}

type webuiZonePair struct{ Permit, Total int }

func TestWebRBACWorkflowAndStaleCandidate(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	owner := "web-session-1"
	// Viewer cannot acquire lock or mutate.
	if err := e.WebLock(owner, "viewer"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("viewer lock should fail: %v", err)
	}
	if _, err := e.WebApply(owner, "viewer", "set zone dmz"); err == nil {
		t.Fatal("viewer apply should fail")
	}
	if _, err := e.WebCheck(owner, "viewer", ""); err == nil {
		t.Fatal("viewer check should fail")
	}
	if _, err := e.WebCommit(owner, "viewer", "commit", 0, "x"); err == nil {
		t.Fatal("viewer commit should fail")
	}
	// Operator can lock, edit, compare/check, but cannot commit.
	if err := e.WebLock(owner, "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.WebApply(owner, "op", "set zone dmz\nset policy trust dmz allow-op match protocol tcp destination-port 8443 then permit"); err != nil {
		t.Fatal(err)
	}
	snap, err := e.WebSnapshot("op")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Diff == "" || snap.CandidateHash == snap.CommittedHash {
		t.Fatalf("candidate diff/hash missing: %+v", snap)
	}
	if out, err := e.WebCheck(owner, "op", snap.CandidateHash); err != nil || !strings.Contains(out, "succeeds") {
		t.Fatalf("operator check: %q %v", out, err)
	}
	if _, err := e.WebCommit(owner, "op", "commit", 0, snap.CandidateHash); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("operator commit should be denied: %v", err)
	}
	if err := e.WebUnlock(owner, "op"); err != nil {
		t.Fatal(err)
	}
	// Admin flow: stale comparison rejected, fresh check/commit works.
	adminOwner := "web-session-2"
	if err := e.WebLock(adminOwner, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.WebApply(adminOwner, "admin", "set zone dmz\nset policy trust dmz allow-admin match protocol tcp destination-port 9443 then permit"); err != nil {
		t.Fatal(err)
	}
	snap, _ = e.WebSnapshot("admin")
	reviewed := snap.CandidateHash
	if _, err := e.ExecuteForAuthorContext(adminOwner, "admin", "set zone staging", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.WebCommit(adminOwner, "admin", "commit", 0, reviewed); err == nil || !strings.Contains(err.Error(), "candidate changed since comparison") {
		t.Fatalf("stale commit should fail: %v", err)
	}
	if len(dp.applied.Policies) != 2 {
		t.Fatalf("stale commit applied candidate: %d policies", len(dp.applied.Policies))
	}
	snap, _ = e.WebSnapshot("admin")
	if out, err := e.WebCheck(adminOwner, "admin", snap.CandidateHash); err != nil || !strings.Contains(out, "succeeds") {
		t.Fatalf("admin check: %q %v", out, err)
	}
	if _, err := e.WebCommit(adminOwner, "admin", "commit", 0, snap.CandidateHash); err != nil {
		t.Fatal(err)
	}
	if len(dp.applied.Policies) != 4 {
		t.Fatalf("admin commit not applied: %d policies", len(dp.applied.Policies))
	}
	// Audit includes actor/time/outcome entries including denials.
	foundDeny, foundOK := false, false
	for _, a := range e.AuditLog {
		if a.Action == "commit" && a.Outcome == "error" {
			foundDeny = true
		}
		if a.Action == "commit" && a.Outcome == "ok" && a.Author == "admin" {
			foundOK = true
		}
	}
	if !foundDeny || !foundOK {
		t.Fatalf("audit missing web outcomes: %+v", e.AuditLog)
	}
}

func TestWebCommitConfirmedCheckAndRollbackPersistence(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngineHelper(t, dp)
	owner := "web-confirm"
	if err := e.WebLock(owner, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.WebApply(owner, "admin", "set policy trust untrust allow-temp match protocol tcp destination-port 8080 then permit"); err != nil {
		t.Fatal(err)
	}
	snap, _ := e.WebSnapshot("admin")
	if _, err := e.WebCommit(owner, "admin", "confirmed", 5, snap.CandidateHash); err != nil {
		t.Fatal(err)
	}
	if e.Pending == nil {
		t.Fatal("pending commit not set")
	}
	deadline := e.Pending.Deadline
	if snap, _ := e.WebSnapshot("admin"); snap.Pending == nil || snap.Pending.RemainingSeconds <= 0 || snap.Pending.Deadline != deadline {
		t.Fatalf("pending deadline not exposed: %+v", snap.Pending)
	}
	// Commit Check must not alter running configuration or the pending deadline.
	snap, _ = e.WebSnapshot("admin")
	if _, err := e.WebCheck(owner, "admin", snap.CandidateHash); err != nil {
		t.Fatal(err)
	}
	if e.Pending == nil || !e.Pending.Deadline.Equal(deadline) {
		t.Fatal("commit check changed pending deadline")
	}
	if len(dp.applied.Policies) != 3 {
		t.Fatalf("commit check changed applied config: %d", len(dp.applied.Policies))
	}
	// Confirm before deadline; committed config must survive restart.
	if _, err := e.WebCommit(owner, "admin", "confirm", 0, snap.CandidateHash); err != nil {
		t.Fatal(err)
	}
	if e.Pending != nil {
		t.Fatal("confirm did not clear pending")
	}
	dp2 := &fakeDP{}
	e2, err := NewEngine(e.ConfigPath, e.StatePath, e.HookDir, dp2, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(e2.Committed.Policies) != 3 || len(dp2.applied.Policies) != 3 {
		t.Fatalf("confirmed config not persisted after restart: committed=%d applied=%d", len(e2.Committed.Policies), len(dp2.applied.Policies))
	}
	// Temporary apply then expire while browser is disconnected; daemon restart
	// restores committed config (without the temporary policy).
	if err := e2.WebLock("web-expire", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.WebApply("web-expire", "admin", "set policy trust untrust allow-expire match protocol tcp destination-port 9090 then permit"); err != nil {
		t.Fatal(err)
	}
	snap, _ = e2.WebSnapshot("admin")
	if _, err := e2.WebCommit("web-expire", "admin", "confirmed", 5, snap.CandidateHash); err != nil {
		t.Fatal(err)
	}
	e2.mu.Lock()
	e2.Pending.Deadline = time.Now().Add(-time.Second)
	err = e2.persistLocked()
	e2.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	dp3 := &fakeDP{}
	e3, err := NewEngine(e2.ConfigPath, e2.StatePath, e2.HookDir, dp3, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if e3.Pending != nil || len(e3.Committed.Policies) != 3 || len(dp3.applied.Policies) != 3 {
		t.Fatalf("expired pending not rolled back on restart: pending=%v committed=%d applied=%d", e3.Pending, len(e3.Committed.Policies), len(dp3.applied.Policies))
	}
}

// setupWebRBACEngineHelper avoids depending on setupWebRBACEngine's session fixture.
func setupWebRBACEngineHelper(t *testing.T, dp *fakeDP) *Engine {
	return setupWebRBACEngine(t, dp)
}

func TestWebSnapshotEditorsImpactAndWebTrace(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	for _, cmd := range []string{
		"set security address-book corp address 192.0.2.0/24",
		"set security address-book global address web 198.51.100.10",
	} {
		if _, err := e.ExecuteForAuthorContext("test", "admin", cmd, "configure", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.ExecuteForAuthorContext("test", "admin", "commit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	owner := "web-trace-1"
	if err := e.WebLock(owner, "admin"); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"set security policies from-zone trust to-zone untrust policy deny-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy deny-https then deny",
		"insert security policies from-zone trust to-zone untrust policy deny-https before policy allow-web",
	} {
		if _, err := e.WebApply(owner, "admin", cmd); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	snap, err := e.WebSnapshot("admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.AddressBooks) != 1 || snap.AddressBooks[0].Name != "corp" || len(snap.NamedAddresses) != 1 || snap.NamedAddresses[0].Name != "web" {
		t.Fatalf("snapshot address editors: books=%+v named=%+v", snap.AddressBooks, snap.NamedAddresses)
	}
	if len(snap.CandidatePolicies) < 3 || len(snap.CandidateNATRules) != 1 {
		t.Fatalf("snapshot candidate editors: policies=%+v nat=%+v", snap.CandidatePolicies, snap.CandidateNATRules)
	}
	if !strings.Contains(snap.Impact, "Policy impact analysis") || !strings.Contains(snap.Impact, "trust/untrust/allow-web") {
		t.Fatalf("snapshot impact missing candidate change:\n%s", snap.Impact)
	}
	// Seed a related session event and alert for trace correlation.
	e.RecentEvents = []dataplane.SessionEvent{{
		Kind: "START", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000",
		Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/allow-web",
		Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
	}}
	res, err := e.WebTrace("admin", webuiTraceQuery())
	if err != nil {
		t.Fatal(err)
	}
	if res.Committed.Action != "permit" || res.Committed.Rule != "trust/untrust/allow-web" || res.Committed.NATRule != "snat1" {
		t.Fatalf("committed trace: %+v", res.Committed)
	}
	if res.Candidate.Action != "deny" || res.Candidate.Rule != "trust/untrust/deny-https" {
		t.Fatalf("candidate trace: %+v", res.Candidate)
	}
	if len(res.Sessions) != 1 || res.Sessions[0].ID == "" || len(res.RelatedEvents) == 0 {
		t.Fatalf("trace correlation: sessions=%+v events=%+v", res.Sessions, res.RelatedEvents)
	}
	if _, err := e.WebTrace("admin", webuiTraceQueryWithZone("missing")); err == nil {
		t.Fatal("invalid zone trace should fail")
	}
}

func webuiTraceQuery() webui.TraceQuery {
	return webui.TraceQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", SourcePort: 40000, Destination: "198.51.100.10", DestinationPort: 443}
}

func webuiTraceQueryWithZone(zone string) webui.TraceQuery {
	q := webuiTraceQuery()
	q.ToZone = zone
	return q
}
