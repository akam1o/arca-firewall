package daemon

import (
	"io"
	"log"
	"strings"
	"testing"
)

func TestCLIConsistencyRollbackLoadAndCommitConfirmedDefault(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit comment first", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy p2 match protocol tcp destination-port 80", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy p2 then deny", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit comment second", "configure"); err != nil {
		t.Fatal(err)
	}
	// rollback load N is a candidate-only alias of rollback N.
	if out, err := e.Execute("rollback load 1", "configure"); err != nil || !strings.Contains(out, "candidate loaded from rollback 1") {
		t.Fatalf("rollback load 1: %q %v", out, err)
	}
	if len(e.Candidate.Policies) != 1 || e.Candidate.Policies[0].Name != "p1" {
		t.Fatalf("rollback load candidate: %+v", e.Candidate.Policies)
	}
	if len(e.Committed.Policies) != 2 || e.Committed.Policies[1].Name != "p2" {
		t.Fatalf("rollback load changed committed config: %+v", e.Committed.Policies)
	}
	out, err := e.Execute("show | compare", "configure")
	if err != nil || !strings.Contains(out, "p2") {
		t.Fatalf("compare after rollback load: %v\n%s", err, out)
	}
	for _, bad := range []string{"rollback load -1", "rollback load 1 extra", "rollback load", "rollback load nope"} {
		if _, err := e.Execute(bad, "configure"); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	if _, err := e.Execute("rollback load 0", "configure"); err != nil {
		t.Fatal(err)
	}
	if len(e.Candidate.Policies) != 2 {
		t.Fatalf("rollback load 0 did not reset candidate: %+v", e.Candidate.Policies)
	}
	// commit confirmed with omitted minutes defaults to 10 and persists deadline.
	if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy p3 match protocol udp destination-port 5000", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy p3 then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	if out, err := e.Execute("commit confirmed", "configure"); err != nil || !strings.Contains(out, "10 minute(s)") {
		t.Fatalf("commit confirmed default: %q %v", out, err)
	}
	if e.Pending == nil || e.Pending.Minutes != 10 {
		t.Fatalf("pending confirmed commit: %+v", e.Pending)
	}
	if err := e.rollbackActiveLocked(); err != nil {
		t.Fatal(err)
	}
	if len(e.Committed.Policies) != 2 {
		t.Fatalf("default confirmed rollback did not restore committed: %+v", e.Committed.Policies)
	}
}

func TestCLIConsistencyRoundTripSetAndActiveState(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	lines := []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
		"set security policies from-zone trust to-zone untrust policy p2 match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy p2 then deny",
		"deactivate security policies from-zone trust to-zone untrust policy p2",
		"set class-of-service line-rate 1000",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46",
		"set class-of-service classifier voice-udp protocol udp destination-port 5060 forwarding-class voice",
		"set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.110 gateway 192.0.2.1",
	}
	if _, err := e.LoadFor("", "load set", strings.Join(lines, "\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	setText, err := e.Execute("show configuration | display set", "operational")
	if err != nil {
		t.Fatal(err)
	}
	// Replay set output into a fresh engine and verify order/active state and
	// feature config survive round trip with no diff after commit.
	dp2 := &fakeDP{}
	e2, _ := newTestEngine(t, dp2)
	e2.Logger = log.New(io.Discard, "", 0)
	if _, err := e2.LoadFor("", "load override", setText); err != nil {
		t.Fatalf("load override rendered set: %v\n%s", err, setText)
	}
	if _, err := e2.Execute("commit", "configure"); err != nil {
		t.Fatalf("commit replayed set: %v", err)
	}
	if len(e2.Committed.Policies) != 2 || e2.Committed.Policies[0].Name != "p1" || e2.Committed.Policies[1].Name != "p2" || !e2.Committed.Policies[1].Inactive {
		t.Fatalf("policy order/active state lost: %+v", e2.Committed.Policies)
	}
	if e2.Committed.QoS == nil || e2.Committed.QoS.ForwardingClasses["voice"] == nil || e2.Committed.QoS.Classifiers["voice-udp"] == nil {
		t.Fatalf("QoS lost in round trip: %+v", e2.Committed.QoS)
	}
	if e2.Committed.Services == nil || e2.Committed.Services.DHCPServers["lan"] == nil {
		t.Fatalf("DHCP lost in round trip: %+v", e2.Committed.Services)
	}
	diff, err := e2.Execute("show | compare", "configure")
	if err != nil || diff != "No changes." {
		t.Fatalf("round trip diff: %q %v", diff, err)
	}
}
