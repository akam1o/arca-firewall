package daemon

import (
	"io"
	"log"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func TestCommitCheckDetailImpactAnalysis(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone mgmt",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set interfaces eth0 zone mgmt",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security policies from-zone mgmt to-zone local policy allow-mgmt match protocol tcp destination-port 22 source-address 192.0.2.0/24",
		"set security policies from-zone mgmt to-zone local policy allow-mgmt then permit",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.sessions = []dataplane.Session{
		{Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", Rule: "trust|untrust|allow-https"},
		{Protocol: "tcp", Src: "192.0.2.20", SrcPort: "40001", Dst: "198.51.100.10", DstPort: "443", Rule: "trust|untrust|allow-https"},
	}
	// Candidate denies HTTPS and removes management access.
	for _, cmd := range []string{
		"set security policies from-zone trust to-zone untrust policy allow-https then deny",
		"delete security policies from-zone mgmt to-zone local policy allow-mgmt",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	out, err := e.Execute("commit check detail", "configure")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"configuration check succeeds",
		"Policy impact analysis (committed -> candidate)",
		"modified trust/untrust/allow-https",
		"removed mgmt/local/allow-mgmt",
		"Test flows:",
		"Active sessions: 2 checked, 2 affected",
		"rule=trust|untrust|allow-https",
		"Management access: WARNING potential loss of management access",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("commit check detail missing %q:\n%s", want, out)
		}
	}
	// Plain commit check still validates only.
	plain, err := e.Execute("commit check", "configure")
	if err != nil || plain != "configuration check succeeds" {
		t.Fatalf("plain commit check: %q %v", plain, err)
	}
	if _, err := e.Execute("commit check bogus", "configure"); err == nil {
		t.Fatal("invalid commit check keyword should fail")
	}
	// Candidate must still be valid for detail analysis.
	if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy bad match application missing-app", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy bad then permit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit check detail", "configure"); err == nil || !strings.Contains(err.Error(), "configuration check failed") {
		t.Fatalf("invalid candidate should fail detail check: %v", err)
	}
}
