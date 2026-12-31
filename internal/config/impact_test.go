package config

import (
	"strings"
	"testing"
	"time"
)

func impactTestConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone mgmt",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set interfaces eth0 zone mgmt",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone mgmt to-zone local policy allow-mgmt match protocol tcp destination-port 22 source-address 192.0.2.0/24",
		"set security policies from-zone mgmt to-zone local policy allow-mgmt then permit",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAnalyzePolicyImpactTestFlowsSessionsAndManagement(t *testing.T) {
	committed := impactTestConfig(t)
	candidate := committed.Clone()
	// Remove allow-web, deny HTTPS before allow-https, and remove management access.
	for _, line := range []string{
		"delete security policies from-zone trust to-zone untrust policy allow-web",
		"set security policies from-zone trust to-zone untrust policy deny-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy deny-https then deny",
		"insert security policies from-zone trust to-zone untrust policy deny-https before policy allow-https",
		"delete security policies from-zone mgmt to-zone local policy allow-mgmt",
	} {
		if err := candidate.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	candidate.Normalize()
	if err := candidate.Validate(); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sessions := []ImpactSession{
		{Protocol: "tcp", Source: "192.0.2.10", SourcePort: "40000", Destination: "198.51.100.10", DestinationPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-https"},
		{Protocol: "tcp", Source: "192.0.2.10", SourcePort: "40001", Destination: "198.51.100.10", DestinationPort: 80, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"},
	}
	report := AnalyzePolicyImpact(committed, candidate, sessions, now)
	if report.ChangedTestFlows == 0 {
		t.Fatalf("expected changed test flows: %+v", report.TestFlows)
	}
	// HTTPS policy is shadowed by the new deny.
	foundHTTPS := false
	for _, f := range report.TestFlows {
		if f.Changed && f.Query.DestinationPort == 443 && f.Query.ToZone == "untrust" {
			foundHTTPS = true
			if f.CommittedAction != "permit" || f.CandidateAction != "deny" {
				t.Fatalf("unexpected HTTPS flow impact: %+v", f)
			}
		}
	}
	if !foundHTTPS {
		t.Fatalf("missing changed HTTPS test flow: %+v", report.TestFlows)
	}
	if report.AffectedSessions != 2 || len(report.Sessions) != 2 {
		t.Fatalf("affected sessions: %d %+v", report.AffectedSessions, report.Sessions)
	}
	if !report.HasManagementRisk {
		t.Fatal("removed management permit should flag management risk")
	}
	foundManagement := false
	for _, m := range report.Management {
		if m.AtRisk && strings.Contains(m.Name, "allow-mgmt") {
			foundManagement = true
		}
	}
	if !foundManagement {
		t.Fatalf("missing management impact: %+v", report.Management)
	}
	text := report.Render()
	for _, want := range []string{
		"Policy impact analysis (committed -> candidate)",
		"removed trust/untrust/allow-web",
		"added trust/untrust/deny-https",
		"Test flows:",
		"Active sessions: 2 checked, 2 affected",
		"Management access: WARNING potential loss of management access",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report missing %q:\n%s", want, text)
		}
	}

	// Unchanged candidate reports no changes and preserves management access.
	same := AnalyzePolicyImpact(committed, committed, sessions, now)
	if same.ChangedTestFlows != 0 || same.AffectedSessions != 0 || same.HasManagementRisk {
		t.Fatalf("identical config should have no impact: %+v", same)
	}
	if !strings.Contains(same.Render(), "Management access: OK") || !strings.Contains(same.Render(), "Policy changes: none") {
		t.Fatalf("unexpected identical report:\n%s", same.Render())
	}
}

func TestAnalyzePolicyImpactReorderingAndManagementSources(t *testing.T) {
	committed := impactTestConfig(t)
	candidate := committed.Clone()
	// Move allow-web before allow-https: policies still permit but rule order changes.
	if err := candidate.ApplyConfigLine("insert security policies from-zone trust to-zone untrust policy allow-web before policy allow-https"); err != nil {
		t.Fatal(err)
	}
	candidate.Normalize()
	if err := candidate.Validate(); err != nil {
		t.Fatal(err)
	}
	report := AnalyzePolicyImpact(committed, candidate, nil, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	foundReorder := false
	for _, c := range report.PolicyChanges {
		if c.Kind == "reordered" && c.Key == "trust/untrust/allow-web" {
			foundReorder = true
		}
	}
	if !foundReorder {
		t.Fatalf("expected reorder change: %+v", report.PolicyChanges)
	}
	// Restricting management allowed-sources flags risk when previously unrestricted.
	committed2 := committed.Clone()
	committed2.Management = &ManagementConfig{AllowedSources: []string{"192.0.2.0/24"}}
	candidate2 := committed2.Clone()
	candidate2.Management = &ManagementConfig{AllowedSources: []string{"192.0.2.0/25"}}
	report2 := AnalyzePolicyImpact(committed2, candidate2, nil, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if !report2.HasManagementRisk {
		t.Fatalf("narrowed management allowed-sources should flag risk: %+v", report2)
	}
	foundSource := false
	for _, w := range report2.ManagementWarnings {
		if strings.Contains(w, "192.0.2.0/24") {
			foundSource = true
		}
	}
	if !foundSource {
		t.Fatalf("missing allowed-sources warning: %+v", report2.ManagementWarnings)
	}
	candidate3 := committed2.Clone()
	candidate3.Management = &ManagementConfig{AllowedSources: []string{"192.0.2.0/24", "198.51.100.0/24"}}
	if r := AnalyzePolicyImpact(committed2, candidate3, nil, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); r.HasManagementRisk {
		t.Fatalf("covering allowed-sources should not flag risk: %+v", r.ManagementWarnings)
	}
}
