package config

import (
	"strings"
	"testing"
	"time"
)

func TestPolicyTestsConfigAndEvaluation(t *testing.T) {
	c := NewDefault()
	c.EnsureDefaults()
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443 source-address 192.0.2.0/24 destination-address 198.51.100.0/24",
		"set security regression-test web-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit description allow web",
		"set security regression-test web-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80 expect deny",
	} {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := len(c.PolicyTests); got != 2 {
		t.Fatalf("policy tests: %d", got)
	}
	report := c.RunPolicyTests(time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if report.Passed != 2 || report.Failed != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	out := report.Render()
	for _, want := range []string{
		"Policy regression tests: 2 run, 2 passed, 0 failed",
		"PASS web-denied: expected=deny actual=deny rule=(none)",
		"PASS web-ok: expected=permit actual=permit rule=trust/untrust/allow-web",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
	// RenderSet/human output preserve the policy tests.
	set := c.RenderSet()
	if !strings.Contains(set, "set security regression-test web-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit description allow web") {
		t.Fatalf("RenderSet missing policy test:\n%s", set)
	}
	human := c.Render()
	if !strings.Contains(human, "regression-test web-ok {") || !strings.Contains(human, "expect permit description allow web;") {
		t.Fatalf("RenderHuman missing policy tests:\n%s", human)
	}
	// Round-trip the rendered set commands into a fresh config.
	c2 := NewDefault()
	c2.EnsureDefaults()
	for _, line := range strings.Split(strings.TrimSpace(set), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if err := c2.Set(strings.Fields(line)[1:]); err != nil {
			t.Fatalf("replay %q: %v", line, err)
		}
	}
	c2.Normalize()
	if err := c2.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c2.PolicyTests["web-ok"]; got.Expect != "permit" || got.Description != "allow web" || got.DestinationPort != 443 {
		t.Fatalf("round-tripped policy test: %+v", got)
	}
	// Mismatch is reported with name, expected/actual decisions and matching rule.
	c3 := c.Clone()
	for _, cmd := range []string{
		"delete security policies from-zone trust to-zone untrust policy allow-web",
		"set security policies from-zone trust to-zone untrust policy deny-all match protocol any",
		"set security policies from-zone trust to-zone untrust policy deny-all then deny",
	} {
		var err error
		if strings.HasPrefix(cmd, "delete ") {
			err = c3.Delete(strings.Fields(cmd)[1:])
		} else {
			err = c3.Set(strings.Fields(cmd)[1:])
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	c3.Normalize()
	failed := c3.RunPolicyTests(time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if failed.Failed != 1 || failed.Passed != 1 {
		t.Fatalf("expected one mismatch: %+v", failed)
	}
	text := failed.Render()
	for _, want := range []string{
		"FAIL web-ok: expected=permit actual=deny rule=trust/untrust/deny-all",
		"flow: from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443",
		"description: allow web",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("failure report missing %q:\n%s", want, text)
		}
	}
	if summary := failed.FailedSummary(); !strings.Contains(summary, "web-ok: expected permit, actual deny, rule trust/untrust/deny-all") {
		t.Fatalf("summary: %s", summary)
	}
	// Invalid definitions are rejected.
	bad := c.Clone()
	bad.PolicyTests["bad"] = PolicyTest{FromZone: "missing", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.1", Destination: "198.51.100.1", Expect: "permit"}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "undefined from-zone") {
		t.Fatalf("expected undefined zone error, got %v", err)
	}
	bad = c.Clone()
	bad.PolicyTests["bad"] = PolicyTest{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.1", Destination: "198.51.100.1", Expect: "maybe"}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "expect must be permit or deny") {
		t.Fatalf("expected expect error, got %v", err)
	}
	if err := c.Delete([]string{"security", "regression-test", "web-ok"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.PolicyTests["web-ok"]; ok {
		t.Fatal("policy test not deleted")
	}
	if err := c.Delete([]string{"security", "regression-test", "missing"}); err == nil {
		t.Fatal("deleting missing policy test should fail")
	}
}
