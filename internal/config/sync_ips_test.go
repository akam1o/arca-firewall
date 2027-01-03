package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSynchronousInlineIPSSuricataAndPolicyConfig(t *testing.T) {
	c := NewDefault()
	if c.Suricata.Mode != "ids" || c.Suricata.InspectionTimeout != 1000 || c.Suricata.VerdictSocket != "/run/arca-firewall/suricata-verdict.sock" {
		t.Fatalf("unexpected defaults: %+v", c.Suricata)
	}
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set suricata enabled true",
		"set suricata eve-log /var/log/suricata/eve.json",
		"set suricata mode inline",
		"set suricata failure-policy drop",
		"set suricata inspection-timeout 750",
		"set suricata verdict-socket /run/arca-firewall/verdict.sock",
		"set suricata verdict-command /usr/local/bin/arca-verdict",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit inspect",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Suricata.Mode != SuricataModeInline || c.Suricata.InspectionTimeout != 750 || c.Suricata.VerdictSocket != "/run/arca-firewall/verdict.sock" || c.Suricata.VerdictCommand != "/usr/local/bin/arca-verdict" {
		t.Fatalf("unexpected suricata config: %+v", c.Suricata)
	}
	if len(c.Policies) != 1 || !c.Policies[0].Inspect || c.Policies[0].Action != "permit" {
		t.Fatalf("policy inspect not stored: %+v", c.Policies)
	}
	for _, want := range []string{
		"set suricata mode inline",
		"set suricata inspection-timeout 750",
		"set suricata verdict-socket /run/arca-firewall/verdict.sock",
		"set suricata verdict-command /usr/local/bin/arca-verdict",
		"set security policies from-zone trust to-zone untrust policy allow-web then inspect",
	} {
		if !strings.Contains(c.RenderSet(), want) {
			t.Errorf("RenderSet missing %q:\n%s", want, c.RenderSet())
		}
	}
	if !strings.Contains(c.Render(), "mode inline;") || !strings.Contains(c.Render(), "inspection-timeout 750;") || !strings.Contains(c.Render(), "verdict-command /usr/local/bin/arca-verdict;") || !strings.Contains(c.Render(), "then {\n                    permit;\n                    inspect;\n") {
		t.Fatalf("human render missing inline settings:\n%s", c.Render())
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(c.RenderSet()), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatal(err)
	}
	if loaded.RenderSet() != c.RenderSet() {
		t.Fatalf("RenderSet round-trip changed:\nwant:\n%s\ngot:\n%s", c.RenderSet(), loaded.RenderSet())
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	decoded.Normalize()
	if decoded.Suricata.Mode != SuricataModeInline || decoded.Suricata.InspectionTimeout != 750 || len(decoded.Policies) != 1 || !decoded.Policies[0].Inspect {
		t.Fatalf("JSON round-trip lost inline settings: %s", raw)
	}
	// Aliases for synchronous mode.
	for _, alias := range []string{"sync", "synchronous", "inline-ips"} {
		a := NewDefault()
		if err := a.ApplyConfigLine("set suricata mode " + alias); err != nil {
			t.Fatal(err)
		}
		a.Normalize()
		if a.Suricata.Mode != SuricataModeInline {
			t.Fatalf("alias %s normalized to %q", alias, a.Suricata.Mode)
		}
	}
	// Validation errors.
	bad := c.Clone()
	bad.Policies[0].Action = "deny"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "inspect is only valid on permit") {
		t.Fatalf("deny+inspect validation: %v", err)
	}
	bad = c.Clone()
	bad.Suricata.InspectionTimeout = 5
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "inspection-timeout") {
		t.Fatalf("timeout validation: %v", err)
	}
	bad = c.Clone()
	bad.Suricata.VerdictSocket = "relative.sock"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "verdict-socket") {
		t.Fatalf("socket validation: %v", err)
	}
	bad = c.Clone()
	bad.Suricata.VerdictCommand = "relative-command"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "verdict-command") {
		t.Fatalf("command validation: %v", err)
	}
	bad = c.Clone()
	bad.Suricata.VerdictCommand = ""
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "missing IPS evaluator") {
		t.Fatalf("missing evaluator validation: %v", err)
	}
	// Delete inspect and reset new suricata fields.
	if err := c.ApplyConfigLine("delete security policies from-zone trust to-zone untrust policy allow-web then inspect"); err != nil {
		t.Fatal(err)
	}
	if c.Policies[0].Inspect {
		t.Fatal("delete then inspect did not clear flag")
	}
	for _, kw := range []string{"inspection-timeout", "verdict-socket", "verdict-command"} {
		if err := c.ApplyConfigLine("delete suricata " + kw); err != nil {
			t.Fatal(err)
		}
	}
	d := DefaultSuricata()
	if c.Suricata.InspectionTimeout != d.InspectionTimeout || c.Suricata.VerdictSocket != d.VerdictSocket || c.Suricata.VerdictCommand != "" {
		t.Fatalf("delete suricata fields failed: %+v", c.Suricata)
	}
}
