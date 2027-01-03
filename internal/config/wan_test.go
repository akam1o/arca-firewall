package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func wanTestConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces host-eth3 unit 0 zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 probe 192.0.2.254 interval 2 timeout 1 failure-threshold 3 success-threshold 2 priority 10 table 1001",
		"set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 probe 198.51.100.254 interval 2 timeout 1 failure-threshold 4 success-threshold 3 priority 20 table 1002",
		"set routing-options policy-based-route web from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443 then wan-link wan1",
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

func TestWANLinkAndPolicyBasedRouteConfigRoundTrip(t *testing.T) {
	c := wanTestConfig(t)
	link, ok := c.WANLinkByName("wan1")
	if !ok || link.Interface != "host-eth2" || link.Gateway != "198.51.100.1" || link.Probe != "192.0.2.254" || link.Table != 1001 || link.Priority != 10 || link.Family() != 4 {
		t.Fatalf("wan1: %+v", link)
	}
	if len(c.Routing.PolicyBasedRoutes) != 1 {
		t.Fatalf("pbr rules: %+v", c.Routing.PolicyBasedRoutes)
	}
	rule := c.Routing.PolicyBasedRoutes[0]
	if rule.Name != "web" || rule.FromZone != "trust" || rule.WANLink != "wan1" || rule.Protocol != "tcp" || rule.DestinationPort != 443 {
		t.Fatalf("pbr rule: %+v", rule)
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 probe 192.0.2.254 interval 2 timeout 1 failure-threshold 3 success-threshold 2 priority 10 table 1001",
		"set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 probe 198.51.100.254 interval 2 timeout 1 failure-threshold 4 success-threshold 3 priority 20 table 1002",
		"set routing-options policy-based-route web from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443 then wan-link wan1",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	human := c.Render()
	if !strings.Contains(human, "wan-link wan1 {") || !strings.Contains(human, "policy-based-route web {") {
		t.Fatalf("human render missing WAN/PBR:\n%s", human)
	}
	if n := strings.Count(human, "routing-options {"); n != 1 {
		t.Fatalf("human render has %d routing-options blocks, want 1:\n%s", n, human)
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(set), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatal(err)
	}
	if loaded.RenderSet() != set {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", set, loaded.RenderSet())
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Routing.WANLinks) != 2 || len(decoded.Routing.PolicyBasedRoutes) != 1 {
		t.Fatalf("JSON round-trip lost WAN/PBR: %s", raw)
	}
	cloned := c.Clone()
	cloned.Routing.WANLinks[0].Gateway = "192.0.2.99"
	cloned.Routing.PolicyBasedRoutes[0].WANLink = "wan2"
	if c.Routing.WANLinks[0].Gateway != "198.51.100.1" || c.Routing.PolicyBasedRoutes[0].WANLink != "wan1" {
		t.Fatal("Clone did not deep-copy WAN/PBR slices")
	}
}

func TestWANLinkNormalizeAutoTableAndDelete(t *testing.T) {
	c := NewDefault()
	for _, line := range []string{
		"set security zones security-zone untrust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces host-eth3 unit 0 zone untrust",
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1",
		"set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	l1, _ := c.WANLinkByName("wan1")
	l2, _ := c.WANLinkByName("wan2")
	if l1.Table == 0 || l2.Table == 0 || l1.Table == l2.Table {
		t.Fatalf("auto tables: %+v %+v", l1, l2)
	}
	if l1.Interval != DefaultWANInterval || l1.Timeout != DefaultWANTimeout || l1.Priority != DefaultWANPriority {
		t.Fatalf("defaults: %+v", l1)
	}
	if err := c.ApplyConfigLine("delete routing-options wan-link wan1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.WANLinkByName("wan1"); ok {
		t.Fatal("wan1 not deleted")
	}
}

func TestWANLinkAndPolicyBasedRouteValidation(t *testing.T) {
	bad := wanTestConfig(t)
	bad.Routing.WANLinks[0].Table = bad.Routing.WANLinks[1].Table
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("duplicate table error: %v", err)
	}
	bad = wanTestConfig(t)
	bad.Routing.WANLinks[0].Probe = "2001:db8::1"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "same address family") {
		t.Fatalf("probe family error: %v", err)
	}
	bad = wanTestConfig(t)
	bad.Routing.PolicyBasedRoutes[0].WANLink = "missing"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "undefined wan-link") {
		t.Fatalf("missing wan-link error: %v", err)
	}
	bad = wanTestConfig(t)
	bad.Routing.PolicyBasedRoutes[0].FromZone = "missing"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "undefined from-zone") {
		t.Fatalf("missing from-zone error: %v", err)
	}
	bad = wanTestConfig(t)
	bad.Routing.PolicyBasedRoutes[0].DestinationAddress = "2001:db8::/64"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "family") {
		t.Fatalf("pbr family mismatch error: %v", err)
	}
}
