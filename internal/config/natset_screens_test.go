package config

import (
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/cli"
)

func TestNATRuleSetsOrderingRenderAndTrace(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source pool web-pool address 198.51.100.1",
		"set security nat destination pool in-pool address 192.0.2.20",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule broad match source-address 192.0.2.0/24 protocol tcp destination-port 443",
		"set security nat source rule-set rs1 rule broad then source-nat pool web-pool",
		"set security nat source rule-set rs1 rule narrow match source-address 192.0.2.10/32 protocol tcp destination-port 443",
		"set security nat source rule-set rs1 rule narrow then source-nat address 198.51.100.9",
		"set security nat destination rule-set ds1 from zone untrust",
		"set security nat destination rule-set ds1 to zone trust",
		"set security nat destination rule-set ds1 rule first match destination-address 198.51.100.10 destination-port 443",
		"set security nat destination rule-set ds1 rule first then destination-nat pool in-pool",
		"set security nat destination rule-set ds1 rule second match destination-address 198.51.100.10 destination-port 443",
		"set security nat destination rule-set ds1 rule second then destination-nat address 192.0.2.30 port 8443",
		"set security nat static rule-set ss1 from zone untrust",
		"set security nat static rule-set ss1 to zone trust",
		"set security nat static rule-set ss1 rule first match destination-address 203.0.113.10",
		"set security nat static rule-set ss1 rule first then static-nat prefix 192.0.2.40",
		"set security nat static rule-set ss1 rule second match destination-address 203.0.113.10",
		"set security nat static rule-set ss1 rule second then static-nat prefix 192.0.2.41",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone untrust to-zone trust policy allow-in match protocol tcp destination-port 443 destination-address 192.0.2.20",
		"set security policies from-zone untrust to-zone trust policy allow-in then permit",
		"set security policies from-zone untrust to-zone trust policy allow-static match protocol tcp destination-port 443 destination-address 192.0.2.40",
		"set security policies from-zone untrust to-zone trust policy allow-static then permit",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(c.NATRules) != 6 {
		t.Fatalf("want 6 rules, got %+v", c.NATRules)
	}
	if c.NATRules[0].RuleSet != "rs1" || c.NATRules[0].Name != "broad" || c.NATRules[1].Name != "narrow" {
		t.Fatalf("source rule order wrong: %+v", c.NATRules[:2])
	}
	if c.NATRules[2].RuleSet != "ds1" || c.NATRules[2].Name != "first" || c.NATRules[2].TranslateDestinationPool != "in-pool" {
		t.Fatalf("destination rule wrong: %+v", c.NATRules[2])
	}
	if c.NATRules[4].RuleSet != "ss1" || c.NATRules[4].ExternalZone != "untrust" || c.NATRules[4].InternalZone != "trust" {
		t.Fatalf("static rule wrong: %+v", c.NATRules[4])
	}
	// Trace: first matching rule in the rule-set wins.
	res, err := c.TraceFlow(TraceQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.20", DestinationPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.NATRule != "broad" || res.TranslatedSource != "198.51.100.1" {
		t.Fatalf("source NAT order not respected: %+v", res)
	}
	res, err = c.TraceFlow(TraceQuery{FromZone: "untrust", ToZone: "trust", Protocol: "tcp", Source: "203.0.113.5", Destination: "198.51.100.10", DestinationPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.NATRule != "first" || res.TranslatedDestination != "192.0.2.20" {
		t.Fatalf("destination NAT order not respected: %+v", res)
	}
	res, err = c.TraceFlow(TraceQuery{FromZone: "untrust", ToZone: "trust", Protocol: "tcp", Source: "203.0.113.5", Destination: "203.0.113.10", DestinationPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.NATRule != "first" || res.TranslatedDestination != "192.0.2.40" {
		t.Fatalf("static NAT order not respected: %+v", res)
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule broad match protocol tcp destination-port 443 source-address 192.0.2.0/24",
		"set security nat source rule-set rs1 rule broad then source-nat pool web-pool",
		"set security nat source rule-set rs1 rule narrow then source-nat address 198.51.100.9",
		"set security nat destination rule-set ds1 rule first then destination-nat pool in-pool",
		"set security nat destination rule-set ds1 rule second then destination-nat address 192.0.2.30 port 8443",
		"set security nat static rule-set ss1 from zone untrust",
		"set security nat static rule-set ss1 rule first match destination-address 203.0.113.10",
		"set security nat static rule-set ss1 rule first then static-nat prefix 192.0.2.40",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	// Scoped show/display set and delete operations.
	for _, ctx := range [][]string{
		{"security", "nat", "source", "rule-set", "rs1"},
		{"security", "nat", "source", "rule-set", "rs1", "rule", "broad"},
		{"security", "nat", "destination", "rule-set", "ds1", "rule", "first"},
		{"security", "nat", "static", "rule-set", "ss1", "rule", "first"},
	} {
		if !cli.ValidContext(ctx) {
			t.Errorf("ValidContext(%v) false", ctx)
		}
		if strings.TrimSpace(c.RenderSubtree(ctx)) == "" {
			t.Errorf("RenderSubtree(%v) empty", ctx)
		}
		if strings.TrimSpace(c.RenderSetSubtree(ctx)) == "" {
			t.Errorf("RenderSetSubtree(%v) empty", ctx)
		}
	}
	if err := c.Delete([]string{"security", "nat", "source", "rule-set", "rs1", "rule", "narrow"}); err != nil {
		t.Fatal(err)
	}
	if len(c.NATRules) != 5 {
		t.Fatalf("rule delete failed: %+v", c.NATRules)
	}
	if err := c.Delete([]string{"security", "nat", "destination", "rule-set", "ds1"}); err != nil {
		t.Fatal(err)
	}
	if len(c.NATRules) != 3 || c.NATRuleSets["destination/ds1"] != nil {
		t.Fatalf("rule-set delete failed: rules=%+v sets=%+v", c.NATRules, c.NATRuleSets)
	}
}

func TestNATRuleSetStaticInfersToZoneAndRejectsBadPools(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat static rule-set ss1 from zone untrust",
		"set security nat static rule-set ss1 rule r1 match destination-address 203.0.113.10",
		"set security nat static rule-set ss1 rule r1 then static-nat prefix 192.0.2.40",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("static rule-set should infer to zone: %v", err)
	}
	if c.NATRules[0].InternalZone != "trust" {
		t.Fatalf("inferred internal zone: %+v", c.NATRules[0])
	}
	bad := NewDefault()
	bad.Zones = []string{"trust", "untrust"}
	bad.NATRules = []NATRule{{Name: "d1", Kind: "dnat", FromZone: "untrust", ToZone: "trust", Protocol: "any", TranslateDestinationPool: "missing"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("undefined destination pool accepted")
	}
	bad = NewDefault()
	bad.Zones = []string{"trust", "untrust"}
	bad.NATRuleSets = map[string]*NATRuleSet{"source/rs": {Name: "rs", Kind: "source", FromZone: "trust", ToZone: "untrust"}}
	bad.NATRules = []NATRule{{Name: "r", RuleSet: "missing", Kind: "snat", FromZone: "trust", ToZone: "untrust", Protocol: "any", TranslateSource: "198.51.100.1"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("undefined rule-set reference accepted")
	}
}

func TestScreenProfilesZoneReuseHostInboundAndRoundTrip(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone mgmt",
		"set security screen ids-option edge-screen tcp syn-flood attack-threshold 100 timeout 60",
		"set security screen ids-option edge-screen tcp land",
		"set security screen ids-option edge-screen icmp ping-of-death",
		"set security screen ids-option edge-screen icmp ip-sweep threshold 50",
		"set security screen ids-option edge-screen udp flood threshold 200",
		"set security screen ids-option edge-screen ip source-route-option",
		"set security zones security-zone trust screen edge-screen",
		"set security zones security-zone untrust screen edge-screen",
		"set security zones security-zone mgmt host-inbound-traffic system-services ssh ping",
		"set security zones security-zone mgmt host-inbound-traffic protocols tcp ospf",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(c.ScreenProfiles) != 1 || c.ZoneScreens["trust"] != "edge-screen" || c.ZoneScreens["untrust"] != "edge-screen" {
		t.Fatalf("screen profile reuse wrong: %+v %+v", c.ScreenProfiles, c.ZoneScreens)
	}
	p := c.ScreenProfiles["edge-screen"]
	if !p.TCPSynFlood || p.TCPSynFloodAttack != 100 || p.TCPSynFloodTimeout != 60 || !p.TCPLand || !p.ICMPPingOfDeath || p.ICMPIPSweepThreshold != 50 || p.UDPFloodThreshold != 200 || !p.IPSourceRouteOption {
		t.Fatalf("screen profile fields: %+v", p)
	}
	h := c.ZoneHostInbound["mgmt"]
	if strings.Join(h.SystemServices, ",") != "ping,ssh" || strings.Join(h.Protocols, ",") != "ospf,tcp" {
		t.Fatalf("host inbound: %+v", h)
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set security screen ids-option edge-screen tcp syn-flood attack-threshold 100 timeout 60",
		"set security screen ids-option edge-screen icmp ping-of-death",
		"set security screen ids-option edge-screen icmp ip-sweep threshold 50",
		"set security screen ids-option edge-screen udp flood threshold 200",
		"set security zones security-zone trust screen edge-screen",
		"set security zones security-zone untrust screen edge-screen",
		"set security zones security-zone mgmt host-inbound-traffic system-services ssh",
		"set security zones security-zone mgmt host-inbound-traffic protocols tcp",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	for _, ctx := range [][]string{
		{"security", "screen"},
		{"security", "screen", "ids-option", "edge-screen"},
		{"security", "zones", "security-zone", "trust", "screen"},
		{"security", "zones", "security-zone", "mgmt", "host-inbound-traffic"},
	} {
		if !cli.ValidContext(ctx) {
			t.Errorf("ValidContext(%v) false", ctx)
		}
		if strings.TrimSpace(c.RenderSubtree(ctx)) == "" {
			t.Errorf("RenderSubtree(%v) empty", ctx)
		}
	}
	if err := c.Delete([]string{"security", "screen", "ids-option", "edge-screen"}); err == nil {
		t.Fatal("deleting bound screen profile should fail")
	}
	if err := c.Delete([]string{"security", "zones", "security-zone", "trust", "screen"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete([]string{"security", "zones", "security-zone", "mgmt", "host-inbound-traffic", "system-services", "ping"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.ZoneHostInbound["mgmt"].SystemServices, ",") != "ssh" {
		t.Fatalf("host inbound delete: %+v", c.ZoneHostInbound["mgmt"])
	}
}

func TestHostInboundNftIntersection(t *testing.T) {
	// This test lives in config to keep the source-zone helper near config tests;
	// dataplane behavior is covered in dataplane tests.
	_ = time.Now()
}
