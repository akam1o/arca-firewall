package config

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/cli"
)

func TestSharedRoutingSyntaxParseRenderAndRoundTrip(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set routing frr enabled true",
		"set routing-options autonomous-system 65001",
		"set routing-options router-id 192.0.2.1",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2 distance 10",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.3",
		"set routing-options static route 2001:db8:100::/64 next-hop 2001:db8:1::2",
		"set protocols bgp group EBGP type external",
		"set protocols bgp group EBGP import IMPORT",
		"set protocols bgp group EBGP export EXPORT",
		"set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002 description uplink local-address 192.0.2.1 bfd",
		"set protocols bgp network 203.0.113.0/24 route-map EXPORT",
		"set protocols ospf router-id 192.0.2.1",
		"set protocols ospf area 0.0.0.0 interface host-eth1 passive metric 10 priority 5 bfd",
		"set protocols bfd profile arca receive-interval 200 transmit-interval 250 detect-multiplier 4",
		"set policy-options prefix-list PL 203.0.113.0/24",
		"set policy-options prefix-list PL 198.51.100.0/24",
		"set policy-options policy-statement IMPORT term 10 from prefix-list PL",
		"set policy-options policy-statement IMPORT term 10 then accept",
		"set policy-options policy-statement IMPORT term 20 from protocol bgp",
		"set policy-options policy-statement IMPORT term 20 then local-preference 200",
		"set policy-options policy-statement EXPORT term 10 from prefix-list PL",
		"set policy-options policy-statement EXPORT term 10 then accept",
		"set routing-instances BLUE instance-type vrf",
		"set routing-instances BLUE route-distinguisher 65001:100",
		"set routing-instances BLUE vrf-target target:65001:100",
		"set routing-instances BLUE vrf-import IMPORT",
		"set routing-instances BLUE vrf-export EXPORT",
		"set routing-instances BLUE interface host-eth1",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r := c.Routing
	if r == nil || r.RouterID != "192.0.2.1" || r.BGP == nil || r.BGP.LocalAS != 65001 || r.OSPF == nil || r.BFD == nil {
		t.Fatalf("routing not parsed: %+v", r)
	}
	if len(r.StaticRoutes) != 2 {
		t.Fatalf("static routes: %+v", r.StaticRoutes)
	}
	var v4route StaticRoute
	for _, route := range r.StaticRoutes {
		if route.Prefix == "203.0.113.0/24" {
			v4route = route
		}
	}
	if strings.Join(v4route.EffectiveNextHops(), ",") != "192.0.2.2,192.0.2.3" || v4route.Distance != 10 {
		t.Fatalf("static routes: %+v", r.StaticRoutes)
	}
	if len(r.BGP.Groups) != 1 || r.BGP.Groups["EBGP"].Type != "external" || r.BGP.Groups["EBGP"].Import != "IMPORT" {
		t.Fatalf("bgp groups: %+v", r.BGP.Groups)
	}
	if len(r.BGP.Neighbors) != 1 {
		t.Fatalf("bgp neighbors: %+v", r.BGP.Neighbors)
	}
	n := r.BGP.Neighbors[0]
	if n.Address != "192.0.2.2" || n.RemoteAS != 65002 || n.Group != "EBGP" || n.RouteMapIn != "IMPORT" || n.RouteMapOut != "EXPORT" || !n.BFD || n.UpdateSource != "192.0.2.1" {
		t.Fatalf("bgp neighbor: %+v", n)
	}
	if len(r.OSPF.Interfaces) != 1 || r.OSPF.Interfaces[0].Area != "0.0.0.0" || !r.OSPF.Interfaces[0].Passive || r.OSPF.Interfaces[0].Cost != 10 || r.OSPF.Interfaces[0].Priority != 5 || !r.OSPF.Interfaces[0].BFD {
		t.Fatalf("ospf interfaces: %+v", r.OSPF.Interfaces)
	}
	if r.BFD.MinRX != 200 || r.BFD.MinTX != 250 || r.BFD.Multiplier != 4 {
		t.Fatalf("bfd: %+v", r.BFD)
	}
	if len(r.PrefixLists["PL"].Prefixes) != 2 || len(r.PolicyStatements["IMPORT"].Terms) != 2 {
		t.Fatalf("policy options: %+v %+v", r.PrefixLists, r.PolicyStatements)
	}
	inst := r.RoutingInstances["BLUE"]
	if inst == nil || inst.Table == 0 || c.VRFs["BLUE"].Table != inst.Table || c.InterfaceVRFs["host-eth1"] != "BLUE" {
		t.Fatalf("routing instance: %+v vrfs=%+v ifacevrf=%+v", inst, c.VRFs, c.InterfaceVRFs)
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set routing-options autonomous-system 65001",
		"set routing-options router-id 192.0.2.1",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2 distance 10",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.3",
		"set protocols bgp group EBGP type external",
		"set protocols bgp group EBGP import IMPORT",
		"set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002 description uplink local-address 192.0.2.1 bfd",
		"set protocols bgp network 203.0.113.0/24 route-map EXPORT",
		"set protocols ospf area 0.0.0.0 interface host-eth1 passive metric 10 priority 5 bfd",
		"set protocols bfd profile arca receive-interval 200 transmit-interval 250 detect-multiplier 4",
		"set policy-options prefix-list PL 203.0.113.0/24",
		"set policy-options policy-statement IMPORT term 10 from prefix-list PL",
		"set policy-options policy-statement IMPORT term 10 then accept",
		"set policy-options policy-statement IMPORT term 20 then local-preference 200",
		"set routing-instances BLUE instance-type vrf",
		"set routing-instances BLUE route-distinguisher 65001:100",
		"set routing-instances BLUE vrf-target target:65001:100",
		"set routing-instances BLUE vrf-import IMPORT",
		"set routing-instances BLUE interface host-eth1",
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
	// Scoped show/display set and human rendering for shared routing hierarchies.
	for _, ctx := range [][]string{
		{"routing-options"},
		{"routing-options", "static", "route", "203.0.113.0/24"},
		{"protocols", "bgp", "group", "EBGP"},
		{"protocols", "bgp", "group", "EBGP", "neighbor", "192.0.2.2"},
		{"protocols", "ospf", "area", "0.0.0.0", "interface", "host-eth1"},
		{"protocols", "bfd", "profile", "arca"},
		{"policy-options", "prefix-list", "PL"},
		{"policy-options", "policy-statement", "IMPORT", "term", "10"},
		{"routing-instances", "BLUE"},
	} {
		if len(ctx) >= 2 && ctx[1] == "bgp" && len(ctx) >= 3 && ctx[2] == "group" {
			// normalized below; placeholder to keep table simple
		}
		if !cli.ValidContext(ctx) {
			t.Errorf("ValidContext(%v) false", ctx)
			continue
		}
		if strings.TrimSpace(c.RenderSubtree(ctx)) == "" {
			t.Errorf("RenderSubtree(%v) empty", ctx)
		}
		if strings.TrimSpace(c.RenderSetSubtree(ctx)) == "" {
			t.Errorf("RenderSetSubtree(%v) empty", ctx)
		}
	}
	// Delete operations.
	if err := c.Delete([]string{"routing-options", "static", "route", "203.0.113.0/24", "next-hop", "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	var v4after StaticRoute
	for _, route := range c.Routing.StaticRoutes {
		if route.Prefix == "203.0.113.0/24" {
			v4after = route
		}
	}
	if len(v4after.EffectiveNextHops()) != 1 || v4after.EffectiveNextHops()[0] != "192.0.2.3" {
		t.Fatalf("delete static next-hop failed: %+v", c.Routing.StaticRoutes)
	}
	if err := c.Delete([]string{"protocols", "bgp", "group", "EBGP", "neighbor", "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	if len(c.Routing.BGP.Neighbors) != 0 {
		t.Fatalf("delete bgp group neighbor failed: %+v", c.Routing.BGP.Neighbors)
	}
	if err := c.Delete([]string{"protocols", "ospf", "area", "0.0.0.0", "interface", "host-eth1"}); err != nil {
		t.Fatal(err)
	}
	if len(c.Routing.OSPF.Interfaces) != 0 {
		t.Fatalf("delete ospf interface failed: %+v", c.Routing.OSPF.Interfaces)
	}
	if err := c.Delete([]string{"policy-options", "prefix-list", "PL", "203.0.113.0/24"}); err != nil {
		t.Fatal(err)
	}
	if len(c.Routing.PrefixLists["PL"].Prefixes) != 1 {
		t.Fatalf("delete prefix-list prefix failed: %+v", c.Routing.PrefixLists)
	}
	if err := c.Delete([]string{"routing-instances", "BLUE"}); err != nil {
		t.Fatal(err)
	}
	if c.Routing.RoutingInstances["BLUE"] != nil || c.VRFs["BLUE"].Table != 0 || c.InterfaceVRFs["host-eth1"] != "" {
		t.Fatalf("delete routing-instance failed: %+v %+v %+v", c.Routing.RoutingInstances, c.VRFs, c.InterfaceVRFs)
	}
}

func TestSharedRoutingValidationFailures(t *testing.T) {
	c := NewDefault()
	c.Zones = []string{"trust"}
	c.Routing = &RoutingConfig{
		StaticRoutes: []StaticRoute{{Prefix: "203.0.113.0/24", NextHop: "2001:db8::1"}},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("static route family mismatch accepted")
	}
	c = NewDefault()
	c.Zones = []string{"trust"}
	c.Routing = &RoutingConfig{
		StaticRoutes: []StaticRoute{{Prefix: "not-a-prefix", NextHop: "192.0.2.1"}},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("invalid static prefix accepted")
	}
	c = NewDefault()
	c.Zones = []string{"trust"}
	c.Routing = &RoutingConfig{
		PrefixLists:      map[string]*PrefixList{"PL": {Prefixes: []string{"192.0.2.0/24"}}},
		PolicyStatements: map[string]*PolicyStatement{"PS": {Terms: []PolicyTerm{{Name: "10", From: PolicyMatch{PrefixLists: []string{"MISSING"}}}}}},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("undefined prefix-list reference accepted")
	}
	c = NewDefault()
	c.Zones = []string{"trust"}
	c.Routing = &RoutingConfig{
		BGP: &BGPConfig{Groups: map[string]*BGPGroup{"G": {Name: "G", Import: "MISSING"}}},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("undefined BGP group import policy accepted")
	}
	c = NewDefault()
	c.Zones = []string{"trust"}
	c.Routing = &RoutingConfig{
		RoutingInstances: map[string]*RoutingInstance{"BLUE": {Name: "BLUE", InstanceType: "vrf", Table: 10, VRFImport: []string{"MISSING"}}},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("undefined VRF import policy accepted")
	}
}
