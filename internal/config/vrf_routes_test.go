package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func vrfRouteConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth0 unit 0 family inet address 198.51.100.1/24",
		"set interfaces host-eth0 unit 0 family inet6 address 2001:db8:f::1/64",
		"set interfaces host-eth0 unit 0 zone untrust",
		"set interfaces host-eth1 unit 100 vlan-id 100 family inet address 10.0.0.1/24",
		"set interfaces host-eth1 unit 100 family inet6 address 2001:db8:a::1/64",
		"set interfaces host-eth1 unit 100 zone trust",
		"set interfaces host-eth1 unit 200 vlan-id 200 family inet address 10.0.0.1/24",
		"set interfaces host-eth1 unit 200 zone trust",
		"set routing-instances BLUE instance-type vrf",
		"set routing-instances BLUE table 100",
		"set routing-instances BLUE interface host-eth1.100",
		"set routing-instances RED instance-type vrf",
		"set routing-instances RED table 200",
		"set routing-instances RED interface host-eth1.200",
		"set routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 10.0.0.2 distance 20",
		"set routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 10.0.0.3",
		"set routing-instances BLUE routing-options static route 0.0.0.0/0 next-table inet.0",
		"set routing-instances BLUE routing-options static route ::/0 next-table inet6.0",
		"set routing-instances RED routing-options static route 172.16.0.0/16 next-hop 10.0.0.2",
		"set routing-options static route 10.0.0.0/24 next-table BLUE.inet.0",
		"set routing-options static route 2001:db8:a::/64 next-table BLUE.inet6.0",
		"set routing-options static route 203.0.113.0/24 next-hop 198.51.100.2",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRoutingInstanceStaticRoutesRenderAndRoundTrip(t *testing.T) {
	c := vrfRouteConfig(t)
	text := c.RenderSet()
	for _, want := range []string{
		"set routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 10.0.0.2 distance 20\n",
		"set routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 10.0.0.3 distance 20\n",
		"set routing-instances BLUE routing-options static route 0.0.0.0/0 next-table inet.0\n",
		"set routing-instances BLUE routing-options static route ::/0 next-table inet6.0\n",
		"set routing-instances RED routing-options static route 172.16.0.0/16 next-hop 10.0.0.2\n",
		"set routing-options static route 10.0.0.0/24 next-table BLUE.inet.0\n",
		"set routing-options static route 2001:db8:a::/64 next-table BLUE.inet6.0\n",
		"set routing-options static route 203.0.113.0/24 next-hop 198.51.100.2\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, text)
		}
	}
	human := c.Render()
	for _, want := range []string{"next-table inet.0;", "next-table BLUE.inet.0;", "route 172.16.0.0/16 {", "next-hop 10.0.0.3 distance 20;"} {
		if !strings.Contains(human, want) {
			t.Errorf("Render missing %q:\n%s", want, human)
		}
	}

	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("set round-trip changed the configuration:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}

	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Validate(); err != nil {
		t.Fatal(err)
	}
	if parsed.RenderSet() != text {
		t.Fatalf("JSON round-trip changed the configuration:\noriginal:\n%s\nparsed:\n%s", text, parsed.RenderSet())
	}

	// A clone does not share the instance routes with the original.
	clone := c.Clone()
	clone.Routing.RoutingInstances["BLUE"].StaticRoutes[0].Prefix = "192.0.2.0/24"
	if c.RenderSet() != text {
		t.Fatal("changing a clone changed the original")
	}

	// Inside a hierarchy level the statements are shown relative to it.
	for _, tc := range []struct {
		ctx  []string
		want string
	}{
		{[]string{"routing-instances", "BLUE"}, "set routing-options static route 172.16.0.0/16 next-hop 10.0.0.2 distance 20\n"},
		{[]string{"routing-instances", "BLUE", "routing-options"}, "set static route 172.16.0.0/16 next-hop 10.0.0.2 distance 20\n"},
		{[]string{"routing-instances", "BLUE", "routing-options", "static"}, "set route 172.16.0.0/16 next-hop 10.0.0.2 distance 20\n"},
		{[]string{"routing-instances", "BLUE", "routing-options", "static", "route", "172.16.0.0/16"}, "set next-hop 10.0.0.2 distance 20\n"},
	} {
		set := c.RenderSetSubtree(tc.ctx)
		if !strings.Contains(set, tc.want) {
			t.Errorf("RenderSetSubtree(%v) missing %q:\n%s", tc.ctx, tc.want, set)
		}
		if strings.Contains(set, "RED") || strings.Contains(set, "203.0.113.0/24") {
			t.Errorf("RenderSetSubtree(%v) shows routes of another table:\n%s", tc.ctx, set)
		}
		if !strings.Contains(c.RenderSubtree(tc.ctx), "next-hop 10.0.0.2") {
			t.Errorf("RenderSubtree(%v):\n%s", tc.ctx, c.RenderSubtree(tc.ctx))
		}
	}
}

func TestRoutingInstanceStaticRouteDelete(t *testing.T) {
	c := vrfRouteConfig(t)
	blue := func() []StaticRoute { return c.Routing.RoutingInstances["BLUE"].StaticRoutes }
	find := func(prefix string) *StaticRoute {
		for i, route := range blue() {
			if route.Prefix == prefix {
				return &blue()[i]
			}
		}
		return nil
	}
	if err := c.Delete(strings.Fields("routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 10.0.0.2")); err != nil {
		t.Fatal(err)
	}
	if r := find("172.16.0.0/16"); r == nil || len(r.EffectiveNextHops()) != 1 || r.EffectiveNextHops()[0] != "10.0.0.3" {
		t.Fatalf("delete of one next hop: %+v", blue())
	}
	if err := c.Delete(strings.Fields("routing-instances BLUE routing-options static route 0.0.0.0/0 next-table")); err != nil {
		t.Fatal(err)
	}
	if find("0.0.0.0/0") != nil {
		t.Fatalf("a route without next hop or next table remains: %+v", blue())
	}
	if err := c.Delete(strings.Fields("routing-instances BLUE routing-options static route ::/0")); err != nil {
		t.Fatal(err)
	}
	if find("::/0") != nil {
		t.Fatalf("delete of a route: %+v", blue())
	}
	if err := c.Delete(strings.Fields("routing-instances BLUE routing-options")); err != nil {
		t.Fatal(err)
	}
	if len(blue()) != 0 {
		t.Fatalf("delete routing-options left routes: %+v", blue())
	}
	if c.VRFs["BLUE"].Table != 100 || c.InterfaceVRFs["host-eth1.100"] != "BLUE" {
		t.Fatalf("delete routing-options changed the instance: %+v %+v", c.VRFs, c.InterfaceVRFs)
	}
	if red := c.Routing.RoutingInstances["RED"].StaticRoutes; len(red) != 1 {
		t.Fatalf("delete in BLUE changed RED: %+v", red)
	}
	if err := c.Delete(strings.Fields("routing-options static route 10.0.0.0/24 next-table BLUE.inet.0")); err != nil {
		t.Fatal(err)
	}
	for _, route := range c.Routing.StaticRoutes {
		if route.Prefix == "10.0.0.0/24" {
			t.Fatalf("delete of a main-table next-table route: %+v", c.Routing.StaticRoutes)
		}
	}
}

func TestRoutingInstanceStaticRouteValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"both", []string{
			"set routing-instances BLUE routing-options static route 192.0.2.0/24 next-hop 10.0.0.9",
			"set routing-instances BLUE routing-options static route 192.0.2.0/24 next-table inet.0",
		}, "next-hop and next-table cannot both be set"},
		{"undefined instance", []string{
			"set routing-options static route 192.0.2.0/24 next-table GREEN.inet.0",
		}, `undefined routing instance "GREEN"`},
		{"family", []string{
			"set routing-options static route 192.0.2.0/24 next-table BLUE.inet6.0",
		}, "family does not match prefix"},
		{"own table", []string{
			"set routing-instances BLUE routing-options static route 192.0.2.0/24 next-table BLUE.inet.0",
		}, "is the table the route is in"},
		{"own main table", []string{
			"set routing-options static route 192.0.2.0/24 next-table inet.0",
		}, "is the table the route is in"},
		{"bfd", []string{
			"set routing-instances RED routing-options static route 192.0.2.0/24 next-table inet.0 bfd",
		}, "bfd requires next-hop"},
		{"next-hop family", []string{
			"set routing-instances RED routing-options static route 192.0.2.0/24 next-hop 2001:db8::1",
		}, "next-hop family does not match prefix"},
		{"loop", []string{
			"set routing-instances RED routing-options static route 10.0.0.0/24 next-table inet.0",
			"set routing-instances BLUE routing-options static route 10.0.0.0/24 next-table RED.inet.0",
		}, "next-table loops back to"},
	} {
		c := vrfRouteConfig(t)
		applyLines(t, &c, tc.lines...)
		c.Normalize()
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Validate() = %v, want an error containing %q", tc.name, err, tc.want)
		}
	}
	c := vrfRouteConfig(t)
	for _, line := range []string{
		"set routing-options static route 192.0.2.0/24 next-table BLUE",
		"set routing-options static route 192.0.2.0/24 next-table .inet.0",
		"set routing-options static route 192.0.2.0/24",
		"set routing-instances BLUE routing-options aggregate route 192.0.2.0/24",
	} {
		if err := c.ApplyConfigLine(line); err == nil {
			t.Errorf("%q accepted", line)
		}
	}
}

func TestRoutingTableNamesAndNextHopResolution(t *testing.T) {
	c := vrfRouteConfig(t)
	for _, tc := range []struct {
		name  string
		table int
		v6    bool
	}{
		{"inet.0", 0, false}, {"inet6.0", 0, true},
		{"BLUE.inet.0", 100, false}, {"RED.inet6.0", 200, true},
	} {
		table, v6, err := c.RoutingTableID(tc.name)
		if err != nil || table != tc.table || v6 != tc.v6 {
			t.Errorf("RoutingTableID(%q) = %d %v %v", tc.name, table, v6, err)
		}
		if got := c.RoutingTableName(tc.table, tc.v6); got != tc.name {
			t.Errorf("RoutingTableName(%d, %v) = %q, want %q", tc.table, tc.v6, got, tc.name)
		}
	}
	if got := c.RoutingTableName(1000, false); got != "table-1000" {
		t.Errorf("RoutingTableName(1000) = %q", got)
	}
	// The same subnet is connected in BLUE and in RED; each instance resolves
	// the next hop on its own interface and the main table on neither.
	for vrf, want := range map[string]string{"BLUE": "host-eth1.100", "RED": "host-eth1.200", "": ""} {
		if got := c.ResolveNextHopInterface(vrf, "10.0.0.2"); got != want {
			t.Errorf("ResolveNextHopInterface(%q, 10.0.0.2) = %q, want %q", vrf, got, want)
		}
	}
	if got := c.ResolveNextHopInterface("", "198.51.100.2"); got != "host-eth0" {
		t.Errorf("main table next hop resolved on %q", got)
	}
	if got := c.ResolveNextHopInterface("BLUE", "198.51.100.2"); got != "" {
		t.Errorf("BLUE resolved a next hop on main-table interface %q", got)
	}
}

func TestInterfaceAddressesOverlapOnlyAcrossRoutingTables(t *testing.T) {
	// BLUE and RED both use 10.0.0.1/24 in vrfRouteConfig.
	c := vrfRouteConfig(t)
	applyLines(t, &c,
		"set interfaces host-eth1 unit 100 family inet address 10.0.0.2/24",
		"set interfaces host-eth1 unit 300 vlan-id 300 family inet address 10.0.0.1/24",
		"set interfaces host-eth1 unit 300 zone trust",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("the same subnet in three routing tables and twice on one interface: %v", err)
	}
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"moved into the instance", []string{
			"delete routing-instances RED",
			"set routing-instances BLUE interface host-eth1.200",
		}, `interface "host-eth1.200": address 10.0.0.1/24 overlaps 10.0.0.1/24 of interface "host-eth1.100" in the same routing table`},
		{"wider prefix in the main table", []string{
			"set interfaces host-eth2 unit 0 family inet address 198.51.0.1/16",
			"set interfaces host-eth2 unit 0 zone untrust",
		}, `address 198.51.0.1/16 overlaps 198.51.100.1/24 of interface "host-eth0"`},
		{"inet6", []string{
			"set interfaces host-eth2 unit 0 family inet6 address 2001:db8:f::2/64",
			"set interfaces host-eth2 unit 0 zone untrust",
		}, `address 2001:db8:f::2/64 overlaps 2001:db8:f::1/64 of interface "host-eth0"`},
	} {
		c := vrfRouteConfig(t)
		applyLines(t, &c, tc.lines...)
		c.Normalize()
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Validate() = %v, want an error containing %q", tc.name, err, tc.want)
		}
	}
}
