package routing

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestRenderFRRConfigBGPOSPFBFD(t *testing.T) {
	c := config.NewDefault()
	c.Hostname = "fw1"
	c.Zones = []string{"trust", "untrust"}
	c.Interfaces = map[string]string{"eth1": "trust", "eth2": "untrust"}
	c.Routing = &config.RoutingConfig{
		FRR: config.FRRConfig{Enabled: true, ConfigFile: "/etc/frr/frr.conf", ReloadCommand: "/usr/lib/frr/frr-reload.py"},
		BGP: &config.BGPConfig{
			LocalAS: 65001, RouterID: "192.0.2.1",
			Neighbors: []config.BGPNeighbor{{Address: "203.0.113.2", RemoteAS: 65002, Description: "uplink", Password: "secret123", UpdateSource: "eth2", BFD: true, RouteMapIn: "RM-IN", RouteMapOut: "RM-OUT"}},
			Networks:  []config.BGPNetwork{{Prefix: "10.10.1.0/24", RouteMap: "RM-NET"}},
		},
		OSPF: &config.OSPFConfig{RouterID: "192.0.2.1", Interfaces: []config.OSPFInterface{{Name: "eth2", Area: "0.0.0.0", Passive: true, BFD: true, Cost: 10}}},
		BFD:  &config.BFDConfig{Enabled: true, MinRX: 200, MinTX: 250, Multiplier: 4},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderFRRConfig(c)
	for _, want := range []string{
		"frr defaults traditional", "hostname fw1", "bfd\n profile arca", "transmit-interval 250", "receive-interval 200", "detect-multiplier 4",
		"router bgp 65001", "bgp router-id 192.0.2.1", "neighbor 203.0.113.2 remote-as 65002", "neighbor 203.0.113.2 description uplink",
		"neighbor 203.0.113.2 password secret123", "neighbor 203.0.113.2 update-source eth2", "neighbor 203.0.113.2 bfd profile arca",
		"neighbor 203.0.113.2 route-map RM-IN in", "neighbor 203.0.113.2 route-map RM-OUT out", "network 10.10.1.0/24 route-map RM-NET",
		"router ospf", "ospf router-id 192.0.2.1", "passive-interface eth2", "interface eth2", "ip ospf area 0.0.0.0", "ip ospf cost 10", "ip ospf bfd",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("FRR config missing %q:\n%s", want, out)
		}
	}
}

func TestParseFRRRoutesAndRouteTable(t *testing.T) {
	ipv4 := []byte(`{
		"10.10.1.0/24": [{"protocol":"bgp","selected":true,"installed":true,"metric":20,"nexthops":[{"ip":"203.0.113.2","interface":"eth2","active":true}]}],
		"10.20.0.0/24": [{"protocol":"bgp","selected":false,"nexthops":[{"ip":"203.0.113.3","interface":"eth3","active":true}]}],
		"192.0.2.0/24": [{"protocol":"connected","selected":true,"nexthops":[{"ip":"0.0.0.0","interface":"eth1","active":true}]}],
		"10.30.0.0/24": [{"protocol":"ospf","selected":true,"metric":10,"nexthops":[{"ip":"10.0.0.1","interface":"eth2","active":true}]}]
	}`)
	ipv6 := []byte(`{"2001:db8:20::/64": [{"protocol":"ospf6","selected":true,"metric":20,"nexthops":[{"ip":"fe80::2","interface":"eth2","active":true}]}]}`)
	routes, err := ParseFRRRoutes(ipv4, ipv6)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 4 {
		t.Fatalf("expected 4 dynamic routes, got %+v", routes)
	}
	byPrefix := map[string]RouteEntry{}
	for _, r := range routes {
		byPrefix[r.Prefix] = r
	}
	if r := byPrefix["10.10.1.0/24"]; r.Protocol != "bgp" || r.NextHop != "203.0.113.2" || r.Interface != "eth2" || r.Metric != 20 {
		t.Fatalf("unexpected bgp route: %+v", r)
	}
	if r := byPrefix["2001:db8:20::/64"]; r.Protocol != "ospf6" || r.Interface != "eth2" {
		t.Fatalf("unexpected ospf6 route: %+v", r)
	}
	if _, ok := byPrefix["192.0.2.0/24"]; ok {
		t.Fatal("connected route should be ignored")
	}
	// RouteTable learns, changes and withdraws routes.
	table := NewRouteTable()
	learned, withdrawn, changed := table.Update([]RouteEntry{{Prefix: "10.10.1.0/24", Protocol: "bgp", NextHop: "203.0.113.2", Interface: "eth2", Zone: "untrust"}})
	if len(learned) != 1 || len(withdrawn) != 0 || len(changed) != 0 {
		t.Fatalf("initial update: learned=%v withdrawn=%v changed=%v", learned, withdrawn, changed)
	}
	learned, withdrawn, changed = table.Update([]RouteEntry{{Prefix: "10.10.1.0/24", Protocol: "ospf", NextHop: "203.0.113.3", Interface: "eth3", Zone: "backup"}})
	if len(learned) != 0 || len(withdrawn) != 0 || len(changed) != 1 || changed[0].Zone != "backup" {
		t.Fatalf("changed update: learned=%v withdrawn=%v changed=%v", learned, withdrawn, changed)
	}
	if r, ok := table.Lookup("10.10.1.0/24"); !ok || r.Interface != "eth3" || r.Zone != "backup" {
		t.Fatalf("lookup after change: %+v %v", r, ok)
	}
	if counts := table.Protocols(); counts["ospf"] != 1 {
		t.Fatalf("protocol counts: %+v", counts)
	}
	learned, withdrawn, changed = table.Update(nil)
	if len(learned) != 0 || len(changed) != 0 || len(withdrawn) != 1 || withdrawn[0].Prefix != "10.10.1.0/24" {
		t.Fatalf("withdraw update: learned=%v withdrawn=%v changed=%v", learned, withdrawn, changed)
	}
	if len(table.Entries()) != 0 {
		t.Fatalf("table not empty: %+v", table.Entries())
	}
	// A next hop without an interface is kept; a route with neither is not.
	learned, _, _ = table.Update([]RouteEntry{
		{Prefix: "0.0.0.0/0", Protocol: "static", NextHop: "198.51.100.254"},
		{Prefix: "10.40.0.0/24", Protocol: "static"},
	})
	if len(learned) != 1 || learned[0].Prefix != "0.0.0.0/0" || len(table.Entries()) != 1 {
		t.Fatalf("next hop without interface: learned=%v entries=%v", learned, table.Entries())
	}
}
