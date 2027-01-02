package daemon

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/routing"
)

func TestSharedRoutingStaticSyncShowRouteAndBGPSummary(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set routing frr enabled true",
		"set routing-options autonomous-system 65001",
		"set routing-options router-id 192.0.2.1",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.3",
		"set protocols bgp group EBGP type external",
		"set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002",
		"set routing-instances BLUE instance-type vrf",
		"set routing-instances BLUE interface host-eth2",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.routes = []routing.RouteEntry{{Prefix: "10.10.1.0/24", Protocol: "bgp", NextHop: "198.51.100.2", Interface: "host-eth2", Metric: 20}}
	e.PollRouting()
	if len(dp.syncedRoutes) != 2 {
		t.Fatalf("expected dynamic+static routes synced, got %+v", dp.syncedRoutes)
	}
	var static *routing.RouteEntry
	for i := range dp.syncedRoutes {
		if dp.syncedRoutes[i].Prefix == "203.0.113.0/24" {
			static = &dp.syncedRoutes[i]
		}
	}
	if static == nil || static.Protocol != "static" || len(static.Paths) != 2 {
		t.Fatalf("static ECMP route not synced: %+v", dp.syncedRoutes)
	}
	if static.Paths[0].NextHop != "192.0.2.2" || static.Paths[0].Interface != "host-eth1" || static.Paths[0].Zone != "trust" {
		t.Fatalf("static path context wrong: %+v", static.Paths)
	}
	out, err := e.Execute("show route", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"203.0.113.0/24", "192.0.2.2", "host-eth1", "trust", "10.10.1.0/24", "198.51.100.2"} {
		if !strings.Contains(out, want) {
			t.Errorf("show route missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show bgp summary", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BGP local AS: 65001", "198.51.100.2", "65002", "EBGP"} {
		if !strings.Contains(out, want) {
			t.Errorf("show bgp summary missing %q:\n%s", want, out)
		}
	}
}

// The interface addresses of this firewall are only in vpp-ifaces.conf, so
// the daemon cannot name the interface of the next hop.
func TestStaticRouteWithoutConfiguredInterfaceIsSynced(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	for _, cmd := range []string{
		"set routing-options static route 0.0.0.0/0 next-hop 198.51.100.254",
		"commit",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	e.PollRouting()
	if len(dp.syncedRoutes) != 1 || len(dp.syncedRoutes[0].Paths) != 1 {
		t.Fatalf("static route not synced: %+v", dp.syncedRoutes)
	}
	if p := dp.syncedRoutes[0].Paths[0]; p.NextHop != "198.51.100.254" || p.Interface != "" {
		t.Fatalf("path = %+v", p)
	}
	out, err := e.Execute("show security routing", "operational")
	if err != nil || !strings.Contains(out, "Routes: 1 (changes=1)") {
		t.Fatalf("show security routing: %s %v", out, err)
	}
	if _, err := e.Execute("delete routing-options static route 0.0.0.0/0", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.PollRouting()
	if len(dp.syncedRoutes) != 0 {
		t.Fatalf("deleted static route still synced: %+v", dp.syncedRoutes)
	}
}
