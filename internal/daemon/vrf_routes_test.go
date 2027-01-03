package daemon

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/routing"
)

const vrfRouteBase = `set security zones security-zone trust
set security zones security-zone untrust
set interfaces host-eth0 unit 0 family inet address 198.51.100.1/24
set interfaces host-eth0 unit 0 family inet6 address 2001:db8:f::1/64
set interfaces host-eth0 unit 0 zone untrust
set interfaces host-eth1 unit 100 vlan-id 100 family inet address 10.0.0.1/24
set interfaces host-eth1 unit 100 family inet6 address 2001:db8:a::1/64
set interfaces host-eth1 unit 100 zone trust
set interfaces host-eth1 unit 200 vlan-id 200 family inet address 10.0.0.1/24
set interfaces host-eth1 unit 200 zone trust
set routing-instances BLUE instance-type vrf
set routing-instances BLUE table 100
set routing-instances BLUE interface host-eth1.100
set routing-instances RED instance-type vrf
set routing-instances RED table 200
set routing-instances RED interface host-eth1.200
set routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 10.0.0.2
set routing-instances BLUE routing-options static route 0.0.0.0/0 next-table inet.0
set routing-instances BLUE routing-options static route ::/0 next-table inet6.0
set routing-instances RED routing-options static route 172.16.0.0/16 next-hop 10.0.0.3
set routing-options static route 10.0.0.0/24 next-table BLUE.inet.0
set routing-options static route 2001:db8:a::/64 next-table BLUE.inet6.0
set routing-options static route 203.0.113.0/24 next-hop 198.51.100.2`

func TestRoutingInstanceStaticRoutesAreSyncedPerTable(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	if _, err := e.LoadFor("", "load set", vrfRouteBase); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.PollRouting()
	if len(dp.syncedRoutes) != 7 {
		t.Fatalf("synced routes: %+v", dp.syncedRoutes)
	}
	for _, tc := range []struct {
		table       int
		prefix      string
		nextHop     string
		iface       string
		zone        string
		lookup      bool
		lookupTable int
	}{
		// The same prefix in both instances, each on its own interface.
		{100, "172.16.0.0/16", "10.0.0.2", "host-eth1.100", "trust", false, 0},
		{200, "172.16.0.0/16", "10.0.0.3", "host-eth1.200", "trust", false, 0},
		{100, "0.0.0.0/0", "", "", "", true, 0},
		{100, "::/0", "", "", "", true, 0},
		{0, "10.0.0.0/24", "", "", "", true, 100},
		{0, "2001:db8:a::/64", "", "", "", true, 100},
		{0, "203.0.113.0/24", "198.51.100.2", "host-eth0", "untrust", false, 0},
	} {
		r := findTableRoute(dp.syncedRoutes, tc.table, tc.prefix)
		if r == nil || len(r.Paths) != 1 {
			t.Errorf("route %s in table %d: %+v", tc.prefix, tc.table, r)
			continue
		}
		p := r.Paths[0]
		if p.NextHop != tc.nextHop || p.Interface != tc.iface || p.Zone != tc.zone || p.Table != tc.table || p.Lookup != tc.lookup || p.LookupTable != tc.lookupTable {
			t.Errorf("route %s in table %d: path %+v", tc.prefix, tc.table, p)
		}
	}

	out, err := e.Execute("show route", "operational")
	if err != nil {
		t.Fatal(err)
	}
	fields := func(line string) string { return strings.Join(strings.Fields(line), " ") }
	rows := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		rows[fields(line)] = true
	}
	for _, want := range []string{
		"PREFIX PROTOCOL NEXT-HOP INTERFACE ZONE TABLE METRIC",
		"0.0.0.0/0 static next-table:inet.0 - - 100 0",
		"::/0 static next-table:inet6.0 - - 100 0",
		"10.0.0.0/24 static next-table:BLUE.inet.0 - - 0 0",
		"2001:db8:a::/64 static next-table:BLUE.inet6.0 - - 0 0",
		"172.16.0.0/16 static 10.0.0.2 host-eth1.100 trust 100 0",
		"172.16.0.0/16 static 10.0.0.3 host-eth1.200 trust 200 0",
		"203.0.113.0/24 static 198.51.100.2 host-eth0 untrust 0 0",
	} {
		if !rows[want] {
			t.Errorf("show route missing %q:\n%s", want, out)
		}
	}
	for _, tc := range []struct {
		command string
		rows    int
		want    string
		not     string
	}{
		{"show route table BLUE.inet.0", 2, "10.0.0.2", "10.0.0.3"},
		{"show route table BLUE.inet6.0", 1, "next-table:inet6.0", "172.16.0.0/16"},
		{"show route table RED.inet.0", 1, "10.0.0.3", "10.0.0.2"},
		{"show route table inet.0", 2, "203.0.113.0/24", "172.16.0.0/16"},
		{"show route table inet6.0", 1, "next-table:BLUE.inet6.0", "203.0.113.0/24"},
		{"show route 172.16.0.0/16", 2, "host-eth1.200", "203.0.113.0/24"},
	} {
		out, err := e.Execute(tc.command, "operational")
		if err != nil {
			t.Fatalf("%s: %v", tc.command, err)
		}
		if n := strings.Count(strings.TrimSpace(out), "\n"); n != tc.rows || !strings.Contains(out, tc.want) || strings.Contains(out, tc.not) {
			t.Errorf("%s:\n%s", tc.command, out)
		}
	}
	for _, command := range []string{"show route table GREEN.inet.0", "show route table BLUE", "show route table", "show route table inet.0 extra"} {
		if _, err := e.Execute(command, "operational"); err == nil {
			t.Errorf("%q accepted", command)
		}
	}
	out, err = e.Execute("show security routing", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Routes: 7 ") || !strings.Contains(out, "TABLE") || !strings.Contains(out, "next-table:BLUE.inet.0") {
		t.Errorf("show security routing:\n%s", out)
	}
}

func TestRoutingInstanceRouteCandidateCommitAndRollback(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	if _, err := e.LoadFor("", "load set", vrfRouteBase); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.PollRouting()

	// A candidate change is visible in configure mode only until it is committed.
	const route = "set routing-instances RED routing-options static route 192.0.2.0/24 next-table BLUE.inet.0"
	if _, err := e.Execute(route, "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show route table RED.inet.0", "configure")
	if err != nil || !strings.Contains(out, "next-table:BLUE.inet.0") {
		t.Fatalf("candidate route not shown in configure mode: %v\n%s", err, out)
	}
	out, err = e.Execute("show route table RED.inet.0", "operational")
	if err != nil || strings.Contains(out, "192.0.2.0/24") {
		t.Fatalf("uncommitted route shown in operational mode: %v\n%s", err, out)
	}
	out, err = e.Execute("show | compare", "configure")
	if err != nil || !strings.Contains(out, "192.0.2.0/24") {
		t.Fatalf("show | compare: %v\n%s", err, out)
	}
	e.PollRouting()
	if findTableRoute(dp.syncedRoutes, 200, "192.0.2.0/24") != nil {
		t.Fatal("uncommitted route was synchronized")
	}

	// A route that names both a next hop and a table is refused at commit.
	if _, err := e.Execute("set routing-instances RED routing-options static route 192.0.2.0/24 next-hop 10.0.0.9", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err == nil || !strings.Contains(err.Error(), "next-hop and next-table cannot both be set") {
		t.Fatalf("commit with next-hop and next-table: %v", err)
	}
	if _, err := e.Execute("delete routing-instances RED routing-options static route 192.0.2.0/24 next-hop 10.0.0.9", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.PollRouting()
	r := findTableRoute(dp.syncedRoutes, 200, "192.0.2.0/24")
	if r == nil || !r.Paths[0].Lookup || r.Paths[0].LookupTable != 100 {
		t.Fatalf("committed route not synchronized: %+v", dp.syncedRoutes)
	}
	out, err = e.Execute("show configuration | display set", "operational")
	if err != nil || !strings.Contains(out, route+"\n") {
		t.Fatalf("committed configuration misses the route: %v\n%s", err, out)
	}

	// Rolling back withdraws it.
	if _, err := e.Execute("rollback 1", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.PollRouting()
	if findTableRoute(dp.syncedRoutes, 200, "192.0.2.0/24") != nil {
		t.Fatalf("route still synchronized after rollback: %+v", dp.syncedRoutes)
	}
	if len(dp.syncedRoutes) != 7 {
		t.Fatalf("routes after rollback: %+v", dp.syncedRoutes)
	}
}

func TestDynamicRouteFollowsItsInterfaceInstance(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	if _, err := e.LoadFor("", "load set", vrfRouteBase+"\nset routing frr enabled true"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.routes = []routing.RouteEntry{
		{Prefix: "192.0.2.0/24", Protocol: "bgp", NextHop: "10.0.0.7", Interface: "host-eth1.200"},
		{Prefix: "198.18.0.0/15", Protocol: "bgp", NextHop: "198.51.100.7", Interface: "host-eth0"},
		// A learned route replaces the static route of the same table only.
		{Prefix: "172.16.0.0/16", Protocol: "ospf", NextHop: "10.0.0.8", Interface: "host-eth1.200"},
	}
	e.PollRouting()
	if r := findTableRoute(dp.syncedRoutes, 200, "192.0.2.0/24"); r == nil || r.Protocol != "bgp" {
		t.Errorf("route learned over a RED interface is not in table 200: %+v", dp.syncedRoutes)
	}
	if r := findTableRoute(dp.syncedRoutes, 0, "198.18.0.0/15"); r == nil {
		t.Errorf("route learned over a main-table interface is not in the main table: %+v", dp.syncedRoutes)
	}
	if r := findTableRoute(dp.syncedRoutes, 200, "172.16.0.0/16"); r == nil || r.Protocol != "ospf" {
		t.Errorf("learned route did not replace the RED static route: %+v", dp.syncedRoutes)
	}
	if r := findTableRoute(dp.syncedRoutes, 100, "172.16.0.0/16"); r == nil || r.Protocol != "static" {
		t.Errorf("BLUE static route was replaced by a route learned in RED: %+v", dp.syncedRoutes)
	}
}
