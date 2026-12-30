package daemon

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

func TestRoutingRouteLearningWithdrawalAndZonePolicy(t *testing.T) {
	dp := &fakeDP{}
	var logBuf bytes.Buffer
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(&logBuf, "", 0)
	for _, cmd := range []string{
		"set zone trust", "set zone untrust", "set zone backup",
		"set interface eth1 zone trust", "set interface eth2 zone untrust", "set interface eth3 zone backup",
		"set policy trust untrust allow-web match protocol tcp destination-port 443 then permit",
		"set policy trust backup deny-web match protocol tcp destination-port 443 then deny",
		"set routing frr enabled true",
		"set routing bfd enabled true",
		"set routing bgp local-as 65001",
		"set routing bgp router-id 192.0.2.1",
		"set routing bgp neighbor 203.0.113.2 remote-as 65002 bfd",
		"set routing ospf router-id 192.0.2.1",
		"set routing ospf interface eth2 area 0.0.0.0 bfd",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	// Learn a BGP route via the untrust interface.
	dp.routes = []routing.RouteEntry{{Prefix: "10.10.1.0/24", Protocol: "bgp", NextHop: "203.0.113.2", Interface: "eth2", Metric: 20}}
	e.PollRouting()
	if dp.routeSyncs != 1 || len(dp.syncedRoutes) != 1 {
		t.Fatalf("route not synced: syncs=%d routes=%+v", dp.routeSyncs, dp.syncedRoutes)
	}
	if r := dp.syncedRoutes[0]; r.Prefix != "10.10.1.0/24" || r.Interface != "eth2" || r.Zone != "untrust" {
		t.Fatalf("unexpected synced route: %+v", r)
	}
	out, err := e.Execute("show security routing", "operational")
	if err != nil || !strings.Contains(out, "Routing: enabled") || !strings.Contains(out, "10.10.1.0/24") || !strings.Contains(out, "untrust") || !strings.Contains(out, "BGP: local-as=65001") {
		t.Fatalf("show routing: %q %v", out, err)
	}
	metrics, _ := e.Metrics()
	for _, want := range []string{
		`arca_firewall_routing_enabled 1`,
		`arca_firewall_routing_healthy 1`,
		`arca_firewall_routes{protocol="bgp"} 1`,
		`arca_firewall_route_changes_total 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
	// Route convergence: same prefix now learned by OSPF via backup interface.
	dp.routes = []routing.RouteEntry{{Prefix: "10.10.1.0/24", Protocol: "ospf", NextHop: "203.0.113.3", Interface: "eth3", Metric: 10}}
	e.PollRouting()
	if len(dp.syncedRoutes) != 1 || dp.syncedRoutes[0].Interface != "eth3" || dp.syncedRoutes[0].Zone != "backup" {
		t.Fatalf("route change not synced: %+v", dp.syncedRoutes)
	}
	out, _ = e.Execute("show security routing", "operational")
	if !strings.Contains(out, "ospf") || !strings.Contains(out, "backup") {
		t.Fatalf("show routing after change missing backup/ospf:\n%s", out)
	}
	// The correct zone policy applies for the new egress zone: backup denies 443 while untrust permits.
	denyRes, err := e.Committed.TraceFlow(config.TraceQuery{FromZone: "trust", ToZone: "backup", Protocol: "tcp", Source: "192.0.2.10", Destination: "10.10.1.10", DestinationPort: 443})
	if err != nil || denyRes.Action != "deny" || denyRes.Rule != "trust/backup/deny-web" {
		t.Fatalf("backup policy decision: %+v %v", denyRes, err)
	}
	permitRes, err := e.Committed.TraceFlow(config.TraceQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "10.10.1.10", DestinationPort: 443})
	if err != nil || permitRes.Action != "permit" || permitRes.Rule != "trust/untrust/allow-web" {
		t.Fatalf("untrust policy decision: %+v %v", permitRes, err)
	}
	// Withdrawal removes the managed VPP route.
	dp.routes = nil
	e.PollRouting()
	if len(dp.syncedRoutes) != 0 {
		t.Fatalf("withdrawn route still synced: %+v", dp.syncedRoutes)
	}
	out, _ = e.Execute("show security routing", "operational")
	if !strings.Contains(out, "Routes: 0") || !strings.Contains(out, "changes=3") {
		t.Fatalf("show routing after withdrawal:\n%s", out)
	}
	if !strings.Contains(logBuf.String(), "routing learned") || !strings.Contains(logBuf.String(), "routing changed") || !strings.Contains(logBuf.String(), "routing withdrawn") {
		t.Fatalf("routing logs missing events:\n%s", logBuf.String())
	}
	// Read failure is reported and keeps existing routes untouched.
	dp.routes = []routing.RouteEntry{{Prefix: "10.20.0.0/24", Protocol: "bgp", NextHop: "203.0.113.2", Interface: "eth2"}}
	e.PollRouting()
	beforeSyncs := dp.routeSyncs
	dp.readRoutesErr = errors.New("vtysh failed")
	e.PollRouting()
	if e.RoutingError == "" || !strings.Contains(e.RoutingError, "vtysh failed") || dp.routeSyncs != beforeSyncs {
		t.Fatalf("routing error handling: err=%q syncs=%d->%d", e.RoutingError, beforeSyncs, dp.routeSyncs)
	}
	out, _ = e.Execute("show security routing", "operational")
	if !strings.Contains(out, "Routing error: vtysh failed") {
		t.Fatalf("show routing missing error:\n%s", out)
	}
	metrics, _ = e.Metrics()
	if !strings.Contains(metrics, `arca_firewall_routing_healthy 0`) {
		t.Fatalf("metrics should report unhealthy:\n%s", metrics)
	}
	dp.readRoutesErr = nil
	e.PollRouting()
	if e.RoutingError != "" {
		t.Fatalf("routing error not cleared: %q", e.RoutingError)
	}
}
