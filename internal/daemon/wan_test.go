package daemon

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

func TestWANFailoverPolicyRoutesDefaultRoutesAndMetrics(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	now := time.Unix(1700000000, 0)
	e.Now = func() time.Time { return now }
	failWan1 := false
	e.WANProber = func(link config.WANLink) error {
		if link.Name == "wan1" && failWan1 {
			return errors.New("probe timeout")
		}
		return nil
	}
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces host-eth3 unit 0 zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 probe 192.0.2.254 interval 1 failure-threshold 2 success-threshold 2 priority 10 table 1001",
		"set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 probe 198.51.100.254 interval 1 failure-threshold 2 success-threshold 2 priority 20 table 1002",
		"set routing-options policy-based-route web from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443 then wan-link wan1",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if len(dp.policyRoutes) != 1 || dp.policyRoutes[0].Table != 1001 || dp.policyRoutes[0].WANLink != "wan1" {
		t.Fatalf("initial policy routes: %+v", dp.policyRoutes)
	}
	wanRoute := findRoute(dp.syncedRoutes, "0.0.0.0/0")
	if wanRoute == nil || wanRoute.Protocol != "wan" {
		t.Fatalf("WAN default route missing: %+v", dp.syncedRoutes)
	}
	if len(wanRoute.Paths) != 1 || wanRoute.Paths[0].Interface != "host-eth2" || wanRoute.Paths[0].Table != 0 {
		t.Fatalf("initial WAN route paths: %+v", wanRoute.Paths)
	}
	// Each link also has a default route in its own table.
	for table, iface := range map[int]string{1001: "host-eth2", 1002: "host-eth3"} {
		r := findTableRoute(dp.syncedRoutes, table, "0.0.0.0/0")
		if r == nil || len(r.Paths) != 1 || r.Paths[0].Interface != iface || r.Paths[0].Table != table {
			t.Fatalf("WAN default route in table %d should use %s: %+v", table, iface, dp.syncedRoutes)
		}
	}
	// Fail wan1 after reaching failure-threshold 2.
	failWan1 = true
	now = now.Add(2 * time.Second)
	e.PollWAN()
	if len(dp.policyRoutes) != 1 || dp.policyRoutes[0].WANLink != "wan1" {
		t.Fatalf("single failure should not fail over: %+v", dp.policyRoutes)
	}
	now = now.Add(2 * time.Second)
	e.PollWAN()
	if len(dp.policyRoutes) != 1 || dp.policyRoutes[0].Table != 1002 || dp.policyRoutes[0].WANLink != "wan2" {
		t.Fatalf("failover policy routes: %+v", dp.policyRoutes)
	}
	wanRoute = findRoute(dp.syncedRoutes, "0.0.0.0/0")
	if wanRoute == nil || wanRoute.Paths[0].Interface != "host-eth3" || wanRoute.Paths[0].Table != 0 {
		t.Fatalf("main default route did not fail over: %+v", wanRoute)
	}
	// The failed WAN's table route remains for established sessions pinned to it.
	if r := findTableRoute(dp.syncedRoutes, 1001, "0.0.0.0/0"); r == nil || r.Paths[0].Interface != "host-eth2" {
		t.Fatalf("established-session WAN table route removed: %+v", dp.syncedRoutes)
	}
	out, err := e.Execute("show security wan", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"WAN links: 2 (up=1)", "wan1", "down", "wan2", "up", "Policy-based routes: configured=1 effective=1", "web", "1002", "probe timeout"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security wan missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show security routing", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "WAN links: 2 (up=1)") || !strings.Contains(out, "0.0.0.0/0") {
		t.Fatalf("show security routing missing WAN info:\n%s", out)
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`arca_firewall_wan_link_healthy{link="wan1"} 0`,
		`arca_firewall_wan_link_healthy{link="wan2"} 1`,
		`arca_firewall_wan_probes_total{link="wan1",result="failure"} 2`,
		`arca_firewall_policy_routes 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
	// Recover wan1 after success-threshold 2.
	failWan1 = false
	now = now.Add(2 * time.Second)
	e.PollWAN()
	if dp.policyRoutes[0].WANLink != "wan2" {
		t.Fatalf("recovered too early: %+v", dp.policyRoutes)
	}
	now = now.Add(2 * time.Second)
	e.PollWAN()
	if dp.policyRoutes[0].Table != 1001 || dp.policyRoutes[0].WANLink != "wan1" {
		t.Fatalf("wan1 did not recover: %+v", dp.policyRoutes)
	}
}

// findRoute returns the route for prefix in the main table.
func findRoute(routes []routing.RouteEntry, prefix string) *routing.RouteEntry {
	return findTableRoute(routes, 0, prefix)
}

func findTableRoute(routes []routing.RouteEntry, table int, prefix string) *routing.RouteEntry {
	for i := range routes {
		if routes[i].Prefix == prefix && routes[i].Table == table {
			return &routes[i]
		}
	}
	return nil
}

func TestWANLinkDefaultsCommitFromTheCLI(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.WANProber = func(config.WANLink) error { return nil }
	for _, cmd := range []string{
		"set security zones security-zone untrust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	out, err := e.Execute("show | compare", "configure")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"gateway 198.51.100.1 interval 5 ", " timeout 2 ", " failure-threshold 3 ", " success-threshold 2 ", " priority 100 ", " table 1000;"} {
		if !strings.Contains(out, want) {
			t.Fatalf("candidate does not show the default %q:\n%s", want, out)
		}
	}
	if _, err := e.Execute("commit check", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if r := findRoute(dp.syncedRoutes, "0.0.0.0/0"); r == nil || r.Paths[0].Interface != "host-eth2" {
		t.Fatalf("default route of the link is missing: %+v", dp.syncedRoutes)
	}
}
