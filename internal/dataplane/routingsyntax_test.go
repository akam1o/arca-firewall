package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/routing"
)

func TestSyncRoutesNextHopECMPAndVRFTable(t *testing.T) {
	var calls []string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte(""), nil
		},
	}
	routes := []routing.RouteEntry{{
		Prefix: "203.0.113.0/24", Protocol: "bgp", Table: 10,
		Paths: []routing.RoutePath{
			{NextHop: "192.0.2.2", Interface: "eth1", Table: 10, Weight: 1},
			{NextHop: "192.0.2.3", Interface: "eth2", Table: 10, Weight: 2},
		},
	}}
	if err := d.SyncRoutes(routes); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl ip route add 203.0.113.0/24 table 10 via 192.0.2.2 eth1 weight 1",
		"vppctl ip route add 203.0.113.0/24 table 10 via 192.0.2.3 eth2 weight 2",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
	// Change one ECMP path and withdraw the other.
	calls = nil
	routes[0].Paths = []routing.RoutePath{{NextHop: "192.0.2.4", Interface: "eth3", Table: 10}}
	if err := d.SyncRoutes(routes); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl ip route del 203.0.113.0/24 table 10 via 192.0.2.2 eth1",
		"vppctl ip route del 203.0.113.0/24 table 10 via 192.0.2.3 eth2",
		"vppctl ip route add 203.0.113.0/24 table 10 via 192.0.2.4 eth3",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
	// Withdraw all.
	calls = nil
	if err := d.SyncRoutes(nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "vppctl ip route del 203.0.113.0/24 table 10 via 192.0.2.4 eth3") {
		t.Errorf("withdrawal missing delete: %v", calls)
	}
}

func TestSyncRoutesNextHopWithoutInterface(t *testing.T) {
	var calls []string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte(""), nil
		},
	}
	routes := []routing.RouteEntry{{
		Prefix: "0.0.0.0/0", Protocol: "static", NextHop: "198.51.100.254",
		Paths: []routing.RoutePath{{NextHop: "198.51.100.254"}},
	}}
	if err := d.SyncRoutes(routes); err != nil {
		t.Fatal(err)
	}
	if got := calls[len(calls)-1]; got != "vppctl ip route add 0.0.0.0/0 via 198.51.100.254" {
		t.Fatalf("last call = %q in %v", got, calls)
	}
	calls = nil
	if err := d.SyncRoutes(nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "vppctl ip route del 0.0.0.0/0 via 198.51.100.254" {
		t.Fatalf("withdrawal calls = %v", calls)
	}
}
