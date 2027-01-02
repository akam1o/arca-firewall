package daemon

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/routing"
)

// refusingDP refuses the synced routes while refuse is set, the way the VPP
// data plane does for a route into a FIB table that does not exist.
type refusingDP struct {
	*fakeDP
	refuse  bool
	pending error
}

func (d *refusingDP) SyncRoutes(routes []routing.RouteEntry) error {
	_ = d.fakeDP.SyncRoutes(routes)
	d.pending = nil
	if d.refuse {
		d.pending = errors.New("sync route 10.5.0.0/16 table 5 via 192.0.2.2 eth2: ip route: Nonexistent table id 5")
	}
	return d.pending
}

func (d *refusingDP) RouteSyncError() error { return d.pending }

func TestRouteSyncRefusalStaysVisibleUntilRoutesInstall(t *testing.T) {
	fake := &fakeDP{}
	e, _ := newTestEngine(t, fake)
	var logBuf bytes.Buffer
	e.Logger = log.New(&logBuf, "", 0)
	for _, cmd := range []string{
		"set zone trust", "set zone untrust",
		"set interface eth1 zone trust", "set interface eth2 zone untrust",
		"set routing frr enabled true",
		"set routing bgp local-as 65001",
		"set routing bgp router-id 192.0.2.1",
		"set routing bgp neighbor 192.0.2.2 remote-as 65002",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp := &refusingDP{fakeDP: fake, refuse: true}
	e.DP = dp
	fake.routes = []routing.RouteEntry{{Prefix: "10.5.0.0/16", Protocol: "bgp", NextHop: "192.0.2.2", Interface: "eth2"}}
	fake.routeSyncs = 0

	// The refusal outlives the poll that hit it.
	for i := 1; i <= 3; i++ {
		e.PollRouting()
		if !strings.Contains(e.RoutingError, "Nonexistent table id 5") {
			t.Fatalf("poll %d: routing error = %q", i, e.RoutingError)
		}
	}
	if fake.routeSyncs != 1 {
		t.Fatalf("route syncs = %d, want 1 while the route set is unchanged", fake.routeSyncs)
	}
	out, _ := e.Execute("show security routing", "operational")
	if !strings.Contains(out, "Routing error: sync route 10.5.0.0/16") {
		t.Fatalf("show security routing does not report the refused route:\n%s", out)
	}
	metrics, _ := e.Metrics()
	if !strings.Contains(metrics, "arca_firewall_routing_healthy 0") {
		t.Fatalf("metrics report routing healthy while a route is refused:\n%s", metrics)
	}
	if n := strings.Count(logBuf.String(), "routing sync routes:"); n != 1 {
		t.Fatalf("refusal logged %d times, want 1:\n%s", n, logBuf.String())
	}

	// The next route change syncs again; once the data plane accepts every
	// path the error clears.
	dp.refuse = false
	fake.routes = append(fake.routes, routing.RouteEntry{Prefix: "10.6.0.0/16", Protocol: "bgp", NextHop: "192.0.2.2", Interface: "eth2"})
	e.PollRouting()
	if e.RoutingError != "" || fake.routeSyncs != 2 {
		t.Fatalf("after the routes installed: err=%q syncs=%d", e.RoutingError, fake.routeSyncs)
	}
	e.PollRouting()
	if e.RoutingError != "" || fake.routeSyncs != 2 {
		t.Fatalf("steady state: err=%q syncs=%d", e.RoutingError, fake.routeSyncs)
	}
}
