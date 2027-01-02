package dataplane

import (
	"fmt"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/routing"
)

// tableRunner answers like VPP: vppctl exits 0 and a route into a FIB table
// that was never created is refused with the command path and the reason.
type tableRunner struct {
	tables map[string]bool
	calls  []string
}

func (r *tableRunner) run(name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, strings.Join(args, " "))
	for i, a := range args {
		if a == "table" && i+1 < len(args) && !r.tables[args[i+1]] {
			return []byte(fmt.Sprintf("ip route: Nonexistent table id %s\n", args[i+1])), nil
		}
	}
	return nil, nil
}

func (r *tableRunner) adds() []string {
	var out []string
	for _, c := range r.calls {
		if strings.HasPrefix(c, "ip route add ") {
			out = append(out, c)
		}
	}
	return out
}

func TestSyncRoutesReportsRouteRefusedForMissingTable(t *testing.T) {
	r := &tableRunner{tables: map[string]bool{}}
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: r.run}
	routes := []routing.RouteEntry{
		{Prefix: "0.0.0.0/0", Paths: []routing.RoutePath{{NextHop: "198.51.100.1", Interface: "eth1", Table: 1000}}},
		{Prefix: "10.5.0.0/16", Table: 5, NextHop: "192.0.2.2", Interface: "eth2"},
		{Prefix: "203.0.113.0/24", NextHop: "192.0.2.9", Interface: "eth3"},
	}
	err := d.SyncRoutes(routes)
	if err == nil {
		t.Fatal("routes into tables VPP does not have were reported as installed")
	}
	for _, want := range []string{
		"sync route 0.0.0.0/0 table 1000 via 198.51.100.1 eth1: ip route: Nonexistent table id 1000",
		"sync route 10.5.0.0/16 table 5 via 192.0.2.2 eth2: ip route: Nonexistent table id 5",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "203.0.113.0/24") {
		t.Errorf("main-table route reported as failed:\n%v", err)
	}
	if got := d.RouteSyncError(); got == nil || got.Error() != err.Error() {
		t.Errorf("RouteSyncError = %v, want %v", got, err)
	}
	// The main-table route after the refused ones is still installed.
	if adds := r.adds(); len(adds) != 3 || adds[2] != "ip route add 203.0.113.0/24 via 192.0.2.9 eth3" {
		t.Fatalf("add commands = %q", adds)
	}

	// Refused paths are not remembered as installed: the next call sends them
	// again and leaves the installed route alone.
	r.calls = nil
	if err := d.SyncRoutes(routes); err == nil {
		t.Fatal("second sync reported success while the tables are still missing")
	}
	adds := r.adds()
	if len(adds) != 2 || !strings.Contains(adds[0], "table 1000") || !strings.Contains(adds[1], "table 5") {
		t.Fatalf("retry add commands = %q", adds)
	}

	// Once VPP accepts them the error clears and nothing is sent again.
	r.tables = map[string]bool{"5": true, "1000": true}
	if err := d.SyncRoutes(routes); err != nil {
		t.Fatalf("sync after tables exist: %v", err)
	}
	if d.RouteSyncError() != nil {
		t.Fatalf("RouteSyncError not cleared: %v", d.RouteSyncError())
	}
	r.calls = nil
	if err := d.SyncRoutes(routes); err != nil || len(r.calls) != 0 {
		t.Fatalf("steady state: err=%v calls=%q", err, r.calls)
	}
}

func TestSyncRoutesLimitsReportedRefusals(t *testing.T) {
	r := &tableRunner{tables: map[string]bool{}}
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: r.run}
	var routes []routing.RouteEntry
	for i := 0; i < 8; i++ {
		routes = append(routes, routing.RouteEntry{Prefix: fmt.Sprintf("10.%d.0.0/16", i), Table: 7, NextHop: "192.0.2.2", Interface: "eth2"})
	}
	err := d.SyncRoutes(routes)
	if err == nil {
		t.Fatal("expected refusals")
	}
	if n := strings.Count(err.Error(), "sync route "); n != maxRouteSyncErrors {
		t.Errorf("reported %d refusals, want %d:\n%v", n, maxRouteSyncErrors, err)
	}
	if !strings.HasSuffix(err.Error(), "and 3 more") {
		t.Errorf("error does not count the remaining refusals:\n%v", err)
	}
	// One refusal is enough to know the table is missing.
	if adds := r.adds(); len(adds) != 1 {
		t.Errorf("add commands = %q, want one attempt for the missing table", adds)
	}
}

func TestSyncRoutesReinstallsPathWithdrawnEarlier(t *testing.T) {
	r := &tableRunner{tables: map[string]bool{}}
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: r.run}
	both := []routing.RouteEntry{{Prefix: "203.0.113.0/24", Paths: []routing.RoutePath{
		{NextHop: "192.0.2.2", Interface: "eth1"},
		{NextHop: "192.0.2.3", Interface: "eth2"},
	}}}
	one := []routing.RouteEntry{{Prefix: "203.0.113.0/24", Paths: []routing.RoutePath{
		{NextHop: "192.0.2.2", Interface: "eth1"},
	}}}
	for _, routes := range [][]routing.RouteEntry{both, one} {
		if err := d.SyncRoutes(routes); err != nil {
			t.Fatal(err)
		}
	}
	r.calls = nil
	if err := d.SyncRoutes(both); err != nil {
		t.Fatal(err)
	}
	if adds := r.adds(); len(adds) != 1 || adds[0] != "ip route add 203.0.113.0/24 via 192.0.2.3 eth2" {
		t.Fatalf("returning path not installed again: %q", adds)
	}
}

func TestVPPRejection(t *testing.T) {
	args := []string{"ip", "route", "add", "10.0.0.0/8", "table", "5", "via", "192.0.2.1", "eth1"}
	for _, tc := range []struct {
		out  string
		want string
	}{
		{"", ""},
		{"ip route: Nonexistent table id 5", "ip route: Nonexistent table id 5"},
		{"\nip route: expected paths.\nmore", "ip route: expected paths."},
		{"ip: unknown input `rout add'", "ip: unknown input `rout add'"},
		{"unknown input `ipp route'", "unknown input `ipp route'"},
		{"ip6 route: Nonexistent table id 5", ""},
		{"wg0", ""},
		{"route: something", ""},
	} {
		err := vppRejection(args, tc.out)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("vppRejection(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}
