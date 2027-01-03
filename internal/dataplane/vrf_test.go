package dataplane

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

// fakeVPP models the part of VPP the VRF code talks to: FIB tables, the table
// each interface is in per address family, interface addresses and the
// refusals VPP 26.10 answers with.
type fakeVPP struct {
	calls  []string
	tables map[string]bool
	ifaces map[string]*fakeVPPInterface
	routes map[string]bool
}

type fakeVPPInterface struct {
	table map[string]string
	addrs []string
}

func newFakeVPP() *fakeVPP {
	return &fakeVPP{tables: map[string]bool{}, ifaces: map[string]*fakeVPPInterface{}, routes: map[string]bool{}}
}

func (v *fakeVPP) addInterface(name string, addrs ...string) {
	v.ifaces[name] = &fakeVPPInterface{table: map[string]string{"ip": "0", "ip6": "0"}, addrs: addrs}
}

func addrFamily(addr string) string {
	if strings.Contains(addr, ":") {
		return "ip6"
	}
	return "ip"
}

func (v *fakeVPP) run(name string, args ...string) ([]byte, error) {
	if name != "vppctl" {
		return nil, nil
	}
	call := strings.Join(args, " ")
	v.calls = append(v.calls, call)
	names := make([]string, 0, len(v.ifaces))
	for n := range v.ifaces {
		names = append(names, n)
	}
	sort.Strings(names)
	switch {
	case call == "show interface":
		var b strings.Builder
		for i, n := range names {
			fmt.Fprintf(&b, "%s %d up\n", n, i+1)
		}
		return []byte(b.String()), nil
	case call == "show interface address":
		var b strings.Builder
		for _, n := range names {
			fmt.Fprintf(&b, "%s (up):\n", n)
			for _, addr := range v.ifaces[n].addrs {
				family := addrFamily(addr)
				if table := v.ifaces[n].table[family]; table != "0" {
					fmt.Fprintf(&b, "  L3 %s %s table-id %s fib-idx 1\n", addr, map[string]string{"ip": "ip4", "ip6": "ip6"}[family], table)
				} else {
					fmt.Fprintf(&b, "  L3 %s\n", addr)
				}
			}
		}
		return []byte(b.String()), nil
	case call == "show ip table":
		var b strings.Builder
		b.WriteString("[0] table_id:0 ipv4-VRF:0\n")
		for key := range v.tables {
			if id, ok := strings.CutPrefix(key, "ip|"); ok {
				fmt.Fprintf(&b, "[1] table_id:%s ipv4-VRF:%s\n", id, id)
			}
		}
		return []byte(b.String()), nil
	case call == "arca-fw show rules":
		return []byte("STATS 0 0 0 0 100000\n"), nil
	case strings.HasPrefix(call, "arca-fw load "):
		return []byte("OK\n"), nil
	case len(args) == 4 && args[1] == "table" && (args[2] == "add" || args[2] == "del"):
		if args[2] == "add" {
			v.tables[args[0]+"|"+args[3]] = true
		} else {
			// VPP keeps a table while an interface is bound to it.
			for _, iface := range v.ifaces {
				if iface.table[args[0]] == args[3] {
					return nil, nil
				}
			}
			delete(v.tables, args[0]+"|"+args[3])
		}
	case len(args) == 6 && args[0] == "set" && args[1] == "interface" && args[3] == "table":
		family, ifname, table := args[2], args[4], args[5]
		iface := v.ifaces[ifname]
		if iface == nil {
			return []byte("set interface " + family + " table: unknown interface `" + ifname + "'"), nil
		}
		if table != "0" && !v.tables[family+"|"+table] {
			return []byte("set interface " + family + " table: no such table " + table), nil
		}
		for _, addr := range iface.addrs {
			if addrFamily(addr) == family {
				return []byte("set interface " + family + " table: IP addresses are still present on " + ifname), nil
			}
		}
		iface.table[family] = table
	case strings.HasPrefix(call, "set interface ip address del "):
		iface := v.ifaces[args[5]]
		var keep []string
		for _, addr := range iface.addrs {
			if addr != args[6] {
				keep = append(keep, addr)
			}
		}
		iface.addrs = keep
	case strings.HasPrefix(call, "set interface ip address "):
		iface := v.ifaces[args[4]]
		// VPP 26.10 refuses a prefix that overlaps one in the same table,
		// and words an address the interface already has the same way.
		family := addrFamily(args[5])
		on := ""
		if family == "ip" {
			on = " on " + args[4]
		}
		add := netip.MustParsePrefix(args[5])
		for name, other := range v.ifaces {
			if other.table[family] != iface.table[family] {
				continue
			}
			for _, addr := range other.addrs {
				have := netip.MustParsePrefix(addr)
				if have.Overlaps(add) && (name != args[4] || have == add) {
					return []byte("set interface ip address: failed to add " + args[5] + on + " which conflicts with " + addr + " for interface " + name), nil
				}
			}
		}
		iface.addrs = append(iface.addrs, args[5])
	case strings.HasPrefix(call, "create host-interface "):
		for i, arg := range args {
			if arg == "name" {
				v.addInterface("host-" + args[i+1])
			}
		}
	case strings.HasPrefix(call, "create sub-interfaces "):
		v.addInterface(args[2] + "." + args[3])
	case strings.HasPrefix(call, "ip route add "):
		v.routes[strings.TrimPrefix(call, "ip route add ")] = true
	case strings.HasPrefix(call, "ip route del "):
		route := strings.TrimPrefix(call, "ip route del ")
		delete(v.routes, route)
		// Without a path VPP removes every path of the prefix.
		for have := range v.routes {
			if strings.HasPrefix(have, route+" via ") {
				delete(v.routes, have)
			}
		}
	}
	return nil, nil
}

// state returns "<interface> ip=<table> ip6=<table> <addresses>" per interface.
func (v *fakeVPP) state() string {
	var lines []string
	for name, iface := range v.ifaces {
		addrs := append([]string(nil), iface.addrs...)
		sort.Strings(addrs)
		lines = append(lines, fmt.Sprintf("%s ip=%s ip6=%s %s", name, iface.table["ip"], iface.table["ip6"], strings.Join(addrs, ",")))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func (v *fakeVPP) index(t *testing.T, call string) int {
	t.Helper()
	for i, c := range v.calls {
		if c == call {
			return i
		}
	}
	t.Fatalf("missing call %q in:\n%s", call, strings.Join(v.calls, "\n"))
	return -1
}

func (v *fakeVPP) count(prefix string) int {
	n := 0
	for _, c := range v.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func vrfConfig(t *testing.T, extra ...string) config.Config {
	t.Helper()
	c := config.NewDefault()
	lines := append([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth0 unit 0 family inet address 198.51.100.1/24",
		"set interfaces host-eth0 unit 0 zone untrust",
		"set interfaces host-eth1 unit 100 vlan-id 100 family inet address 10.0.0.1/24",
		"set interfaces host-eth1 unit 100 family inet6 address 2001:db8:a::1/64",
		"set interfaces host-eth1 unit 100 zone trust",
		"set interfaces host-eth1 unit 200 vlan-id 200",
		"set interfaces host-eth1 unit 200 zone trust",
	}, extra...)
	for _, line := range lines {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

// twoInstances puts the two units into different tables and gives them the
// same address, which VPP only accepts in different tables.
var twoInstances = []string{
	"set interfaces host-eth1 unit 200 family inet address 10.0.0.1/24",
	"set routing-instances BLUE instance-type vrf",
	"set routing-instances BLUE table 100",
	"set routing-instances BLUE interface host-eth1.100",
	"set routing-instances RED instance-type vrf",
	"set routing-instances RED table 200",
	"set routing-instances RED interface host-eth1.200",
}

const twoInstancesState = `host-eth0 ip=0 ip6=0 198.51.100.1/24
host-eth1 ip=0 ip6=0 
host-eth1.100 ip=100 ip6=100 10.0.0.1/24,2001:db8:a::1/64
host-eth1.200 ip=200 ip6=200 10.0.0.1/24`

func TestVRFInterfacesAreBoundBeforeTheirAddresses(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	cfg := vrfConfig(t, twoInstances...)
	v := newFakeVPP()
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	if err := d.reconcileInterfacesWithPrevious(cfg, config.Config{}); err != nil {
		t.Fatal(err)
	}
	if got := v.state(); got != twoInstancesState {
		t.Fatalf("VPP state:\n%s\nwant:\n%s\ncalls:\n%s", got, twoInstancesState, strings.Join(v.calls, "\n"))
	}
	for _, table := range []string{"ip|100", "ip6|100", "ip|200", "ip6|200"} {
		if !v.tables[table] {
			t.Errorf("table %s not created", table)
		}
	}
	// The same subnet is connected in both instances, which VPP only accepts
	// when each interface is in its table before the address is set.
	for _, order := range [][2]string{
		{"ip table add 100", "set interface ip table host-eth1.100 100"},
		{"ip6 table add 100", "set interface ip6 table host-eth1.100 100"},
		{"set interface ip table host-eth1.100 100", "set interface ip address host-eth1.100 10.0.0.1/24"},
		{"set interface ip6 table host-eth1.100 100", "set interface ip address host-eth1.100 2001:db8:a::1/64"},
		{"set interface ip table host-eth1.200 200", "set interface ip address host-eth1.200 10.0.0.1/24"},
	} {
		if v.index(t, order[0]) > v.index(t, order[1]) {
			t.Errorf("%q was sent after %q", order[0], order[1])
		}
	}
	if n := v.count("set interface ip table host-eth0") + v.count("set interface ip6 table host-eth0"); n != 0 {
		t.Errorf("main-table interface was bound %d times", n)
	}

	// Applying the same configuration again moves nothing and removes no address.
	v.calls = nil
	if err := d.reconcileInterfacesWithPrevious(cfg, cfg); err != nil {
		t.Fatal(err)
	}
	if got := v.state(); got != twoInstancesState {
		t.Fatalf("VPP state after the second apply:\n%s", got)
	}
	if n := v.count("set interface ip address del"); n != 0 {
		t.Errorf("second apply removed %d addresses:\n%s", n, strings.Join(v.calls, "\n"))
	}
	if n := v.count("ip table add") + v.count("ip6 table add"); n != 0 {
		t.Errorf("second apply created %d tables again", n)
	}
	if n := v.count("set interface ip table"); n != 0 {
		t.Errorf("second apply rebound IPv4 %d times:\n%s", n, strings.Join(v.calls, "\n"))
	}
}

func TestVRFNotConfiguredAsksVPPNothing(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	cfg := vrfConfig(t)
	v := newFakeVPP()
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	for _, previous := range []config.Config{{}, cfg} {
		if err := d.reconcileInterfacesWithPrevious(cfg, previous); err != nil {
			t.Fatal(err)
		}
	}
	for _, prefix := range []string{"show interface address", "ip table", "ip6 table", "set interface ip table", "set interface ip6 table", "show ip table"} {
		if n := v.count(prefix); n != 0 {
			t.Errorf("%d %q commands without a VRF:\n%s", n, prefix, strings.Join(v.calls, "\n"))
		}
	}
	if err := d.bindLateInterfaces(cfg, cfg); err != nil {
		t.Fatal(err)
	}
	if err := d.removeFIBTables(cfg, cfg); err != nil {
		t.Fatal(err)
	}
	if d.missingFIBTable(cfg) {
		t.Error("a configuration without tables reports a missing table")
	}
	if n := v.count("show"); n != 2 {
		t.Errorf("want only the two interface listings, got:\n%s", strings.Join(v.calls, "\n"))
	}
}

func TestVRFInterfaceMovesBetweenTables(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	before := vrfConfig(t, twoInstances...)
	v := newFakeVPP()
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	if err := d.reconcileInterfacesWithPrevious(before, config.Config{}); err != nil {
		t.Fatal(err)
	}
	if err := d.SyncRoutes([]routing.RouteEntry{
		{Prefix: "172.16.0.0/16", Table: 200, NextHop: "10.0.0.2", Interface: "host-eth1.200"},
		{Prefix: "172.16.0.0/16", Table: 100, NextHop: "10.0.0.2", Interface: "host-eth1.100"},
	}); err != nil {
		t.Fatal(err)
	}

	// host-eth1.200 leaves RED for the main table and RED is deleted;
	// host-eth1.100 moves from BLUE to a new instance.
	after := vrfConfig(t,
		"set routing-instances GREEN instance-type vrf",
		"set routing-instances GREEN table 300",
		"set routing-instances GREEN interface host-eth1.100",
		"set interfaces host-eth1 unit 200 family inet address 10.0.0.1/24",
	)
	v.calls = nil
	if err := d.reconcileInterfacesWithPrevious(after, before); err != nil {
		t.Fatal(err)
	}
	want := `host-eth0 ip=0 ip6=0 198.51.100.1/24
host-eth1 ip=0 ip6=0 
host-eth1.100 ip=300 ip6=300 10.0.0.1/24,2001:db8:a::1/64
host-eth1.200 ip=0 ip6=0 10.0.0.1/24`
	if got := v.state(); got != want {
		t.Fatalf("VPP state:\n%s\nwant:\n%s\ncalls:\n%s", got, want, strings.Join(v.calls, "\n"))
	}
	for _, order := range [][2]string{
		{"set interface ip address del host-eth1.100 10.0.0.1/24", "set interface ip table host-eth1.100 300"},
		{"set interface ip table host-eth1.100 300", "set interface ip address host-eth1.100 10.0.0.1/24"},
		{"set interface ip address del host-eth1.200 10.0.0.1/24", "set interface ip table host-eth1.200 0"},
	} {
		if v.index(t, order[0]) > v.index(t, order[1]) {
			t.Errorf("%q was sent after %q", order[0], order[1])
		}
	}

	// The unused tables go away together with the routes installed in them.
	v.calls = nil
	if err := d.removeFIBTables(after, before); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"ip|100", "ip6|100", "ip|200", "ip6|200"} {
		if v.tables[table] {
			t.Errorf("table %s still exists", table)
		}
	}
	if !v.tables["ip|300"] || !v.tables["ip6|300"] {
		t.Errorf("table 300 was removed: %v", v.tables)
	}
	if len(v.routes) != 0 || len(d.routedPrefixes) != 0 {
		t.Errorf("routes of the deleted tables remain: %v %v", v.routes, d.routedPrefixes)
	}
	if v.index(t, "ip route del 172.16.0.0/16 table 200") > v.index(t, "ip table del 200") {
		t.Error("table 200 was deleted before its route")
	}
}

func TestVRFBindsInterfaceVPPStartedWithAnAddress(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	cfg := vrfConfig(t,
		"set routing-instances BLUE instance-type vrf",
		"set routing-instances BLUE table 100",
		"set routing-instances BLUE interface host-eth0",
	)
	v := newFakeVPP()
	// The interface and its address come from the VPP startup configuration.
	v.addInterface("host-eth0", "198.51.100.1/24", "198.51.100.9/24")
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	if err := d.reconcileInterfacesWithPrevious(cfg, config.Config{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.state(), "host-eth0 ip=100 ip6=100 198.51.100.1/24,198.51.100.9/24\n") {
		t.Fatalf("VPP state:\n%s\ncalls:\n%s", v.state(), strings.Join(v.calls, "\n"))
	}
}

func TestVRFDeletedUnitStaysInItsTable(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	v := newFakeVPP()
	// host-eth9 is not configured under "interfaces"; it comes from VPP.
	v.addInterface("host-eth9", "192.0.2.1/24")
	before := vrfConfig(t, append([]string{
		"set security zones security-zone trust interfaces host-eth9",
		"set routing-instances RED interface host-eth9",
	}, twoInstances...)...)
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	if err := d.reconcileInterfacesWithPrevious(before, config.Config{}); err != nil {
		t.Fatal(err)
	}
	// Both instances and the unit of RED are deleted. The unit keeps its
	// address in VPP, the same one the unit of BLUE has.
	after := before.Clone()
	for _, line := range []string{
		"delete routing-instances RED",
		"delete routing-instances BLUE",
		"delete interfaces host-eth1 unit 200",
	} {
		if err := after.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	after.Normalize()
	if err := d.reconcileInterfacesWithPrevious(after, before); err != nil {
		t.Fatal(err)
	}
	if err := d.removeFIBTables(after, before); err != nil {
		t.Fatal(err)
	}
	want := `host-eth0 ip=0 ip6=0 198.51.100.1/24
host-eth1 ip=0 ip6=0 
host-eth1.100 ip=0 ip6=0 10.0.0.1/24,2001:db8:a::1/64
host-eth1.200 ip=200 ip6=200 10.0.0.1/24
host-eth9 ip=0 ip6=0 192.0.2.1/24`
	if got := v.state(); got != want {
		t.Fatalf("VPP state:\n%s\nwant:\n%s\ncalls:\n%s", got, want, strings.Join(v.calls, "\n"))
	}
	if v.tables["ip|100"] || !v.tables["ip|200"] {
		t.Errorf("tables: %v, want 100 removed and 200 kept by its interface", v.tables)
	}
}

func TestInterfaceAddressesAreKeptOnTheNextCommit(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	cfg := vrfConfig(t, twoInstances...)
	v := newFakeVPP()
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	// The second pass sets every address again, in the main table and in
	// the instances; VPP answers that each one conflicts with itself.
	for _, previous := range []config.Config{{}, cfg} {
		if err := d.reconcileInterfacesWithPrevious(cfg, previous); err != nil {
			t.Fatal(err)
		}
	}
	if got := v.state(); got != twoInstancesState {
		t.Fatalf("VPP state:\n%s\nwant:\n%s", got, twoInstancesState)
	}

	// The same subnet on a second interface of one table is still an error.
	// The configuration check refuses it before it gets here.
	clash := cfg.Clone()
	for _, line := range []string{
		"set interfaces host-eth1 unit 300 vlan-id 300 family inet address 10.0.0.9/24",
		"set interfaces host-eth1 unit 300 zone trust",
		"set routing-instances BLUE interface host-eth1.300",
	} {
		if err := clash.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	clash.Normalize()
	err := d.reconcileInterfacesWithPrevious(clash, cfg)
	if err == nil || !strings.Contains(err.Error(), "conflicts with 10.0.0.1/24 for interface host-eth1.100") {
		t.Fatalf("overlapping subnet in one table: %v", err)
	}
}

func TestVRFBindFailureRestoresAddresses(t *testing.T) {
	v := newFakeVPP()
	v.addInterface("host-eth0", "198.51.100.1/24")
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	cfg := config.Config{
		VRFs:          map[string]config.VRFSpec{"BLUE": {Table: 100}},
		InterfaceVRFs: map[string]string{"host-eth0": "BLUE"},
	}
	// Table 100 was never created.
	b, err := d.newVRFBinder(cfg, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	err = b.bind("host-eth0")
	if err == nil || !strings.Contains(err.Error(), "move host-eth0 to ip table 100: set interface ip table: no such table 100") {
		t.Fatalf("bind error = %v", err)
	}
	if got := v.state(); got != "host-eth0 ip=0 ip6=0 198.51.100.1/24" {
		t.Fatalf("address not restored after the refusal: %s", got)
	}
}

func TestVRFLateInterfacesAreBound(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	cfg := vrfConfig(t, twoInstances...)
	cfg.InterfaceVRFs["wg0"] = "BLUE"
	v := newFakeVPP()
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	if err := d.reconcileInterfacesWithPrevious(cfg, config.Config{}); err != nil {
		t.Fatal(err)
	}
	// The tunnel interface is created, with its address, after the interface pass.
	v.addInterface("wg0", "10.99.0.1/24")
	v.calls = nil
	if err := d.bindLateInterfaces(cfg, config.Config{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.state(), "wg0 ip=100 ip6=100 10.99.0.1/24") {
		t.Fatalf("VPP state:\n%s\ncalls:\n%s", v.state(), strings.Join(v.calls, "\n"))
	}
	if n := v.count("set interface ip table host-") + v.count("set interface ip address del host-"); n != 0 {
		t.Errorf("planned interfaces were touched again:\n%s", strings.Join(v.calls, "\n"))
	}
}

func TestWANLinkTablesAreCreated(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	cfg := vrfConfig(t,
		"set routing-options wan-link wan1 interface host-eth0 gateway 198.51.100.254 table 1001",
	)
	v := newFakeVPP()
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	if err := d.reconcileInterfacesWithPrevious(cfg, config.Config{}); err != nil {
		t.Fatal(err)
	}
	if !v.tables["ip|1001"] || !v.tables["ip6|1001"] {
		t.Fatalf("WAN link table not created: %v", v.tables)
	}
	// No interface is in a VRF, so none is inspected or moved.
	if n := v.count("show interface address") + v.count("set interface ip table"); n != 0 {
		t.Errorf("interfaces were inspected for a WAN link table:\n%s", strings.Join(v.calls, "\n"))
	}
	if err := d.SyncRoutes([]routing.RouteEntry{{Prefix: "0.0.0.0/0", Table: 1001, NextHop: "198.51.100.254", Interface: "host-eth0"}}); err != nil {
		t.Fatal(err)
	}
	if !v.routes["0.0.0.0/0 table 1001 via 198.51.100.254 host-eth0"] {
		t.Fatalf("routes: %v", v.routes)
	}
}

func TestVRFTablesAreRestoredAfterVPPRestart(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	cfg := vrfConfig(t, twoInstances...)
	v := newFakeVPP()
	d := &VPPDataPlane{VppctlPath: "vppctl", ConfigPath: t.TempDir() + "/vpp.conf", Runner: v.run}
	if err := d.reconcileInterfacesWithPrevious(cfg, config.Config{}); err != nil {
		t.Fatal(err)
	}
	routes := []routing.RouteEntry{{Prefix: "172.16.0.0/16", Table: 100, NextHop: "10.0.0.2", Interface: "host-eth1.100"}}
	if err := d.SyncRoutes(routes); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverInterfaces(cfg); err != nil {
		t.Fatal(err)
	}
	if d.RouteResyncNeeded() {
		t.Fatal("a healthy VPP asks for a route resync")
	}

	// VPP restarts with the interfaces of its startup configuration only.
	*v = *newFakeVPP()
	v.addInterface("host-eth0", "198.51.100.1/24")
	v.addInterface("host-eth1")
	if err := d.RecoverInterfaces(cfg); err != nil {
		t.Fatal(err)
	}
	if got := v.state(); got != twoInstancesState {
		t.Fatalf("VPP state after recovery:\n%s\ncalls:\n%s", got, strings.Join(v.calls, "\n"))
	}
	if !d.RouteResyncNeeded() {
		t.Fatal("recovery does not ask for a route resync")
	}
	if err := d.SyncRoutes(routes); err != nil {
		t.Fatal(err)
	}
	if !v.routes["172.16.0.0/16 table 100 via 10.0.0.2 host-eth1.100"] {
		t.Fatalf("route not installed again: %v", v.routes)
	}
	if d.RouteResyncNeeded() {
		t.Fatal("resync still requested after SyncRoutes")
	}
}

func TestSyncRoutesPerTableAndNextTable(t *testing.T) {
	v := newFakeVPP()
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: v.run}
	routes := []routing.RouteEntry{
		// The same prefix in two tables.
		{Prefix: "172.16.0.0/16", Table: 100, NextHop: "10.0.0.2", Interface: "host-eth1.100"},
		{Prefix: "172.16.0.0/16", Table: 200, NextHop: "10.0.0.2", Interface: "host-eth1.200"},
		// Routes that continue the lookup in another table.
		{Prefix: "0.0.0.0/0", Table: 100, Paths: []routing.RoutePath{{Lookup: true}}},
		{Prefix: "::/0", Table: 100, Paths: []routing.RoutePath{{Lookup: true}}},
		{Prefix: "10.0.0.0/24", Paths: []routing.RoutePath{{Lookup: true, LookupTable: 100}}},
		{Prefix: "2001:db8:a::/64", Paths: []routing.RoutePath{{Lookup: true, LookupTable: 100}}},
		// A next hop that no interface of the instance is connected to.
		{Prefix: "192.0.2.0/24", Table: 100, NextHop: "172.16.0.9"},
		{Prefix: "192.0.2.0/24", NextHop: "203.0.113.9"},
	}
	if err := d.SyncRoutes(routes); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"0.0.0.0/0 table 100 via ip4-lookup-in-table 0",
		"10.0.0.0/24 via ip4-lookup-in-table 100",
		"172.16.0.0/16 table 100 via 10.0.0.2 host-eth1.100",
		"172.16.0.0/16 table 200 via 10.0.0.2 host-eth1.200",
		"192.0.2.0/24 table 100 via 172.16.0.9 next-hop-table 100",
		"192.0.2.0/24 via 203.0.113.9",
		"2001:db8:a::/64 via ip6-lookup-in-table 100",
		"::/0 table 100 via ip6-lookup-in-table 0",
	}
	got := make([]string, 0, len(v.routes))
	for r := range v.routes {
		got = append(got, r)
	}
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("installed routes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Withdrawing the route of one table leaves the other table's route.
	if err := d.SyncRoutes(routes[1:]); err != nil {
		t.Fatal(err)
	}
	if v.routes["172.16.0.0/16 table 100 via 10.0.0.2 host-eth1.100"] || !v.routes["172.16.0.0/16 table 200 via 10.0.0.2 host-eth1.200"] {
		t.Fatalf("withdrawal touched the wrong table: %v", v.routes)
	}
}

func TestParseInterfaceAddresses(t *testing.T) {
	live := parseInterfaceAddresses(`host-ens19 (up):
  L3 10.10.1.1/24
host-ens19.100 (up):
  L3 192.0.2.1/24 ip4 table-id 100 fib-idx 1
  L3 2001:db8:99::1/64 ip6 table-id 200 fib-idx 2
local0 (dn):
loop0 (up):
  L2 bridge bd-id 1 idx 1 shg 0 bvi
`)
	if len(live) != 4 {
		t.Fatalf("interfaces: %v", live)
	}
	if s := live["host-ens19"]; len(s.addrs4) != 1 || s.addrs4[0] != "10.10.1.1/24" || s.table4 != 0 || len(s.addrs6) != 0 {
		t.Errorf("host-ens19: %+v", s)
	}
	if s := live["host-ens19.100"]; s.table4 != 100 || s.table6 != 200 || len(s.addrs4) != 1 || len(s.addrs6) != 1 || s.addrs6[0] != "2001:db8:99::1/64" {
		t.Errorf("host-ens19.100: %+v", s)
	}
	if s := live["loop0"]; len(s.addrs4)+len(s.addrs6) != 0 {
		t.Errorf("loop0: %+v", s)
	}
}
