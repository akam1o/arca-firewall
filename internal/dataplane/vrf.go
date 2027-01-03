package dataplane

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// fibTables returns the VPP FIB tables the configuration needs besides the
// main one: the table of every VRF and of every WAN link.
func fibTables(cfg config.Config) []int {
	set := map[int]bool{}
	for _, vrf := range cfg.VRFs {
		if vrf.Table > 0 {
			set[vrf.Table] = true
		}
	}
	if cfg.Routing != nil {
		for _, link := range cfg.Routing.WANLinks {
			if link.Table > 0 {
				set[link.Table] = true
			}
		}
	}
	out := make([]int, 0, len(set))
	for table := range set {
		out = append(out, table)
	}
	sort.Ints(out)
	return out
}

// vppStrict runs a VPP command and returns the reason when VPP refuses it.
// vppctl exits 0 either way and not every refusal reads like an error, so the
// reply is also checked against the command path VPP echoes back.
func (d *VPPDataPlane) vppStrict(args ...string) error {
	out, err := d.vppctl(args...)
	if err == nil {
		err = vppRejection(args, out)
	}
	return commandError(out, err)
}

// ensureFIBTables creates the IPv4 and IPv6 FIB table of every VRF and WAN
// link. "ip table add" on a table that exists changes nothing.
func (d *VPPDataPlane) ensureFIBTables(cfg config.Config) error {
	for _, table := range fibTables(cfg) {
		if d.fibTables[table] {
			continue
		}
		for _, family := range []string{"ip", "ip6"} {
			if err := d.vppStrict(family, "table", "add", strconv.Itoa(table)); err != nil {
				return fmt.Errorf("create %s table %d: %w", family, table, err)
			}
		}
		if d.fibTables == nil {
			d.fibTables = map[int]bool{}
		}
		d.fibTables[table] = true
	}
	return nil
}

// removeFIBTables deletes the tables the configuration no longer uses: those
// this data plane created and those of the previous configuration. The routes
// this data plane installed in such a table are removed first, and interfaces
// have already been moved out of it.
func (d *VPPDataPlane) removeFIBTables(cfg, previous config.Config) error {
	wanted := map[int]bool{}
	for _, table := range fibTables(cfg) {
		wanted[table] = true
	}
	stale := map[int]bool{}
	for table := range d.fibTables {
		stale[table] = true
	}
	for _, table := range fibTables(previous) {
		stale[table] = true
	}
	tables := make([]int, 0, len(stale))
	for table := range stale {
		if !wanted[table] {
			tables = append(tables, table)
		}
	}
	sort.Ints(tables)
	for _, table := range tables {
		for prefix, paths := range d.routedPrefixes {
			found := false
			for key, p := range paths {
				if p.Table == table {
					found = true
					delete(paths, key)
				}
			}
			if found {
				// Every path at once: a path through an interface that is
				// already gone cannot be named, and a route left behind
				// keeps VPP from freeing the table.
				_, _ = d.vppctl("ip", "route", "del", prefix, "table", strconv.Itoa(table))
			}
			if len(paths) == 0 {
				delete(d.routedPrefixes, prefix)
			}
		}
		for _, family := range []string{"ip", "ip6"} {
			if err := d.vppStrict(family, "table", "del", strconv.Itoa(table)); err != nil {
				return fmt.Errorf("delete %s table %d: %w", family, table, err)
			}
		}
		delete(d.fibTables, table)
	}
	return nil
}

// interfaceL3 is the layer 3 state VPP reports for one interface. The table of
// an address family is only known while the interface has an address in it.
type interfaceL3 struct {
	addrs4, addrs6 []string
	table4, table6 int
}

// parseInterfaceAddresses parses "show interface address":
//
//	host-ens19 (up):
//	  L3 10.10.1.1/24
//	host-ens19.100 (up):
//	  L3 10.0.100.1/24 ip4 table-id 100 fib-idx 1
func parseInterfaceAddresses(out string) map[string]*interfaceL3 {
	live := map[string]*interfaceL3{}
	var cur *interfaceL3
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			cur = nil
			if len(fields) == 2 && (fields[1] == "(up):" || fields[1] == "(dn):") {
				cur = &interfaceL3{}
				live[fields[0]] = cur
			}
			continue
		}
		if cur == nil || fields[0] != "L3" || len(fields) < 2 {
			continue
		}
		table := 0
		for i := 2; i+1 < len(fields); i++ {
			if fields[i] == "table-id" {
				table, _ = strconv.Atoi(fields[i+1])
			}
		}
		if strings.Contains(fields[1], ":") {
			cur.addrs6 = append(cur.addrs6, fields[1])
			cur.table6 = table
		} else {
			cur.addrs4 = append(cur.addrs4, fields[1])
			cur.table4 = table
		}
	}
	return live
}

// vrfBinder moves interfaces into the FIB table of their VRF. It does nothing,
// and asks VPP nothing, unless the configuration or the previous one assigns
// an interface to a VRF.
type vrfBinder struct {
	d        *VPPDataPlane
	cfg      config.Config
	previous config.Config
	live     map[string]*interfaceL3
	done     map[string]bool
}

func (d *VPPDataPlane) newVRFBinder(cfg, previous config.Config) (*vrfBinder, error) {
	b := &vrfBinder{d: d, cfg: cfg, previous: previous, done: map[string]bool{}}
	if len(cfg.InterfaceVRFs) == 0 && len(previous.InterfaceVRFs) == 0 {
		return b, nil
	}
	out, err := d.vppctl("show", "interface", "address")
	if err != nil {
		return nil, fmt.Errorf("show interface address: %w", err)
	}
	b.live = parseInterfaceAddresses(out)
	return b, nil
}

// forget drops what VPP reported for an interface that has just been created.
func (b *vrfBinder) forget(name string) {
	if b.live != nil {
		b.live[name] = &interfaceL3{}
	}
}

// bind puts name into the table of its VRF, or back into the main table when
// it has left one. VPP refuses to move an interface that has addresses, so
// the addresses of the family are removed, the interface is moved and the
// same addresses are set again in the new table.
func (b *vrfBinder) bind(name string) error {
	if b.live == nil || b.done[name] {
		return nil
	}
	b.done[name] = true
	table := b.cfg.InterfaceVRFTable(name)
	state := b.live[name]
	if state == nil {
		state = &interfaceL3{}
	}
	families := []struct {
		command string
		addrs   []string
		current int
	}{
		{"ip", state.addrs4, state.table4},
		{"ip6", state.addrs6, state.table6},
	}
	for _, f := range families {
		if len(f.addrs) == 0 {
			// The current table is unknown; leave an interface alone that
			// was never in a VRF.
			if table == 0 && b.previous.InterfaceVRFTable(name) == 0 {
				continue
			}
		} else if f.current == table {
			continue
		}
		for _, addr := range f.addrs {
			if err := b.d.vppStrict("set", "interface", "ip", "address", "del", name, addr); err != nil {
				return fmt.Errorf("move %s to %s table %d: remove address %s: %w", name, f.command, table, addr, err)
			}
		}
		bindErr := b.d.vppStrict("set", "interface", f.command, "table", name, strconv.Itoa(table))
		for _, addr := range f.addrs {
			if err := b.d.addInterfaceAddress(name, addr); err != nil && bindErr == nil {
				return fmt.Errorf("move %s to %s table %d: restore address %s: %w", name, f.command, table, addr, err)
			}
		}
		if bindErr != nil {
			return fmt.Errorf("move %s to %s table %d: %w", name, f.command, table, bindErr)
		}
	}
	return nil
}

// bindRest binds the interfaces of a VRF, and those that have left one, that
// bind has not seen and that exist in VPP: interfaces the interface plans do
// not cover. An interface that was deleted from the configuration keeps its
// addresses in VPP, so it also stays in the table it was in; moving it would
// put those addresses into the main table.
func (b *vrfBinder) bindRest() error {
	if b.live == nil {
		return nil
	}
	deleted := map[string]bool{}
	for _, p := range buildInterfacePlans(b.previous) {
		deleted[p.Name] = true
		for _, s := range p.Subs {
			deleted[s.Name] = true
		}
	}
	for _, p := range buildInterfacePlans(b.cfg) {
		delete(deleted, p.Name)
		for _, s := range p.Subs {
			delete(deleted, s.Name)
		}
	}
	names := map[string]bool{}
	for name := range b.cfg.InterfaceVRFs {
		names[name] = true
	}
	for name := range b.previous.InterfaceVRFs {
		names[name] = true
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		if _, ok := b.live[name]; !ok || b.done[name] {
			continue
		}
		if deleted[name] && b.cfg.InterfaceVRFTable(name) == 0 {
			continue
		}
		if err := b.bind(name); err != nil {
			return err
		}
	}
	return nil
}

// bindLateInterfaces binds the VRF interfaces that are created after the
// interface pass (WireGuard and IPsec interfaces).
func (d *VPPDataPlane) bindLateInterfaces(cfg, previous config.Config) error {
	planned := map[string]bool{}
	for _, p := range buildInterfacePlans(cfg) {
		planned[p.Name] = true
		for _, s := range p.Subs {
			planned[s.Name] = true
		}
	}
	late := false
	for name := range cfg.InterfaceVRFs {
		if !planned[name] {
			late = true
		}
	}
	if !late {
		return nil
	}
	b, err := d.newVRFBinder(cfg, previous)
	if err != nil {
		return err
	}
	for name := range planned {
		b.done[name] = true
	}
	return b.bindRest()
}

// missingFIBTable reports whether VPP lacks a table the configuration needs,
// as it does after a restart.
func (d *VPPDataPlane) missingFIBTable(cfg config.Config) bool {
	tables := fibTables(cfg)
	if len(tables) == 0 {
		return false
	}
	out, err := d.vppctl("show", "ip", "table")
	if err != nil {
		return false
	}
	have := map[string]bool{}
	for _, field := range strings.Fields(out) {
		if id, ok := strings.CutPrefix(field, "table_id:"); ok {
			have[id] = true
		}
	}
	for _, table := range tables {
		if !have[strconv.Itoa(table)] {
			return true
		}
	}
	return false
}
