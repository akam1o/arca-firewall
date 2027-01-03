// Package routing renders FRR configuration and parses/synchronizes routes
// learned by FRR (BGP/OSPF) into the firewall data plane.
package routing

import (
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// RoutePath is one forwarding path of a route (one or more paths for ECMP).
// Table is the FIB table the path is installed in; 0 means the table of the
// route. A path with Lookup set has no next hop: the destination is looked up
// again in LookupTable.
type RoutePath struct {
	NextHop     string `json:"next_hop,omitempty"`
	Interface   string `json:"interface,omitempty"`
	Zone        string `json:"zone,omitempty"`
	Table       int    `json:"table,omitempty"`
	Weight      int    `json:"weight,omitempty"`
	Preference  int    `json:"preference,omitempty"`
	Lookup      bool   `json:"lookup,omitempty"`
	LookupTable int    `json:"lookup_table,omitempty"`
}

// RouteEntry is one selected dynamic or static route. Table is the FIB table
// the route belongs to (0 is the main table), so the same prefix can be a
// route in several tables.
type RouteEntry struct {
	Prefix    string      `json:"prefix"`
	Protocol  string      `json:"protocol"`
	NextHop   string      `json:"next_hop,omitempty"`
	Interface string      `json:"interface,omitempty"`
	Zone      string      `json:"zone,omitempty"`
	Metric    int         `json:"metric,omitempty"`
	Table     int         `json:"table,omitempty"`
	Paths     []RoutePath `json:"paths,omitempty"`
}

// Key identifies a route: its table and its prefix.
func (r RouteEntry) Key() string {
	return fmt.Sprintf("%d|%s", r.Table, r.Prefix)
}

// forwards reports whether the route has anything to install.
func (r RouteEntry) forwards() bool {
	if r.Interface != "" || r.NextHop != "" {
		return true
	}
	for _, p := range r.Paths {
		if p.Lookup || p.Interface != "" || p.NextHop != "" {
			return true
		}
	}
	return false
}

func routeLess(a, b RouteEntry) bool {
	if a.Table != b.Table {
		return a.Table < b.Table
	}
	return a.Prefix < b.Prefix
}

// RenderFRRConfig renders the FRR configuration managed by arca-firewall.
func RenderFRRConfig(cfg config.Config) string {
	var b strings.Builder
	hostname := cfg.Hostname
	if hostname == "" {
		hostname = "arca-firewall"
	}
	b.WriteString("frr defaults traditional\n")
	fmt.Fprintf(&b, "hostname %s\n", hostname)
	b.WriteString("log syslog informational\n")
	b.WriteString("service integrated-vtysh-config\n!\n")
	r := cfg.Routing
	if r == nil {
		return b.String()
	}
	if len(r.RoutingInstances) > 0 {
		names := make([]string, 0, len(r.RoutingInstances))
		for name := range r.RoutingInstances {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if r.RoutingInstances[name] == nil {
				continue
			}
			fmt.Fprintf(&b, "vrf %s\n exit-vrf\n!\n", name)
		}
	}
	if len(r.StaticRoutes) > 0 {
		routes := append([]config.StaticRoute(nil), r.StaticRoutes...)
		sort.Slice(routes, func(i, j int) bool {
			if routes[i].Prefix != routes[j].Prefix {
				return routes[i].Prefix < routes[j].Prefix
			}
			return routes[i].NextHop < routes[j].NextHop
		})
		for _, route := range routes {
			cmd := "ip route"
			if strings.Contains(route.Prefix, ":") {
				cmd = "ipv6 route"
			}
			for _, nh := range route.EffectiveNextHops() {
				fmt.Fprintf(&b, "%s %s %s", cmd, route.Prefix, nh)
				if route.Distance > 0 {
					fmt.Fprintf(&b, " %d", route.Distance)
				}
				if route.BFD {
					b.WriteString(" bfd")
				}
				b.WriteString("\n")
			}
		}
		b.WriteString("!\n")
	}
	if r.BFD != nil && r.BFD.Enabled {
		b.WriteString("bfd\n profile arca\n")
		fmt.Fprintf(&b, "  transmit-interval %d\n  receive-interval %d\n  detect-multiplier %d\n !\n!\n",
			r.BFD.MinTX, r.BFD.MinRX, r.BFD.Multiplier)
	}
	if r.BGP != nil && r.BGP.LocalAS != 0 {
		fmt.Fprintf(&b, "router bgp %d\n", r.BGP.LocalAS)
		if r.BGP.RouterID != "" {
			fmt.Fprintf(&b, " bgp router-id %s\n", r.BGP.RouterID)
		}
		for _, n := range r.BGP.Neighbors {
			fmt.Fprintf(&b, " neighbor %s remote-as %d\n", n.Address, n.RemoteAS)
			if n.Description != "" {
				fmt.Fprintf(&b, " neighbor %s description %s\n", n.Address, n.Description)
			}
			if n.Password != "" {
				fmt.Fprintf(&b, " neighbor %s password %s\n", n.Address, n.Password)
			}
			if n.UpdateSource != "" {
				fmt.Fprintf(&b, " neighbor %s update-source %s\n", n.Address, n.UpdateSource)
			}
			if n.BFD {
				if r.BFD != nil && r.BFD.Enabled {
					fmt.Fprintf(&b, " neighbor %s bfd profile arca\n", n.Address)
				} else {
					fmt.Fprintf(&b, " neighbor %s bfd\n", n.Address)
				}
			}
			if n.RouteMapIn != "" {
				fmt.Fprintf(&b, " neighbor %s route-map %s in\n", n.Address, n.RouteMapIn)
			}
			if n.RouteMapOut != "" {
				fmt.Fprintf(&b, " neighbor %s route-map %s out\n", n.Address, n.RouteMapOut)
			}
		}
		for _, n := range r.BGP.Networks {
			fmt.Fprintf(&b, " network %s", n.Prefix)
			if n.RouteMap != "" {
				fmt.Fprintf(&b, " route-map %s", n.RouteMap)
			}
			b.WriteString("\n")
		}
		b.WriteString("!\n")
	}
	if r.OSPF != nil && (r.OSPF.RouterID != "" || len(r.OSPF.Interfaces) > 0) {
		b.WriteString("router ospf\n")
		if r.OSPF.RouterID != "" {
			fmt.Fprintf(&b, " ospf router-id %s\n", r.OSPF.RouterID)
		}
		for _, oi := range r.OSPF.Interfaces {
			if oi.Passive {
				fmt.Fprintf(&b, " passive-interface %s\n", oi.Name)
			}
		}
		b.WriteString("!\n")
		for _, oi := range r.OSPF.Interfaces {
			fmt.Fprintf(&b, "interface %s\n ip ospf area %s\n", oi.Name, oi.Area)
			if oi.Cost != 0 {
				fmt.Fprintf(&b, " ip ospf cost %d\n", oi.Cost)
			}
			if oi.Priority != 0 {
				fmt.Fprintf(&b, " ip ospf priority %d\n", oi.Priority)
			}
			if oi.BFD {
				fmt.Fprintf(&b, " ip ospf bfd\n")
			}
			b.WriteString("!\n")
		}
	}
	if len(r.PrefixLists) > 0 {
		names := make([]string, 0, len(r.PrefixLists))
		for name := range r.PrefixLists {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			pl := r.PrefixLists[name]
			if pl == nil {
				continue
			}
			var v4, v6 []string
			for _, prefix := range pl.Prefixes {
				if strings.Contains(prefix, ":") {
					v6 = append(v6, prefix)
				} else {
					v4 = append(v4, prefix)
				}
			}
			sort.Strings(v4)
			sort.Strings(v6)
			v6Name := name
			if len(v4) > 0 && len(v6) > 0 {
				v6Name = name + "-v6"
			}
			for i, prefix := range v4 {
				fmt.Fprintf(&b, "ip prefix-list %s seq %d permit %s\n", name, (i+1)*10, prefix)
			}
			for i, prefix := range v6 {
				fmt.Fprintf(&b, "ipv6 prefix-list %s seq %d permit %s\n", v6Name, (i+1)*10, prefix)
			}
		}
		b.WriteString("!\n")
	}
	if len(r.PolicyStatements) > 0 {
		names := make([]string, 0, len(r.PolicyStatements))
		for name := range r.PolicyStatements {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			ps := r.PolicyStatements[name]
			if ps == nil {
				continue
			}
			for i, term := range ps.Terms {
				action := "permit"
				if term.Then.Accept != nil && !*term.Then.Accept {
					action = "deny"
				}
				fmt.Fprintf(&b, "route-map %s %s %d\n", name, action, (i+1)*10)
				for _, plName := range term.From.PrefixLists {
					pl := r.PrefixLists[plName]
					hasV4, hasV6 := false, false
					if pl != nil {
						for _, prefix := range pl.Prefixes {
							if strings.Contains(prefix, ":") {
								hasV6 = true
							} else {
								hasV4 = true
							}
						}
					}
					if hasV4 || !hasV6 {
						fmt.Fprintf(&b, " match ip address prefix-list %s\n", plName)
					}
					if hasV6 {
						v6Name := plName
						if hasV4 {
							v6Name = plName + "-v6"
						}
						fmt.Fprintf(&b, " match ipv6 address prefix-list %s\n", v6Name)
					}
				}
				if term.From.Protocol != "" {
					fmt.Fprintf(&b, " match source-protocol %s\n", term.From.Protocol)
				}
				if term.From.Neighbor != "" {
					fmt.Fprintf(&b, " match peer %s\n", term.From.Neighbor)
				}
				if term.From.ValidationState != "" {
					state := term.From.ValidationState
					if state == "unknown" {
						state = "notfound"
					}
					fmt.Fprintf(&b, " match rpki %s\n", state)
				}
				if term.From.ASPath != "" {
					fmt.Fprintf(&b, " match as-path %s\n", term.From.ASPath)
				}
				if term.Then.LocalPreference != 0 {
					fmt.Fprintf(&b, " set local-preference %d\n", term.Then.LocalPreference)
				}
				if term.Then.Community != "" {
					fmt.Fprintf(&b, " set community %s\n", term.Then.Community)
				}
			}
		}
		b.WriteString("!\n")
	}
	return b.String()
}

type frrNexthop struct {
	IP                string `json:"ip"`
	Interface         string `json:"interface"`
	InterfaceName     string `json:"interfaceName"`
	Active            bool   `json:"active"`
	DirectlyConnected bool   `json:"directlyConnected"`
	Weight            int    `json:"weight"`
	Preference        int    `json:"preference"`
}

type frrRoute struct {
	Protocol  string       `json:"protocol"`
	Selected  bool         `json:"selected"`
	Installed bool         `json:"installed"`
	Metric    int          `json:"metric"`
	Nexthops  []frrNexthop `json:"nexthops"`
}

func parseRouteMap(data []byte, family int) ([]RouteEntry, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	var out []RouteEntry
	for prefix, val := range raw {
		var routes []frrRoute
		trimmed := strings.TrimSpace(string(val))
		if strings.HasPrefix(trimmed, "[") {
			if err := json.Unmarshal(val, &routes); err != nil {
				return nil, fmt.Errorf("route %s: %w", prefix, err)
			}
		} else {
			var single frrRoute
			if err := json.Unmarshal(val, &single); err != nil {
				return nil, fmt.Errorf("route %s: %w", prefix, err)
			}
			routes = []frrRoute{single}
		}
		if len(routes) == 0 {
			continue
		}
		chosen := -1
		for i, r := range routes {
			if r.Selected || r.Installed {
				chosen = i
				break
			}
		}
		if chosen < 0 {
			chosen = 0
		}
		r := routes[chosen]
		proto := strings.ToLower(r.Protocol)
		switch proto {
		case "bgp", "ospf", "ospf6", "isis":
		default:
			continue
		}
		var selected []frrNexthop
		for i := range r.Nexthops {
			if r.Nexthops[i].Active {
				selected = append(selected, r.Nexthops[i])
			}
		}
		if len(selected) == 0 && len(r.Nexthops) > 0 {
			selected = append(selected, r.Nexthops[0])
		}
		norm := prefix
		if _, network, err := net.ParseCIDR(prefix); err == nil {
			norm = network.String()
		}
		entry := RouteEntry{Prefix: norm, Protocol: proto, Metric: r.Metric}
		for _, nh := range selected {
			iface := nh.Interface
			if iface == "" {
				iface = nh.InterfaceName
			}
			if iface == "" {
				continue
			}
			path := RoutePath{NextHop: nh.IP, Interface: iface, Weight: nh.Weight, Preference: nh.Preference}
			entry.Paths = append(entry.Paths, path)
		}
		if len(entry.Paths) == 0 {
			continue
		}
		entry.NextHop = entry.Paths[0].NextHop
		entry.Interface = entry.Paths[0].Interface
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix < out[j].Prefix })
	return out, nil
}

// ParseFRRRoutes parses `show ip route json` and `show ipv6 route json` output
// into selected dynamic routes (BGP/OSPF/ISIS).
func ParseFRRRoutes(ipv4, ipv6 []byte) ([]RouteEntry, error) {
	v4, err := parseRouteMap(ipv4, 4)
	if err != nil {
		return nil, fmt.Errorf("parse ipv4 routes: %w", err)
	}
	v6, err := parseRouteMap(ipv6, 6)
	if err != nil {
		return nil, fmt.Errorf("parse ipv6 routes: %w", err)
	}
	out := append(v4, v6...)
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix < out[j].Prefix })
	return out, nil
}

// RouteTable tracks the currently synchronized dynamic routes.
type RouteTable struct {
	entries map[string]RouteEntry
}

func NewRouteTable() *RouteTable {
	return &RouteTable{entries: map[string]RouteEntry{}}
}

// Update replaces the table contents and returns newly learned, withdrawn and
// changed routes.
func (t *RouteTable) Update(routes []RouteEntry) (learned, withdrawn, changed []RouteEntry) {
	if t.entries == nil {
		t.entries = map[string]RouteEntry{}
	}
	next := map[string]RouteEntry{}
	for _, r := range routes {
		// A next hop without an interface is resolved by the data plane.
		if r.Prefix == "" || !r.forwards() {
			continue
		}
		key := r.Key()
		next[key] = r
		if old, ok := t.entries[key]; !ok {
			learned = append(learned, r)
		} else if !reflect.DeepEqual(old, r) {
			changed = append(changed, r)
		}
	}
	for key, old := range t.entries {
		if _, ok := next[key]; !ok {
			withdrawn = append(withdrawn, old)
		}
	}
	sort.Slice(learned, func(i, j int) bool { return routeLess(learned[i], learned[j]) })
	sort.Slice(withdrawn, func(i, j int) bool { return routeLess(withdrawn[i], withdrawn[j]) })
	sort.Slice(changed, func(i, j int) bool { return routeLess(changed[i], changed[j]) })
	t.entries = next
	return learned, withdrawn, changed
}

// Entries returns routes sorted by table and prefix.
func (t *RouteTable) Entries() []RouteEntry {
	out := make([]RouteEntry, 0, len(t.entries))
	for _, r := range t.entries {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return routeLess(out[i], out[j]) })
	return out
}

// Lookup returns the route for prefix in the main table.
func (t *RouteTable) Lookup(prefix string) (RouteEntry, bool) {
	r, ok := t.entries[RouteEntry{Prefix: prefix}.Key()]
	return r, ok
}

// Protocols returns counts by protocol.
func (t *RouteTable) Protocols() map[string]int {
	out := map[string]int{}
	for _, r := range t.entries {
		out[r.Protocol]++
	}
	return out
}
