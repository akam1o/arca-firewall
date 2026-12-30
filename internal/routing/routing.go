// Package routing renders FRR configuration and parses/synchronizes routes
// learned by FRR (BGP/OSPF) into the firewall data plane.
package routing

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// RouteEntry is one selected dynamic route learned from FRR.
type RouteEntry struct {
	Prefix    string `json:"prefix"`
	Protocol  string `json:"protocol"`
	NextHop   string `json:"next_hop,omitempty"`
	Interface string `json:"interface,omitempty"`
	Zone      string `json:"zone,omitempty"`
	Metric    int    `json:"metric,omitempty"`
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
			if oi.BFD {
				fmt.Fprintf(&b, " ip ospf bfd\n")
			}
			b.WriteString("!\n")
		}
	}
	return b.String()
}

type frrNexthop struct {
	IP                string `json:"ip"`
	Interface         string `json:"interface"`
	Active            bool   `json:"active"`
	DirectlyConnected bool   `json:"directlyConnected"`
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
		var nh *frrNexthop
		for i := range r.Nexthops {
			if r.Nexthops[i].Active {
				nh = &r.Nexthops[i]
				break
			}
		}
		if nh == nil && len(r.Nexthops) > 0 {
			nh = &r.Nexthops[0]
		}
		norm := prefix
		if _, network, err := net.ParseCIDR(prefix); err == nil {
			norm = network.String()
		}
		entry := RouteEntry{Prefix: norm, Protocol: proto, Metric: r.Metric}
		if nh != nil {
			entry.NextHop = nh.IP
			entry.Interface = nh.Interface
		}
		if entry.Interface == "" {
			continue
		}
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
		if r.Prefix == "" || r.Interface == "" {
			continue
		}
		next[r.Prefix] = r
		if old, ok := t.entries[r.Prefix]; !ok {
			learned = append(learned, r)
		} else if old != r {
			changed = append(changed, r)
		}
	}
	for prefix, old := range t.entries {
		if _, ok := next[prefix]; !ok {
			withdrawn = append(withdrawn, old)
		}
	}
	sort.Slice(learned, func(i, j int) bool { return learned[i].Prefix < learned[j].Prefix })
	sort.Slice(withdrawn, func(i, j int) bool { return withdrawn[i].Prefix < withdrawn[j].Prefix })
	sort.Slice(changed, func(i, j int) bool { return changed[i].Prefix < changed[j].Prefix })
	t.entries = next
	return learned, withdrawn, changed
}

// Entries returns routes sorted by prefix.
func (t *RouteTable) Entries() []RouteEntry {
	out := make([]RouteEntry, 0, len(t.entries))
	for _, r := range t.entries {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix < out[j].Prefix })
	return out
}

func (t *RouteTable) Lookup(prefix string) (RouteEntry, bool) {
	r, ok := t.entries[prefix]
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
