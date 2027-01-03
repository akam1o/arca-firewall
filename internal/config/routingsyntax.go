package config

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// StaticRoute is one static route entry. NextHops holds all ECMP next hops;
// NextHop mirrors the first entry for compatibility. NextTable names the
// routing table that looks the destination up again instead of a next hop.
type StaticRoute struct {
	Prefix    string   `json:"prefix"`
	NextHop   string   `json:"next_hop,omitempty"`
	NextHops  []string `json:"next_hops,omitempty"`
	NextTable string   `json:"next_table,omitempty"`
	Distance  int      `json:"distance,omitempty"`
	BFD       bool     `json:"bfd,omitempty"`
}

// EffectiveNextHops returns all configured next hops for a static route.
func (r StaticRoute) EffectiveNextHops() []string {
	if len(r.NextHops) > 0 {
		return append([]string(nil), r.NextHops...)
	}
	if r.NextHop != "" {
		return []string{r.NextHop}
	}
	return nil
}

// BGPGroup holds a BGP peer group's type and import/export policy names.
type BGPGroup struct {
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`
	Import string `json:"import,omitempty"`
	Export string `json:"export,omitempty"`
}

// PrefixList is a named list of IPv4/IPv6 prefixes.
type PrefixList struct {
	Prefixes []string `json:"prefixes,omitempty"`
}

// PolicyStatement is a named routing policy with ordered terms.
type PolicyStatement struct {
	Terms []PolicyTerm `json:"terms,omitempty"`
}

// PolicyTerm matches routes and applies actions in a policy statement.
type PolicyTerm struct {
	Name string        `json:"name"`
	From PolicyMatch   `json:"from,omitempty"`
	Then PolicyActions `json:"then,omitempty"`
}

// PolicyMatch holds policy match conditions.
type PolicyMatch struct {
	PrefixLists     []string `json:"prefix_lists,omitempty"`
	Protocol        string   `json:"protocol,omitempty"`
	Neighbor        string   `json:"neighbor,omitempty"`
	ValidationState string   `json:"validation_state,omitempty"`
	ASPath          string   `json:"as_path,omitempty"`
}

// PolicyActions holds policy actions. Accept nil defaults to permit.
type PolicyActions struct {
	Accept          *bool  `json:"accept,omitempty"`
	LocalPreference uint32 `json:"local_preference,omitempty"`
	Community       string `json:"community,omitempty"`
}

// RoutingInstance describes a routing-instances VRF entry.
type RoutingInstance struct {
	Name               string   `json:"name"`
	InstanceType       string   `json:"instance_type,omitempty"`
	RouteDistinguisher string   `json:"route_distinguisher,omitempty"`
	VRFTarget          string   `json:"vrf_target,omitempty"`
	VRFTargetImport    []string `json:"vrf_target_import,omitempty"`
	VRFTargetExport    []string `json:"vrf_target_export,omitempty"`
	VRFImport          []string `json:"vrf_import,omitempty"`
	VRFExport          []string `json:"vrf_export,omitempty"`
	Interfaces         []string `json:"interfaces,omitempty"`
	Table              int      `json:"table,omitempty"`
	// StaticRoutes are installed in the instance's own routing table.
	StaticRoutes []StaticRoute `json:"static_routes,omitempty"`
}

var routingProtocols = []string{"bgp", "ospf", "ospf3", "static", "connected", "direct", "kernel", "rip"}

func (c *Config) setRoutingOptions(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set routing-options autonomous-system <asn> | router-id <ipv4> | static route <prefix> next-hop <ip> | next-table <table> [distance <n>] [bfd]")
	}
	r := c.ensureRouting()
	switch args[0] {
	case "autonomous-system":
		if len(args) != 2 {
			return fmt.Errorf("usage: set routing-options autonomous-system <asn>")
		}
		n, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("autonomous-system must be 1..4294967295")
		}
		if r.BGP == nil {
			r.BGP = &BGPConfig{}
		}
		r.BGP.LocalAS = uint32(n)
		return nil
	case "router-id":
		if len(args) != 2 {
			return fmt.Errorf("usage: set routing-options router-id <ipv4>")
		}
		if err := validateIPv4ID("routing-options router-id", args[1]); err != nil {
			return err
		}
		r.RouterID = args[1]
		if r.BGP != nil {
			r.BGP.RouterID = args[1]
		}
		if r.OSPF != nil {
			r.OSPF.RouterID = args[1]
		}
		return nil
	case "static":
		return setStaticRoute(&r.StaticRoutes, args[1:], "set routing-options static route <prefix> next-hop <ip> | next-table <table> [distance <n>] [bfd]")
	case "wan-link":
		return c.setWANLink(args[1:])
	case "policy-based-route":
		return c.setPolicyBasedRoute(args[1:])
	default:
		return fmt.Errorf("unknown routing-options keyword %q", args[0])
	}
}

// setStaticRoute adds a route to routes or extends the one with the same
// prefix. routes is the main routing table's list or a routing instance's.
func setStaticRoute(routes *[]StaticRoute, args []string, usage string) error {
	if len(args) < 4 || args[0] != "route" {
		return fmt.Errorf("usage: %s", usage)
	}
	prefix := normalizeCIDR(args[1])
	if _, _, err := net.ParseCIDR(prefix); err != nil {
		return fmt.Errorf("invalid static route prefix %q", args[1])
	}
	idx := -1
	for i := range *routes {
		if (*routes)[i].Prefix == prefix {
			idx = i
			break
		}
	}
	route := StaticRoute{Prefix: prefix}
	if idx >= 0 {
		route = (*routes)[idx]
	}
	var nextHops []string
	nextTable := ""
	distance := 0
	bfd := false
	i := 2
	for i < len(args) {
		switch args[i] {
		case "next-hop":
			if i+1 >= len(args) {
				return fmt.Errorf("missing next-hop value")
			}
			nh := args[i+1]
			if net.ParseIP(nh) == nil {
				return fmt.Errorf("invalid next-hop %q", nh)
			}
			nextHops = append(nextHops, nh)
			i += 2
		case "next-table":
			if i+1 >= len(args) {
				return fmt.Errorf("missing next-table value")
			}
			if _, _, err := parseRoutingTableName(args[i+1]); err != nil {
				return err
			}
			nextTable = args[i+1]
			i += 2
		case "distance":
			if i+1 >= len(args) {
				return fmt.Errorf("missing distance value")
			}
			n, err := parseIntRange(args[i+1], 1, 255, "distance")
			if err != nil {
				return err
			}
			distance = n
			i += 2
		case "bfd":
			bfd = true
			i++
		default:
			return fmt.Errorf("unknown static route keyword %q", args[i])
		}
	}
	if len(nextHops) == 0 && nextTable == "" {
		return fmt.Errorf("static route requires next-hop or next-table")
	}
	// Add next hops, de-duplicating while preserving order.
	existing := route.EffectiveNextHops()
	for _, nh := range nextHops {
		found := false
		for _, old := range existing {
			if old == nh {
				found = true
				break
			}
		}
		if !found {
			existing = append(existing, nh)
		}
	}
	route.NextHops = existing
	route.NextHop = ""
	if len(existing) > 0 {
		route.NextHop = existing[0]
	}
	if nextTable != "" {
		route.NextTable = nextTable
	}
	if distance != 0 {
		route.Distance = distance
	}
	if bfd {
		route.BFD = true
	}
	if idx >= 0 {
		(*routes)[idx] = route
		return nil
	}
	*routes = append(*routes, route)
	return nil
}

// parseRoutingTableName splits a Junos routing table name: "inet.0" and
// "inet6.0" are the main tables, "<instance>.inet.0" and "<instance>.inet6.0"
// the tables of a routing instance.
func parseRoutingTableName(name string) (instance string, v6 bool, err error) {
	rest := name
	switch {
	case strings.HasSuffix(rest, "inet6.0"):
		v6 = true
		rest = strings.TrimSuffix(rest, "inet6.0")
	case strings.HasSuffix(rest, "inet.0"):
		rest = strings.TrimSuffix(rest, "inet.0")
	default:
		return "", false, fmt.Errorf("invalid routing table %q (want inet.0, inet6.0, <instance>.inet.0 or <instance>.inet6.0)", name)
	}
	if rest == "" {
		return "", v6, nil
	}
	instance = strings.TrimSuffix(rest, ".")
	if instance == rest || !identRe.MatchString(instance) {
		return "", false, fmt.Errorf("invalid routing table %q (want inet.0, inet6.0, <instance>.inet.0 or <instance>.inet6.0)", name)
	}
	return instance, v6, nil
}

// RoutingTableID returns the VPP FIB table a Junos routing table name stands
// for: 0 for the main tables, the table of the named routing instance or VRF
// otherwise.
func (c Config) RoutingTableID(name string) (table int, v6 bool, err error) {
	instance, v6, err := parseRoutingTableName(name)
	if err != nil {
		return 0, false, err
	}
	if instance == "" {
		return 0, v6, nil
	}
	vrf, ok := c.VRFs[instance]
	if !ok {
		return 0, false, fmt.Errorf("routing table %q: undefined routing instance %q", name, instance)
	}
	return vrf.Table, v6, nil
}

func (c *Config) setProtocols(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set protocols bgp|ospf|bfd ...")
	}
	switch args[0] {
	case "bgp":
		return c.setProtocolsBGP(args[1:])
	case "ospf", "ospf3":
		return c.setProtocolsOSPF(args[1:])
	case "bfd":
		return c.setProtocolsBFD(args[1:])
	default:
		return fmt.Errorf("unknown protocols target %q", args[0])
	}
}

func (c *Config) setProtocolsBGP(args []string) error {
	r := c.ensureRouting()
	if len(args) == 0 {
		return fmt.Errorf("usage: set protocols bgp group <name> ... | router-id <ipv4> | network <cidr>")
	}
	if r.BGP == nil {
		r.BGP = &BGPConfig{}
	}
	if r.BGP.Groups == nil {
		r.BGP.Groups = map[string]*BGPGroup{}
	}
	switch args[0] {
	case "router-id":
		if len(args) != 2 {
			return fmt.Errorf("usage: set protocols bgp router-id <ipv4>")
		}
		if err := validateIPv4ID("protocols bgp router-id", args[1]); err != nil {
			return err
		}
		r.BGP.RouterID = args[1]
		return nil
	case "network":
		if len(args) != 2 && !(len(args) == 4 && args[2] == "route-map") {
			return fmt.Errorf("usage: set protocols bgp network <cidr> [route-map <name>]")
		}
		if _, _, err := net.ParseCIDR(args[1]); err != nil {
			return fmt.Errorf("invalid BGP network prefix %q", args[1])
		}
		n := BGPNetwork{Prefix: normalizeCIDR(args[1])}
		if len(args) == 4 {
			n.RouteMap = args[3]
		}
		for idx := range r.BGP.Networks {
			if r.BGP.Networks[idx].Prefix == n.Prefix {
				r.BGP.Networks[idx] = n
				return nil
			}
		}
		r.BGP.Networks = append(r.BGP.Networks, n)
		return nil
	case "group":
		if len(args) < 4 {
			return fmt.Errorf("usage: set protocols bgp group <name> <type|neighbor|import|export|network> ...")
		}
		name := args[1]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid BGP group name %q", name)
		}
		g := r.BGP.Groups[name]
		if g == nil {
			g = &BGPGroup{Name: name}
			r.BGP.Groups[name] = g
		}
		switch args[2] {
		case "type":
			if len(args) != 4 || (args[3] != "internal" && args[3] != "external") {
				return fmt.Errorf("BGP group type must be internal or external")
			}
			g.Type = args[3]
			return nil
		case "import":
			if len(args) != 4 {
				return fmt.Errorf("usage: set protocols bgp group <name> import <policy>")
			}
			g.Import = args[3]
			c.syncBGPGroupPolicies(r.BGP, name)
			return nil
		case "export":
			if len(args) != 4 {
				return fmt.Errorf("usage: set protocols bgp group <name> export <policy>")
			}
			g.Export = args[3]
			c.syncBGPGroupPolicies(r.BGP, name)
			return nil
		case "neighbor":
			return c.setProtocolsBGPNeighbor(r.BGP, name, args[3:])
		case "network":
			if len(args) != 4 && !(len(args) == 6 && args[4] == "route-map") {
				return fmt.Errorf("usage: set protocols bgp group <name> network <cidr> [route-map <name>]")
			}
			if _, _, err := net.ParseCIDR(args[3]); err != nil {
				return fmt.Errorf("invalid BGP network prefix %q", args[3])
			}
			n := BGPNetwork{Prefix: normalizeCIDR(args[3])}
			if len(args) == 6 {
				n.RouteMap = args[5]
			}
			for idx := range r.BGP.Networks {
				if r.BGP.Networks[idx].Prefix == n.Prefix {
					r.BGP.Networks[idx] = n
					return nil
				}
			}
			r.BGP.Networks = append(r.BGP.Networks, n)
			return nil
		default:
			return fmt.Errorf("unknown BGP group keyword %q", args[2])
		}
	default:
		return fmt.Errorf("unknown protocols bgp keyword %q", args[0])
	}
}

func (c *Config) syncBGPGroupPolicies(bgp *BGPConfig, groupName string) {
	if bgp == nil || bgp.Groups == nil {
		return
	}
	g := bgp.Groups[groupName]
	if g == nil {
		return
	}
	for i := range bgp.Neighbors {
		if bgp.Neighbors[i].Group != groupName {
			continue
		}
		if g.Import != "" {
			bgp.Neighbors[i].RouteMapIn = g.Import
		}
		if g.Export != "" {
			bgp.Neighbors[i].RouteMapOut = g.Export
		}
	}
}

func (c *Config) setProtocolsBGPNeighbor(bgp *BGPConfig, groupName string, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: set protocols bgp group <name> neighbor <ip> peer-as <asn> [description <text>] [local-address <ip>] [bfd]")
	}
	addr := args[0]
	if net.ParseIP(addr) == nil {
		return fmt.Errorf("invalid BGP neighbor address %q", addr)
	}
	idx := -1
	for i := range bgp.Neighbors {
		if bgp.Neighbors[i].Address == addr {
			idx = i
			break
		}
	}
	nb := BGPNeighbor{Address: addr, Group: groupName}
	if idx >= 0 {
		nb = bgp.Neighbors[idx]
		nb.Group = groupName
	}
	if g := bgp.Groups[groupName]; g != nil {
		if g.Import != "" {
			nb.RouteMapIn = g.Import
		}
		if g.Export != "" {
			nb.RouteMapOut = g.Export
		}
	}
	i := 1
	for i < len(args) {
		switch args[i] {
		case "peer-as", "remote-as":
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %s", args[i])
			}
			asn, err := strconv.ParseUint(args[i+1], 10, 32)
			if err != nil || asn == 0 {
				return fmt.Errorf("%s must be 1..4294967295", args[i])
			}
			nb.RemoteAS = uint32(asn)
			i += 2
		case "description":
			if i+1 >= len(args) {
				return fmt.Errorf("missing description")
			}
			nb.Description = args[i+1]
			i += 2
		case "local-address", "update-source":
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %s", args[i])
			}
			nb.UpdateSource = args[i+1]
			i += 2
		case "bfd":
			nb.BFD = true
			if i+1 < len(args) && args[i+1] == "profile" {
				if i+2 >= len(args) {
					return fmt.Errorf("missing bfd profile")
				}
				i += 3
			} else {
				i++
			}
			if c.Routing != nil && c.Routing.BFD == nil {
				c.Routing.BFD = &BFDConfig{Enabled: true, MinRX: DefaultBFDMinRX, MinTX: DefaultBFDMinTX, Multiplier: DefaultBFDMultiplier}
			}
		case "route-map-in":
			if i+1 >= len(args) {
				return fmt.Errorf("missing route-map-in")
			}
			nb.RouteMapIn = args[i+1]
			i += 2
		case "route-map-out":
			if i+1 >= len(args) {
				return fmt.Errorf("missing route-map-out")
			}
			nb.RouteMapOut = args[i+1]
			i += 2
		default:
			return fmt.Errorf("unknown BGP neighbor keyword %q", args[i])
		}
	}
	if idx >= 0 {
		bgp.Neighbors[idx] = nb
		return nil
	}
	bgp.Neighbors = append(bgp.Neighbors, nb)
	return nil
}

func (c *Config) setProtocolsOSPF(args []string) error {
	r := c.ensureRouting()
	if len(args) == 0 {
		return fmt.Errorf("usage: set protocols ospf router-id <ipv4> | area <area> interface <iface> [passive] [metric <n>] [priority <n>] [bfd]")
	}
	if r.OSPF == nil {
		r.OSPF = &OSPFConfig{}
	}
	switch args[0] {
	case "router-id":
		if len(args) != 2 {
			return fmt.Errorf("usage: set protocols ospf router-id <ipv4>")
		}
		if err := validateIPv4ID("protocols ospf router-id", args[1]); err != nil {
			return err
		}
		r.OSPF.RouterID = args[1]
		return nil
	case "area":
		if len(args) < 4 || args[2] != "interface" {
			return fmt.Errorf("usage: set protocols ospf area <area> interface <iface> [passive] [metric <n>] [priority <n>] [bfd]")
		}
		area := args[1]
		if !validOSPFArea(area) {
			return fmt.Errorf("invalid OSPF area %q", area)
		}
		name := args[3]
		idx := -1
		for i := range r.OSPF.Interfaces {
			if r.OSPF.Interfaces[i].Name == name {
				idx = i
				break
			}
		}
		oi := OSPFInterface{Name: name, Area: area}
		if idx >= 0 {
			oi = r.OSPF.Interfaces[idx]
			oi.Area = area
		}
		i := 4
		for i < len(args) {
			switch args[i] {
			case "passive":
				oi.Passive = true
				i++
			case "bfd":
				oi.BFD = true
				i++
				if c.Routing != nil && c.Routing.BFD == nil {
					c.Routing.BFD = &BFDConfig{Enabled: true, MinRX: DefaultBFDMinRX, MinTX: DefaultBFDMinTX, Multiplier: DefaultBFDMultiplier}
				}
			case "metric", "cost":
				if i+1 >= len(args) {
					return fmt.Errorf("missing value for %s", args[i])
				}
				n, err := parseIntRange(args[i+1], 0, 65535, args[i])
				if err != nil {
					return err
				}
				oi.Cost = n
				i += 2
			case "priority":
				if i+1 >= len(args) {
					return fmt.Errorf("missing priority value")
				}
				n, err := parseIntRange(args[i+1], 0, 255, "priority")
				if err != nil {
					return err
				}
				oi.Priority = n
				i += 2
			default:
				return fmt.Errorf("unknown OSPF interface keyword %q", args[i])
			}
		}
		if idx >= 0 {
			r.OSPF.Interfaces[idx] = oi
		} else {
			r.OSPF.Interfaces = append(r.OSPF.Interfaces, oi)
		}
		return nil
	default:
		return fmt.Errorf("unknown protocols ospf keyword %q", args[0])
	}
}

func (c *Config) setProtocolsBFD(args []string) error {
	r := c.ensureRouting()
	if len(args) >= 4 && args[0] == "profile" {
		name := args[1]
		if name == "" {
			return fmt.Errorf("missing BFD profile name")
		}
		if r.BFD == nil {
			r.BFD = &BFDConfig{Enabled: true, MinRX: DefaultBFDMinRX, MinTX: DefaultBFDMinTX, Multiplier: DefaultBFDMultiplier}
		}
		i := 2
		for i < len(args) {
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %s", args[i])
			}
			switch args[i] {
			case "receive-interval", "min-rx":
				n, err := parseIntRange(args[i+1], 10, 60000, "receive-interval")
				if err != nil {
					return err
				}
				r.BFD.MinRX = n
			case "transmit-interval", "min-tx":
				n, err := parseIntRange(args[i+1], 10, 60000, "transmit-interval")
				if err != nil {
					return err
				}
				r.BFD.MinTX = n
			case "detect-multiplier", "multiplier":
				n, err := parseIntRange(args[i+1], 2, 255, "detect-multiplier")
				if err != nil {
					return err
				}
				r.BFD.Multiplier = n
			default:
				return fmt.Errorf("unknown BFD profile keyword %q", args[i])
			}
			i += 2
		}
		return nil
	}
	if len(args) >= 3 && (args[0] == "enabled" || args[0] == "min-rx" || args[0] == "min-tx" || args[0] == "multiplier") {
		return c.setRouting(append([]string{"bfd"}, args...))
	}
	return fmt.Errorf("usage: set protocols bfd profile <name> <receive-interval|transmit-interval|detect-multiplier> <n>")
}

func (c *Config) setPolicyOptions(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set policy-options prefix-list <name> <prefix> | policy-statement <name> term <term> from|then ...")
	}
	r := c.ensureRouting()
	if r.PrefixLists == nil {
		r.PrefixLists = map[string]*PrefixList{}
	}
	if r.PolicyStatements == nil {
		r.PolicyStatements = map[string]*PolicyStatement{}
	}
	switch args[0] {
	case "prefix-list":
		name := args[1]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid prefix-list name %q", name)
		}
		if len(args) == 2 {
			if r.PrefixLists[name] == nil {
				r.PrefixLists[name] = &PrefixList{}
			}
			return nil
		}
		pl := r.PrefixLists[name]
		if pl == nil {
			pl = &PrefixList{}
			r.PrefixLists[name] = pl
		}
		for _, raw := range args[2:] {
			if _, _, err := net.ParseCIDR(raw); err != nil {
				return fmt.Errorf("invalid prefix %q", raw)
			}
			norm := normalizeCIDR(raw)
			found := false
			for _, p := range pl.Prefixes {
				if p == norm {
					found = true
				}
			}
			if !found {
				pl.Prefixes = append(pl.Prefixes, norm)
				sort.Strings(pl.Prefixes)
			}
		}
		return nil
	case "policy-statement":
		if len(args) < 5 || args[2] != "term" {
			return fmt.Errorf("usage: set policy-options policy-statement <name> term <term> from|then ...")
		}
		name := args[1]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid policy-statement name %q", name)
		}
		ps := r.PolicyStatements[name]
		if ps == nil {
			ps = &PolicyStatement{}
			r.PolicyStatements[name] = ps
		}
		termName := args[3]
		if !identRe.MatchString(termName) {
			return fmt.Errorf("invalid policy term name %q", termName)
		}
		idx := -1
		for i := range ps.Terms {
			if ps.Terms[i].Name == termName {
				idx = i
				break
			}
		}
		if idx < 0 {
			ps.Terms = append(ps.Terms, PolicyTerm{Name: termName})
			idx = len(ps.Terms) - 1
		}
		term := &ps.Terms[idx]
		switch args[4] {
		case "from":
			if len(args) < 7 {
				return fmt.Errorf("usage: set policy-options policy-statement <name> term <term> from <condition> <value>")
			}
			cond := args[5]
			val := strings.Join(args[6:], " ")
			switch cond {
			case "prefix-list":
				if _, ok := r.PrefixLists[val]; !ok {
					return fmt.Errorf("references undefined prefix-list %q", val)
				}
				term.From.PrefixLists = appendUniqueStrings(term.From.PrefixLists, val)
			case "protocol":
				valid := false
				for _, p := range routingProtocols {
					if p == val {
						valid = true
					}
				}
				if !valid {
					return fmt.Errorf("unknown protocol %q", val)
				}
				term.From.Protocol = val
			case "neighbor":
				if net.ParseIP(val) == nil {
					return fmt.Errorf("invalid neighbor %q", val)
				}
				term.From.Neighbor = val
			case "validation-state":
				if val != "valid" && val != "invalid" && val != "unknown" {
					return fmt.Errorf("validation-state must be valid, invalid or unknown")
				}
				term.From.ValidationState = val
			case "as-path":
				term.From.ASPath = val
			default:
				return fmt.Errorf("unsupported match condition %q", cond)
			}
			return nil
		case "then":
			if len(args) < 6 {
				return fmt.Errorf("usage: set policy-options policy-statement <name> term <term> then <action> [value]")
			}
			action := args[5]
			switch action {
			case "accept":
				v := true
				term.Then.Accept = &v
			case "reject":
				v := false
				term.Then.Accept = &v
			case "local-preference":
				if len(args) != 7 {
					return fmt.Errorf("local-preference requires a value")
				}
				n, err := strconv.ParseUint(args[6], 10, 32)
				if err != nil {
					return fmt.Errorf("invalid local-preference %q", args[6])
				}
				term.Then.LocalPreference = uint32(n)
			case "community":
				if len(args) < 7 {
					return fmt.Errorf("community requires a value")
				}
				term.Then.Community = strings.Join(args[6:], " ")
			default:
				return fmt.Errorf("unsupported policy action %q", action)
			}
			return nil
		default:
			return fmt.Errorf("expected from or then after policy term")
		}
	default:
		return fmt.Errorf("unknown policy-options target %q", args[0])
	}
}

func appendUniqueStrings(list []string, v string) []string {
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}

func (c *Config) nextFreeVRFTable() int {
	used := map[int]bool{}
	for _, v := range c.VRFs {
		used[v.Table] = true
	}
	for i := 1; i <= 65535; i++ {
		if !used[i] {
			return i
		}
	}
	return 65535
}

func (c *Config) setRoutingInstances(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: set routing-instances <name> instance-type vrf | route-distinguisher <rd> | vrf-target ... | interface <iface> | routing-options static route <prefix> next-hop <ip> | next-table <table>")
	}
	name := args[0]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid routing-instance name %q", name)
	}
	r := c.ensureRouting()
	if r.RoutingInstances == nil {
		r.RoutingInstances = map[string]*RoutingInstance{}
	}
	inst := r.RoutingInstances[name]
	if inst == nil {
		inst = &RoutingInstance{Name: name}
		r.RoutingInstances[name] = inst
	}
	switch args[1] {
	case "instance-type":
		if args[2] != "vrf" {
			return fmt.Errorf("unsupported routing-instance type %q (want vrf)", args[2])
		}
		inst.InstanceType = args[2]
	case "route-distinguisher":
		if len(args) != 3 || !strings.Contains(args[2], ":") {
			return fmt.Errorf("invalid route-distinguisher %q", strings.Join(args[2:], " "))
		}
		inst.RouteDistinguisher = args[2]
	case "vrf-target":
		if len(args) == 3 {
			inst.VRFTarget = args[2]
		} else if len(args) == 4 && args[2] == "import" {
			inst.VRFTargetImport = appendUniqueStrings(inst.VRFTargetImport, args[3])
		} else if len(args) == 4 && args[2] == "export" {
			inst.VRFTargetExport = appendUniqueStrings(inst.VRFTargetExport, args[3])
		} else {
			return fmt.Errorf("usage: set routing-instances <name> vrf-target [import|export] <target>")
		}
	case "vrf-import":
		inst.VRFImport = appendUniqueStrings(inst.VRFImport, strings.Join(args[2:], " "))
	case "vrf-export":
		inst.VRFExport = appendUniqueStrings(inst.VRFExport, strings.Join(args[2:], " "))
	case "interface":
		if len(args) != 3 {
			return fmt.Errorf("usage: set routing-instances <name> interface <iface>")
		}
		iface := args[2]
		if !ifaceRe.MatchString(iface) {
			return fmt.Errorf("invalid interface name %q", iface)
		}
		inst.Interfaces = appendUniqueStrings(inst.Interfaces, iface)
		if c.InterfaceVRFs == nil {
			c.InterfaceVRFs = map[string]string{}
		}
		c.InterfaceVRFs[iface] = name
	case "table":
		if len(args) != 3 {
			return fmt.Errorf("usage: set routing-instances <name> table <id>")
		}
		table, err := parseIntRange(args[2], 1, 65535, "table")
		if err != nil {
			return err
		}
		inst.Table = table
	case "routing-options":
		if args[2] != "static" {
			return fmt.Errorf("unknown routing-instances routing-options keyword %q (want static)", args[2])
		}
		if err := setStaticRoute(&inst.StaticRoutes, args[3:], "set routing-instances <name> routing-options static route <prefix> next-hop <ip> | next-table <table> [distance <n>] [bfd]"); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown routing-instances keyword %q", args[1])
	}
	c.syncRoutingInstanceVRF(name)
	return nil
}

func (c *Config) syncRoutingInstanceVRF(name string) {
	if c.Routing == nil || c.Routing.RoutingInstances == nil {
		return
	}
	inst := c.Routing.RoutingInstances[name]
	if inst == nil {
		return
	}
	if c.VRFs == nil {
		c.VRFs = map[string]VRFSpec{}
	}
	table := inst.Table
	if existing, ok := c.VRFs[name]; ok && existing.Table > 0 {
		if table == 0 {
			table = existing.Table
		}
	}
	if table == 0 {
		table = c.nextFreeVRFTable()
	}
	inst.Table = table
	c.VRFs[name] = VRFSpec{Table: table}
	if c.InterfaceVRFs == nil {
		c.InterfaceVRFs = map[string]string{}
	}
	for _, iface := range inst.Interfaces {
		c.InterfaceVRFs[iface] = name
	}
}

func (c *Config) normalizeRoutingSyntax() {
	c.normalizeWAN()
	r := c.Routing
	if r == nil {
		return
	}
	if r.RouterID != "" {
		if r.BGP != nil && r.BGP.RouterID == "" {
			r.BGP.RouterID = r.RouterID
		}
		if r.OSPF != nil && r.OSPF.RouterID == "" {
			r.OSPF.RouterID = r.RouterID
		}
	}
	if r.BGP != nil {
		if r.BGP.Groups == nil && len(r.BGP.Groups) == 0 {
			// keep nil
		}
		for name, g := range r.BGP.Groups {
			if g != nil && g.Name == "" {
				g.Name = name
			}
		}
		for i := range r.BGP.Neighbors {
			n := &r.BGP.Neighbors[i]
			if n.Group != "" && r.BGP.Groups != nil {
				if g := r.BGP.Groups[n.Group]; g != nil {
					if g.Import != "" {
						n.RouteMapIn = g.Import
					}
					if g.Export != "" {
						n.RouteMapOut = g.Export
					}
				}
			}
		}
	}
	normalizeStaticRoutes(r.StaticRoutes)
	for _, inst := range r.RoutingInstances {
		if inst != nil {
			normalizeStaticRoutes(inst.StaticRoutes)
		}
	}
	for _, pl := range r.PrefixLists {
		if pl != nil {
			pl.Prefixes = normalizeAndDedupeCIDRs(pl.Prefixes)
		}
	}
	if len(r.RoutingInstances) > 0 {
		names := make([]string, 0, len(r.RoutingInstances))
		for name := range r.RoutingInstances {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			c.syncRoutingInstanceVRF(name)
		}
	}
}

func normalizeStaticRoutes(routes []StaticRoute) {
	for i := range routes {
		route := &routes[i]
		route.Prefix = normalizeCIDR(route.Prefix)
		hops := route.EffectiveNextHops()
		for j := range hops {
			if ip := net.ParseIP(hops[j]); ip != nil {
				hops[j] = ip.String()
			}
		}
		route.NextHops = hops
		if len(hops) > 0 {
			route.NextHop = hops[0]
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Prefix != routes[j].Prefix {
			return routes[i].Prefix < routes[j].Prefix
		}
		return routes[i].NextHop < routes[j].NextHop
	})
}

// validateStaticRoutes checks the static routes of one routing table. scope
// prefixes the error text and table is the FIB table the routes are in.
func (c Config) validateStaticRoutes(scope string, table int, routes []StaticRoute) error {
	seenStatic := map[string]bool{}
	for i, route := range routes {
		where := fmt.Sprintf("%sstatic route %q (index %d)", scope, route.Prefix, i)
		_, netw, err := net.ParseCIDR(route.Prefix)
		if err != nil {
			return fmt.Errorf("%s: invalid prefix", where)
		}
		prefixV6 := netw.IP.To4() == nil
		if route.Distance < 0 || route.Distance > 255 {
			return fmt.Errorf("%s: distance must be 1..255", where)
		}
		hops := route.EffectiveNextHops()
		if route.NextTable != "" {
			if len(hops) > 0 {
				return fmt.Errorf("%s: next-hop and next-table cannot both be set", where)
			}
			if route.BFD {
				return fmt.Errorf("%s: bfd requires next-hop", where)
			}
			target, tableV6, err := c.RoutingTableID(route.NextTable)
			if err != nil {
				return fmt.Errorf("%s: %v", where, err)
			}
			if tableV6 != prefixV6 {
				return fmt.Errorf("%s: next-table %s family does not match prefix", where, route.NextTable)
			}
			if target == table {
				return fmt.Errorf("%s: next-table %s is the table the route is in", where, route.NextTable)
			}
			continue
		}
		if len(hops) == 0 {
			return fmt.Errorf("%s: next-hop or next-table is required", where)
		}
		for _, nh := range hops {
			ip := net.ParseIP(nh)
			if ip == nil {
				return fmt.Errorf("%s: invalid next-hop %q", where, nh)
			}
			if (ip.To4() == nil) != prefixV6 {
				return fmt.Errorf("%s: next-hop family does not match prefix", where)
			}
			key := route.Prefix + "|" + ip.String()
			if seenStatic[key] {
				return fmt.Errorf("%s: duplicate next-hop %s", where, nh)
			}
			seenStatic[key] = true
		}
	}
	return nil
}

func (c Config) validateRoutingSyntax() error {
	if err := c.validateWAN(); err != nil {
		return err
	}
	r := c.Routing
	if r == nil {
		return nil
	}
	if err := validateIPv4ID("routing-options router-id", r.RouterID); err != nil {
		return err
	}
	if err := c.validateStaticRoutes("", 0, r.StaticRoutes); err != nil {
		return err
	}
	for name, pl := range r.PrefixLists {
		if !identRe.MatchString(name) {
			return fmt.Errorf("prefix-list %q: invalid name", name)
		}
		if pl == nil || len(pl.Prefixes) == 0 {
			return fmt.Errorf("prefix-list %q: at least one prefix is required", name)
		}
		for _, prefix := range pl.Prefixes {
			if _, _, err := net.ParseCIDR(prefix); err != nil {
				return fmt.Errorf("prefix-list %q: invalid prefix %q", name, prefix)
			}
		}
	}
	for name, ps := range r.PolicyStatements {
		if !identRe.MatchString(name) {
			return fmt.Errorf("policy-statement %q: invalid name", name)
		}
		if ps == nil || len(ps.Terms) == 0 {
			return fmt.Errorf("policy-statement %q: at least one term is required", name)
		}
		seenTerms := map[string]bool{}
		for _, term := range ps.Terms {
			if !identRe.MatchString(term.Name) {
				return fmt.Errorf("policy-statement %q: invalid term name %q", name, term.Name)
			}
			if seenTerms[term.Name] {
				return fmt.Errorf("policy-statement %q: duplicate term %q", name, term.Name)
			}
			seenTerms[term.Name] = true
			for _, pl := range term.From.PrefixLists {
				if _, ok := r.PrefixLists[pl]; !ok {
					return fmt.Errorf("policy-statement %q term %q: references undefined prefix-list %q", name, term.Name, pl)
				}
			}
			if term.From.Neighbor != "" && net.ParseIP(term.From.Neighbor) == nil {
				return fmt.Errorf("policy-statement %q term %q: invalid neighbor %q", name, term.Name, term.From.Neighbor)
			}
			if term.From.ValidationState != "" && term.From.ValidationState != "valid" && term.From.ValidationState != "invalid" && term.From.ValidationState != "unknown" {
				return fmt.Errorf("policy-statement %q term %q: invalid validation-state %q", name, term.Name, term.From.ValidationState)
			}
		}
	}
	if r.BGP != nil {
		for name, g := range r.BGP.Groups {
			if g == nil {
				continue
			}
			if g.Name == "" {
				g.Name = name
			}
			if g.Type != "" && g.Type != "internal" && g.Type != "external" {
				return fmt.Errorf("bgp group %q: type must be internal or external", name)
			}
			if g.Import != "" {
				if _, ok := r.PolicyStatements[g.Import]; !ok {
					return fmt.Errorf("bgp group %q: import references unknown policy-statement %q", name, g.Import)
				}
			}
			if g.Export != "" {
				if _, ok := r.PolicyStatements[g.Export]; !ok {
					return fmt.Errorf("bgp group %q: export references unknown policy-statement %q", name, g.Export)
				}
			}
		}
	}
	for name, inst := range r.RoutingInstances {
		if inst == nil {
			return fmt.Errorf("routing-instance %q is nil", name)
		}
		if !identRe.MatchString(name) {
			return fmt.Errorf("routing-instance %q: invalid name", name)
		}
		if inst.InstanceType != "" && inst.InstanceType != "vrf" {
			return fmt.Errorf("routing-instance %q: unsupported type %q", name, inst.InstanceType)
		}
		if inst.Table < 1 || inst.Table > 65535 {
			return fmt.Errorf("routing-instance %q: table must be 1..65535", name)
		}
		for _, policy := range inst.VRFImport {
			if _, ok := r.PolicyStatements[policy]; !ok {
				return fmt.Errorf("routing-instance %q: vrf-import references unknown policy-statement %q", name, policy)
			}
		}
		for _, policy := range inst.VRFExport {
			if _, ok := r.PolicyStatements[policy]; !ok {
				return fmt.Errorf("routing-instance %q: vrf-export references unknown policy-statement %q", name, policy)
			}
		}
		if err := c.validateStaticRoutes(fmt.Sprintf("routing-instance %q: ", name), inst.Table, inst.StaticRoutes); err != nil {
			return err
		}
	}
	return c.validateNextTableLoops()
}

// validateNextTableLoops rejects next-table routes for one prefix that lead
// back to the table they start in. A loop through routes of different prefix
// lengths is not detected here.
func (c Config) validateNextTableLoops() error {
	type key struct {
		table  int
		prefix string
	}
	next := map[key]int{}
	add := func(table int, routes []StaticRoute) {
		for _, route := range routes {
			if route.NextTable == "" {
				continue
			}
			if target, _, err := c.RoutingTableID(route.NextTable); err == nil {
				next[key{table, route.Prefix}] = target
			}
		}
	}
	add(0, c.Routing.StaticRoutes)
	for _, inst := range c.Routing.RoutingInstances {
		if inst != nil {
			add(inst.Table, inst.StaticRoutes)
		}
	}
	for start := range next {
		table := start.table
		for range next {
			target, ok := next[key{table, start.prefix}]
			if !ok {
				break
			}
			if target == start.table {
				return fmt.Errorf("static route %q: next-table loops back to %s", start.prefix, c.RoutingTableName(start.table, strings.Contains(start.prefix, ":")))
			}
			table = target
		}
	}
	return nil
}

func (c *Config) deleteRoutingOptions(args []string) error {
	if c.Routing == nil || len(args) == 0 {
		return nil
	}
	r := c.Routing
	switch args[0] {
	case "autonomous-system":
		if r.BGP != nil {
			r.BGP.LocalAS = 0
		}
	case "router-id":
		r.RouterID = ""
		if r.BGP != nil {
			r.BGP.RouterID = ""
		}
		if r.OSPF != nil {
			r.OSPF.RouterID = ""
		}
	case "static":
		if err := deleteStaticRoute(&r.StaticRoutes, args[1:], "delete routing-options static route <prefix> [next-hop <ip> | next-table]"); err != nil {
			return err
		}
	case "wan-link":
		return c.deleteWANLink(args[1:])
	case "policy-based-route":
		return c.deletePolicyBasedRoute(args[1:])
	default:
		return fmt.Errorf("unknown routing-options delete keyword %q", args[0])
	}
	if r.empty() {
		c.Routing = nil
	}
	return nil
}

func (c *Config) deleteProtocols(args []string) error {
	if c.Routing == nil || len(args) == 0 {
		return nil
	}
	r := c.Routing
	switch args[0] {
	case "bgp":
		if r.BGP == nil {
			return nil
		}
		if len(args) == 1 {
			r.BGP = nil
			break
		}
		switch args[1] {
		case "group":
			if len(args) < 3 {
				return fmt.Errorf("usage: delete protocols bgp group <name> ...")
			}
			gname := args[2]
			if len(args) == 3 {
				delete(r.BGP.Groups, gname)
				var keep []BGPNeighbor
				for _, n := range r.BGP.Neighbors {
					if n.Group != gname {
						keep = append(keep, n)
					}
				}
				r.BGP.Neighbors = keep
				return nil
			}
			if len(args) == 5 && args[3] == "neighbor" {
				var keep []BGPNeighbor
				for _, n := range r.BGP.Neighbors {
					if !(n.Group == gname && n.Address == args[4]) {
						keep = append(keep, n)
					}
				}
				r.BGP.Neighbors = keep
				return nil
			}
			return fmt.Errorf("usage: delete protocols bgp group <name> [neighbor <ip>]")
		case "neighbor":
			if len(args) != 3 {
				return fmt.Errorf("usage: delete protocols bgp neighbor <ip>")
			}
			var keep []BGPNeighbor
			for _, n := range r.BGP.Neighbors {
				if n.Address != args[2] {
					keep = append(keep, n)
				}
			}
			r.BGP.Neighbors = keep
		case "network":
			if len(args) != 3 {
				return fmt.Errorf("usage: delete protocols bgp network <cidr>")
			}
			var keep []BGPNetwork
			for _, n := range r.BGP.Networks {
				if n.Prefix != normalizeCIDR(args[2]) {
					keep = append(keep, n)
				}
			}
			r.BGP.Networks = keep
		default:
			return fmt.Errorf("unknown protocols bgp delete keyword %q", args[1])
		}
	case "ospf", "ospf3":
		if r.OSPF == nil {
			return nil
		}
		if len(args) == 1 {
			r.OSPF = nil
			break
		}
		if len(args) >= 5 && args[1] == "area" && args[3] == "interface" {
			iface := args[4]
			var keep []OSPFInterface
			for _, oi := range r.OSPF.Interfaces {
				if oi.Name != iface {
					keep = append(keep, oi)
				}
			}
			r.OSPF.Interfaces = keep
			return nil
		}
		if len(args) == 2 && args[1] == "router-id" {
			r.OSPF.RouterID = ""
			return nil
		}
		return fmt.Errorf("usage: delete protocols ospf [router-id | area <area> interface <iface>]")
	case "bfd":
		r.BFD = nil
	default:
		return fmt.Errorf("unknown protocols delete keyword %q", args[0])
	}
	if r.empty() {
		c.Routing = nil
	}
	return nil
}

func (c *Config) deletePolicyOptions(args []string) error {
	if c.Routing == nil || len(args) < 2 {
		return nil
	}
	r := c.Routing
	switch args[0] {
	case "prefix-list":
		name := args[1]
		if len(args) == 2 {
			delete(r.PrefixLists, name)
			return nil
		}
		if pl := r.PrefixLists[name]; pl != nil {
			remove := map[string]bool{}
			for _, p := range args[2:] {
				remove[normalizeCIDR(p)] = true
			}
			var keep []string
			for _, p := range pl.Prefixes {
				if !remove[p] {
					keep = append(keep, p)
				}
			}
			if len(keep) == 0 {
				delete(r.PrefixLists, name)
			} else {
				pl.Prefixes = keep
			}
		}
	case "policy-statement":
		name := args[1]
		if len(args) == 2 {
			delete(r.PolicyStatements, name)
			return nil
		}
		if len(args) >= 4 && args[2] == "term" {
			ps := r.PolicyStatements[name]
			if ps == nil {
				return nil
			}
			termName := args[3]
			if len(args) == 4 {
				var keep []PolicyTerm
				for _, t := range ps.Terms {
					if t.Name != termName {
						keep = append(keep, t)
					}
				}
				if len(keep) == 0 {
					delete(r.PolicyStatements, name)
				} else {
					ps.Terms = keep
				}
				return nil
			}
			for i := range ps.Terms {
				if ps.Terms[i].Name != termName {
					continue
				}
				term := &ps.Terms[i]
				if len(args) >= 6 && args[4] == "from" {
					switch args[5] {
					case "prefix-list":
						if len(args) == 7 {
							var keep []string
							for _, pl := range term.From.PrefixLists {
								if pl != args[6] {
									keep = append(keep, pl)
								}
							}
							term.From.PrefixLists = keep
						} else {
							term.From.PrefixLists = nil
						}
					case "protocol":
						term.From.Protocol = ""
					case "neighbor":
						term.From.Neighbor = ""
					case "validation-state":
						term.From.ValidationState = ""
					case "as-path":
						term.From.ASPath = ""
					}
				} else if len(args) >= 6 && args[4] == "then" {
					switch args[5] {
					case "accept", "reject":
						term.Then.Accept = nil
					case "local-preference":
						term.Then.LocalPreference = 0
					case "community":
						term.Then.Community = ""
					}
				}
			}
		}
	default:
		return fmt.Errorf("unknown policy-options delete keyword %q", args[0])
	}
	if r.empty() {
		c.Routing = nil
	}
	return nil
}

// deleteStaticRoute removes a route from routes, or one of its next hops or its
// next-table. A route left without either is removed.
func deleteStaticRoute(routes *[]StaticRoute, args []string, usage string) error {
	if len(args) < 2 || args[0] != "route" {
		return fmt.Errorf("usage: %s", usage)
	}
	prefix := normalizeCIDR(args[1])
	rest := args[2:]
	nextHop := len(rest) == 2 && rest[0] == "next-hop"
	nextTable := (len(rest) == 1 || len(rest) == 2) && rest[0] == "next-table"
	if len(rest) != 0 && !nextHop && !nextTable {
		return fmt.Errorf("usage: %s", usage)
	}
	var keep []StaticRoute
	for _, route := range *routes {
		if normalizeCIDR(route.Prefix) != prefix {
			keep = append(keep, route)
			continue
		}
		if len(rest) == 0 {
			continue
		}
		if nextHop {
			var hops []string
			for _, nh := range route.EffectiveNextHops() {
				if nh != rest[1] {
					hops = append(hops, nh)
				}
			}
			route.NextHops = hops
			route.NextHop = ""
			if len(hops) > 0 {
				route.NextHop = hops[0]
			}
		}
		if nextTable && (len(rest) == 1 || rest[1] == route.NextTable) {
			route.NextTable = ""
		}
		if len(route.EffectiveNextHops()) > 0 || route.NextTable != "" {
			keep = append(keep, route)
		}
	}
	*routes = keep
	return nil
}

func (c *Config) deleteRoutingInstances(args []string) error {
	if c.Routing == nil || len(args) == 0 {
		return nil
	}
	r := c.Routing
	name := args[0]
	inst := r.RoutingInstances[name]
	if len(args) == 1 {
		if inst != nil {
			for _, iface := range inst.Interfaces {
				if c.InterfaceVRFs[iface] == name {
					delete(c.InterfaceVRFs, iface)
				}
			}
		}
		delete(r.RoutingInstances, name)
		delete(c.VRFs, name)
		if r.empty() {
			c.Routing = nil
		}
		return nil
	}
	if inst == nil {
		return nil
	}
	switch args[1] {
	case "interface":
		if len(args) != 3 {
			return fmt.Errorf("usage: delete routing-instances <name> interface <iface>")
		}
		var keep []string
		for _, iface := range inst.Interfaces {
			if iface != args[2] {
				keep = append(keep, iface)
			}
		}
		inst.Interfaces = keep
		if c.InterfaceVRFs[args[2]] == name {
			delete(c.InterfaceVRFs, args[2])
		}
	case "routing-options":
		if len(args) == 2 || (len(args) == 3 && args[2] == "static") {
			inst.StaticRoutes = nil
			return nil
		}
		if args[2] != "static" {
			return fmt.Errorf("unknown routing-instances routing-options delete keyword %q (want static)", args[2])
		}
		return deleteStaticRoute(&inst.StaticRoutes, args[3:], "delete routing-instances <name> routing-options static route <prefix> [next-hop <ip> | next-table]")
	default:
		return fmt.Errorf("unknown routing-instances delete keyword %q", args[1])
	}
	return nil
}

func (c Config) RenderRoutingSharedSet() string {
	r := c.Routing
	if r == nil {
		return ""
	}
	var b strings.Builder
	if r.RouterID != "" {
		fmt.Fprintf(&b, "set routing-options router-id %s\n", r.RouterID)
	}
	if r.BGP != nil && r.BGP.LocalAS != 0 {
		fmt.Fprintf(&b, "set routing-options autonomous-system %d\n", r.BGP.LocalAS)
	}
	renderStaticRoutesSet(&b, "set routing-options", r.StaticRoutes)
	b.WriteString(c.RenderWANSet())
	if r.BGP != nil {
		if r.BGP.RouterID != "" && r.BGP.RouterID != r.RouterID {
			fmt.Fprintf(&b, "set protocols bgp router-id %s\n", r.BGP.RouterID)
		}
		groups := make([]string, 0, len(r.BGP.Groups))
		for name := range r.BGP.Groups {
			groups = append(groups, name)
		}
		sort.Strings(groups)
		for _, name := range groups {
			g := r.BGP.Groups[name]
			if g == nil {
				continue
			}
			if g.Type != "" {
				fmt.Fprintf(&b, "set protocols bgp group %s type %s\n", name, g.Type)
			}
			if g.Import != "" {
				fmt.Fprintf(&b, "set protocols bgp group %s import %s\n", name, g.Import)
			}
			if g.Export != "" {
				fmt.Fprintf(&b, "set protocols bgp group %s export %s\n", name, g.Export)
			}
		}
		neighbors := append([]BGPNeighbor(nil), r.BGP.Neighbors...)
		sort.Slice(neighbors, func(i, j int) bool { return neighbors[i].Address < neighbors[j].Address })
		for _, n := range neighbors {
			if n.Group != "" {
				fmt.Fprintf(&b, "set protocols bgp group %s neighbor %s peer-as %d", n.Group, n.Address, n.RemoteAS)
				if n.Description != "" {
					fmt.Fprintf(&b, " description %s", n.Description)
				}
				if n.UpdateSource != "" {
					fmt.Fprintf(&b, " local-address %s", n.UpdateSource)
				}
				if n.BFD {
					b.WriteString(" bfd")
				}
				b.WriteString("\n")
			}
		}
		for _, n := range r.BGP.Networks {
			fmt.Fprintf(&b, "set protocols bgp network %s", n.Prefix)
			if n.RouteMap != "" {
				fmt.Fprintf(&b, " route-map %s", n.RouteMap)
			}
			b.WriteString("\n")
		}
	}
	if r.OSPF != nil {
		if r.OSPF.RouterID != "" && r.OSPF.RouterID != r.RouterID {
			fmt.Fprintf(&b, "set protocols ospf router-id %s\n", r.OSPF.RouterID)
		}
		ifaces := append([]OSPFInterface(nil), r.OSPF.Interfaces...)
		sort.Slice(ifaces, func(i, j int) bool { return ifaces[i].Name < ifaces[j].Name })
		for _, oi := range ifaces {
			fmt.Fprintf(&b, "set protocols ospf area %s interface %s", oi.Area, oi.Name)
			if oi.Passive {
				b.WriteString(" passive")
			}
			if oi.Cost != 0 {
				fmt.Fprintf(&b, " metric %d", oi.Cost)
			}
			if oi.Priority != 0 {
				fmt.Fprintf(&b, " priority %d", oi.Priority)
			}
			if oi.BFD {
				b.WriteString(" bfd")
			}
			b.WriteString("\n")
		}
	}
	if r.BFD != nil {
		fmt.Fprintf(&b, "set protocols bfd profile arca receive-interval %d transmit-interval %d detect-multiplier %d\n", r.BFD.MinRX, r.BFD.MinTX, r.BFD.Multiplier)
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
			prefixes := append([]string(nil), pl.Prefixes...)
			sort.Strings(prefixes)
			for _, prefix := range prefixes {
				fmt.Fprintf(&b, "set policy-options prefix-list %s %s\n", name, prefix)
			}
		}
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
			for _, term := range ps.Terms {
				base := fmt.Sprintf("set policy-options policy-statement %s term %s", name, term.Name)
				for _, pl := range term.From.PrefixLists {
					fmt.Fprintf(&b, "%s from prefix-list %s\n", base, pl)
				}
				if term.From.Protocol != "" {
					fmt.Fprintf(&b, "%s from protocol %s\n", base, term.From.Protocol)
				}
				if term.From.Neighbor != "" {
					fmt.Fprintf(&b, "%s from neighbor %s\n", base, term.From.Neighbor)
				}
				if term.From.ValidationState != "" {
					fmt.Fprintf(&b, "%s from validation-state %s\n", base, term.From.ValidationState)
				}
				if term.From.ASPath != "" {
					fmt.Fprintf(&b, "%s from as-path %s\n", base, term.From.ASPath)
				}
				if term.Then.Accept != nil {
					if *term.Then.Accept {
						fmt.Fprintf(&b, "%s then accept\n", base)
					} else {
						fmt.Fprintf(&b, "%s then reject\n", base)
					}
				}
				if term.Then.LocalPreference != 0 {
					fmt.Fprintf(&b, "%s then local-preference %d\n", base, term.Then.LocalPreference)
				}
				if term.Then.Community != "" {
					fmt.Fprintf(&b, "%s then community %s\n", base, term.Then.Community)
				}
			}
		}
	}
	if len(r.RoutingInstances) > 0 {
		names := make([]string, 0, len(r.RoutingInstances))
		for name := range r.RoutingInstances {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			inst := r.RoutingInstances[name]
			if inst == nil {
				continue
			}
			if inst.InstanceType != "" {
				fmt.Fprintf(&b, "set routing-instances %s instance-type %s\n", name, inst.InstanceType)
			}
			if inst.RouteDistinguisher != "" {
				fmt.Fprintf(&b, "set routing-instances %s route-distinguisher %s\n", name, inst.RouteDistinguisher)
			}
			if inst.VRFTarget != "" {
				fmt.Fprintf(&b, "set routing-instances %s vrf-target %s\n", name, inst.VRFTarget)
			}
			for _, target := range inst.VRFTargetImport {
				fmt.Fprintf(&b, "set routing-instances %s vrf-target import %s\n", name, target)
			}
			for _, target := range inst.VRFTargetExport {
				fmt.Fprintf(&b, "set routing-instances %s vrf-target export %s\n", name, target)
			}
			for _, policy := range inst.VRFImport {
				fmt.Fprintf(&b, "set routing-instances %s vrf-import %s\n", name, policy)
			}
			for _, policy := range inst.VRFExport {
				fmt.Fprintf(&b, "set routing-instances %s vrf-export %s\n", name, policy)
			}
			ifaces := append([]string(nil), inst.Interfaces...)
			sort.Strings(ifaces)
			for _, iface := range ifaces {
				fmt.Fprintf(&b, "set routing-instances %s interface %s\n", name, iface)
			}
			if inst.Table != 0 {
				fmt.Fprintf(&b, "set routing-instances %s table %d\n", name, inst.Table)
			}
			renderStaticRoutesSet(&b, "set routing-instances "+name+" routing-options", inst.StaticRoutes)
		}
	}
	return b.String()
}

func renderStaticRoutesSet(b *strings.Builder, base string, routes []StaticRoute) {
	for _, route := range routes {
		targets := make([]string, 0, len(route.NextHops)+1)
		for _, nh := range route.EffectiveNextHops() {
			targets = append(targets, "next-hop "+nh)
		}
		if route.NextTable != "" {
			targets = append(targets, "next-table "+route.NextTable)
		}
		for _, target := range targets {
			fmt.Fprintf(b, "%s static route %s %s", base, route.Prefix, target)
			if route.Distance > 0 {
				fmt.Fprintf(b, " distance %d", route.Distance)
			}
			if route.BFD {
				b.WriteString(" bfd")
			}
			b.WriteString("\n")
		}
	}
}

// renderStaticRoutesHuman writes a "static { ... }" block indented by indent.
func renderStaticRoutesHuman(b *strings.Builder, indent string, list []StaticRoute) {
	if len(list) == 0 {
		return
	}
	fmt.Fprintf(b, "%sstatic {\n", indent)
	routes := append([]StaticRoute(nil), list...)
	sort.SliceStable(routes, func(i, j int) bool { return routes[i].Prefix < routes[j].Prefix })
	for _, route := range routes {
		fmt.Fprintf(b, "%s    route %s {\n", indent, route.Prefix)
		for _, nh := range route.EffectiveNextHops() {
			fmt.Fprintf(b, "%s        next-hop %s;\n", indent, nh)
		}
		if route.NextTable != "" {
			fmt.Fprintf(b, "%s        next-table %s;\n", indent, route.NextTable)
		}
		if route.Distance > 0 {
			fmt.Fprintf(b, "%s        distance %d;\n", indent, route.Distance)
		}
		if route.BFD {
			fmt.Fprintf(b, "%s        bfd;\n", indent)
		}
		fmt.Fprintf(b, "%s    }\n", indent)
	}
	fmt.Fprintf(b, "%s}\n", indent)
}

// RoutingTableName returns the Junos name of FIB table id for one address
// family: "inet.0" or "inet6.0" for the main table, "<instance>.inet.0" for a
// routing instance or VRF. A table with no name of its own, such as the table
// of a WAN link, is "table-<id>".
func (c Config) RoutingTableName(table int, v6 bool) string {
	family := "inet.0"
	if v6 {
		family = "inet6.0"
	}
	if table == 0 {
		return family
	}
	for _, name := range sortedKeys(c.VRFs) {
		if c.VRFs[name].Table == table {
			return name + "." + family
		}
	}
	return "table-" + strconv.Itoa(table)
}

// ResolveNextHopInterface returns the configured interface of the routing
// instance vrf ("" is the main instance) whose address subnet contains
// nextHop, or "" when no interface matches. Interfaces of other instances are
// not considered, so the same subnet can be used in several instances.
func (c Config) ResolveNextHopInterface(vrf, nextHop string) string {
	ip := net.ParseIP(nextHop)
	if ip == nil {
		return ""
	}
	var names []string
	for name := range c.InterfaceConfigs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ic := c.InterfaceConfigs[name]
		if ic == nil {
			continue
		}
		nums := make([]int, 0, len(ic.Units))
		for n := range ic.Units {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		for _, n := range nums {
			u := ic.Units[n]
			if u == nil {
				continue
			}
			logical := name
			if n != 0 {
				logical = logicalUnitName(name, n)
			}
			if c.InterfaceVRFs[logical] != vrf {
				continue
			}
			for _, addrs := range u.Families {
				for _, cidr := range addrs {
					_, network, err := net.ParseCIDR(cidr)
					if err == nil && network.Contains(ip) {
						return logical
					}
				}
			}
		}
	}
	return ""
}

func (c Config) renderRoutingSyntaxHuman(b *strings.Builder) {
	r := c.Routing
	if r == nil {
		return
	}
	if r.RouterID != "" || (r.BGP != nil && r.BGP.LocalAS != 0) || len(r.StaticRoutes) > 0 || len(r.WANLinks) > 0 || len(r.PolicyBasedRoutes) > 0 {
		b.WriteString("routing-options {\n")
		if r.RouterID != "" {
			fmt.Fprintf(b, "    router-id %s;\n", r.RouterID)
		}
		if r.BGP != nil && r.BGP.LocalAS != 0 {
			fmt.Fprintf(b, "    autonomous-system %d;\n", r.BGP.LocalAS)
		}
		renderStaticRoutesHuman(b, "    ", r.StaticRoutes)
		c.renderWANHuman(b)
		b.WriteString("}\n")
	}
	if r.BGP != nil || r.OSPF != nil || r.BFD != nil {
		b.WriteString("protocols {\n")
		if r.BGP != nil {
			b.WriteString("    bgp {\n")
			if r.BGP.RouterID != "" {
				fmt.Fprintf(b, "        router-id %s;\n", r.BGP.RouterID)
			}
			groups := make([]string, 0, len(r.BGP.Groups))
			for name := range r.BGP.Groups {
				groups = append(groups, name)
			}
			sort.Strings(groups)
			for _, name := range groups {
				g := r.BGP.Groups[name]
				if g == nil {
					continue
				}
				fmt.Fprintf(b, "        group %s {\n", name)
				if g.Type != "" {
					fmt.Fprintf(b, "            type %s;\n", g.Type)
				}
				if g.Import != "" {
					fmt.Fprintf(b, "            import %s;\n", g.Import)
				}
				if g.Export != "" {
					fmt.Fprintf(b, "            export %s;\n", g.Export)
				}
				for _, n := range r.BGP.Neighbors {
					if n.Group != name {
						continue
					}
					fmt.Fprintf(b, "            neighbor %s {\n                peer-as %d;\n", n.Address, n.RemoteAS)
					if n.Description != "" {
						fmt.Fprintf(b, "                description %s;\n", n.Description)
					}
					if n.UpdateSource != "" {
						fmt.Fprintf(b, "                local-address %s;\n", n.UpdateSource)
					}
					if n.BFD {
						b.WriteString("                bfd;\n")
					}
					b.WriteString("            }\n")
				}
				b.WriteString("        }\n")
			}
			for _, n := range r.BGP.Neighbors {
				if n.Group != "" {
					continue
				}
				fmt.Fprintf(b, "        neighbor %s {\n            remote-as %d;\n", n.Address, n.RemoteAS)
				if n.Description != "" {
					fmt.Fprintf(b, "            description %s;\n", n.Description)
				}
				if n.UpdateSource != "" {
					fmt.Fprintf(b, "            update-source %s;\n", n.UpdateSource)
				}
				if n.BFD {
					b.WriteString("            bfd;\n")
				}
				b.WriteString("        }\n")
			}
			for _, n := range r.BGP.Networks {
				fmt.Fprintf(b, "        network %s", n.Prefix)
				if n.RouteMap != "" {
					fmt.Fprintf(b, " route-map %s", n.RouteMap)
				}
				b.WriteString(";\n")
			}
			b.WriteString("    }\n")
		}
		if r.OSPF != nil {
			b.WriteString("    ospf {\n")
			if r.OSPF.RouterID != "" {
				fmt.Fprintf(b, "        router-id %s;\n", r.OSPF.RouterID)
			}
			for _, oi := range r.OSPF.Interfaces {
				fmt.Fprintf(b, "        area %s {\n            interface %s {\n", oi.Area, oi.Name)
				if oi.Passive {
					b.WriteString("                passive;\n")
				}
				if oi.Cost != 0 {
					fmt.Fprintf(b, "                metric %d;\n", oi.Cost)
				}
				if oi.Priority != 0 {
					fmt.Fprintf(b, "                priority %d;\n", oi.Priority)
				}
				if oi.BFD {
					b.WriteString("                bfd;\n")
				}
				b.WriteString("            }\n        }\n")
			}
			b.WriteString("    }\n")
		}
		if r.BFD != nil {
			b.WriteString("    bfd {\n        profile arca {\n")
			fmt.Fprintf(b, "            receive-interval %d;\n            transmit-interval %d;\n            detect-multiplier %d;\n", r.BFD.MinRX, r.BFD.MinTX, r.BFD.Multiplier)
			b.WriteString("        }\n    }\n")
		}
		b.WriteString("}\n")
	}
	if len(r.PrefixLists) > 0 || len(r.PolicyStatements) > 0 {
		b.WriteString("policy-options {\n")
		plNames := make([]string, 0, len(r.PrefixLists))
		for name := range r.PrefixLists {
			plNames = append(plNames, name)
		}
		sort.Strings(plNames)
		for _, name := range plNames {
			pl := r.PrefixLists[name]
			if pl == nil {
				continue
			}
			fmt.Fprintf(b, "    prefix-list %s {\n", name)
			for _, prefix := range pl.Prefixes {
				fmt.Fprintf(b, "        prefix %s;\n", prefix)
			}
			b.WriteString("    }\n")
		}
		psNames := make([]string, 0, len(r.PolicyStatements))
		for name := range r.PolicyStatements {
			psNames = append(psNames, name)
		}
		sort.Strings(psNames)
		for _, name := range psNames {
			ps := r.PolicyStatements[name]
			if ps == nil {
				continue
			}
			fmt.Fprintf(b, "    policy-statement %s {\n", name)
			for _, term := range ps.Terms {
				fmt.Fprintf(b, "        term %s {\n", term.Name)
				if len(term.From.PrefixLists) > 0 || term.From.Protocol != "" || term.From.Neighbor != "" || term.From.ValidationState != "" || term.From.ASPath != "" {
					b.WriteString("            from {\n")
					for _, pl := range term.From.PrefixLists {
						fmt.Fprintf(b, "                prefix-list %s;\n", pl)
					}
					if term.From.Protocol != "" {
						fmt.Fprintf(b, "                protocol %s;\n", term.From.Protocol)
					}
					if term.From.Neighbor != "" {
						fmt.Fprintf(b, "                neighbor %s;\n", term.From.Neighbor)
					}
					if term.From.ValidationState != "" {
						fmt.Fprintf(b, "                validation-state %s;\n", term.From.ValidationState)
					}
					if term.From.ASPath != "" {
						fmt.Fprintf(b, "                as-path %s;\n", term.From.ASPath)
					}
					b.WriteString("            }\n")
				}
				b.WriteString("            then {\n")
				if term.Then.Accept != nil {
					if *term.Then.Accept {
						b.WriteString("                accept;\n")
					} else {
						b.WriteString("                reject;\n")
					}
				}
				if term.Then.LocalPreference != 0 {
					fmt.Fprintf(b, "                local-preference %d;\n", term.Then.LocalPreference)
				}
				if term.Then.Community != "" {
					fmt.Fprintf(b, "                community %s;\n", term.Then.Community)
				}
				b.WriteString("            }\n        }\n")
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	if len(r.RoutingInstances) > 0 {
		b.WriteString("routing-instances {\n")
		names := make([]string, 0, len(r.RoutingInstances))
		for name := range r.RoutingInstances {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			inst := r.RoutingInstances[name]
			if inst == nil {
				continue
			}
			fmt.Fprintf(b, "    %s {\n", name)
			if inst.InstanceType != "" {
				fmt.Fprintf(b, "        instance-type %s;\n", inst.InstanceType)
			}
			if inst.RouteDistinguisher != "" {
				fmt.Fprintf(b, "        route-distinguisher %s;\n", inst.RouteDistinguisher)
			}
			if inst.VRFTarget != "" {
				fmt.Fprintf(b, "        vrf-target %s;\n", inst.VRFTarget)
			}
			for _, target := range inst.VRFTargetImport {
				fmt.Fprintf(b, "        vrf-target import %s;\n", target)
			}
			for _, target := range inst.VRFTargetExport {
				fmt.Fprintf(b, "        vrf-target export %s;\n", target)
			}
			for _, policy := range inst.VRFImport {
				fmt.Fprintf(b, "        vrf-import %s;\n", policy)
			}
			for _, policy := range inst.VRFExport {
				fmt.Fprintf(b, "        vrf-export %s;\n", policy)
			}
			for _, iface := range inst.Interfaces {
				fmt.Fprintf(b, "        interface %s;\n", iface)
			}
			if inst.Table != 0 {
				fmt.Fprintf(b, "        table %d;\n", inst.Table)
			}
			if len(inst.StaticRoutes) > 0 {
				b.WriteString("        routing-options {\n")
				renderStaticRoutesHuman(b, "            ", inst.StaticRoutes)
				b.WriteString("        }\n")
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
}
