package config

import (
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultFRRConfigFile    = "/etc/frr/frr.conf"
	DefaultFRRReloadCommand = "/usr/lib/frr/frr-reload.py"
	DefaultBFDMinRX         = 300
	DefaultBFDMinTX         = 300
	DefaultBFDMultiplier    = 3
)

// RoutingConfig configures FRR-based dynamic routing (BGP, OSPF, BFD).
type RoutingConfig struct {
	FRR               FRRConfig                   `json:"frr,omitempty"`
	RouterID          string                      `json:"router_id,omitempty"`
	BGP               *BGPConfig                  `json:"bgp,omitempty"`
	OSPF              *OSPFConfig                 `json:"ospf,omitempty"`
	BFD               *BFDConfig                  `json:"bfd,omitempty"`
	StaticRoutes      []StaticRoute               `json:"static_routes,omitempty"`
	PrefixLists       map[string]*PrefixList      `json:"prefix_lists,omitempty"`
	PolicyStatements  map[string]*PolicyStatement `json:"policy_statements,omitempty"`
	RoutingInstances  map[string]*RoutingInstance `json:"routing_instances,omitempty"`
	WANLinks          []WANLink                   `json:"wan_links,omitempty"`
	PolicyBasedRoutes []PolicyBasedRoute          `json:"policy_based_routes,omitempty"`
}

type FRRConfig struct {
	Enabled          bool   `json:"enabled,omitempty"`
	ConfigFile       string `json:"config_file,omitempty"`
	ReloadCommand    string `json:"reload_command,omitempty"`
	DisableRouteSync bool   `json:"disable_route_sync,omitempty"`
}

type BGPConfig struct {
	LocalAS   uint32               `json:"local_as,omitempty"`
	RouterID  string               `json:"router_id,omitempty"`
	Neighbors []BGPNeighbor        `json:"neighbors,omitempty"`
	Networks  []BGPNetwork         `json:"networks,omitempty"`
	Groups    map[string]*BGPGroup `json:"groups,omitempty"`
}

type BGPNeighbor struct {
	Address      string `json:"address"`
	Group        string `json:"group,omitempty"`
	RemoteAS     uint32 `json:"remote_as"`
	Description  string `json:"description,omitempty"`
	Password     string `json:"password,omitempty"`
	UpdateSource string `json:"update_source,omitempty"`
	BFD          bool   `json:"bfd,omitempty"`
	RouteMapIn   string `json:"route_map_in,omitempty"`
	RouteMapOut  string `json:"route_map_out,omitempty"`
}

type BGPNetwork struct {
	Prefix   string `json:"prefix"`
	RouteMap string `json:"route_map,omitempty"`
}

type OSPFConfig struct {
	RouterID   string          `json:"router_id,omitempty"`
	Interfaces []OSPFInterface `json:"interfaces,omitempty"`
}

type OSPFInterface struct {
	Name     string `json:"name"`
	Area     string `json:"area"`
	Passive  bool   `json:"passive,omitempty"`
	BFD      bool   `json:"bfd,omitempty"`
	Cost     int    `json:"cost,omitempty"`
	Priority int    `json:"priority,omitempty"`
}

type BFDConfig struct {
	Enabled    bool `json:"enabled,omitempty"`
	MinRX      int  `json:"min_rx,omitempty"`
	MinTX      int  `json:"min_tx,omitempty"`
	Multiplier int  `json:"multiplier,omitempty"`
}

func (c *Config) ensureRouting() *RoutingConfig {
	if c.Routing == nil {
		c.Routing = &RoutingConfig{}
	}
	if c.Routing.FRR.ConfigFile == "" {
		c.Routing.FRR.ConfigFile = DefaultFRRConfigFile
	}
	if c.Routing.FRR.ReloadCommand == "" {
		c.Routing.FRR.ReloadCommand = DefaultFRRReloadCommand
	}
	return c.Routing
}

func (r *RoutingConfig) empty() bool {
	return !r.FRR.Enabled && r.FRR.ConfigFile == "" && r.FRR.ReloadCommand == "" &&
		r.RouterID == "" && r.BGP == nil && r.OSPF == nil && r.BFD == nil &&
		len(r.StaticRoutes) == 0 && len(r.PrefixLists) == 0 && len(r.PolicyStatements) == 0 && len(r.RoutingInstances) == 0 &&
		len(r.WANLinks) == 0 && len(r.PolicyBasedRoutes) == 0
}

func validOSPFArea(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
		return true
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return err == nil && n <= 0xffffffff
}

func validateBGPASN(where string, asn uint32) error {
	if asn == 0 || asn > 0xffffffff {
		return fmt.Errorf("%s: AS number must be 1..4294967295", where)
	}
	return nil
}

func validateIPv4ID(where, s string) error {
	if s == "" {
		return nil
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("%s: invalid IPv4 address %q", where, s)
	}
	return nil
}

func (c Config) validateRouting() error {
	r := c.Routing
	if r == nil {
		return nil
	}
	if r.FRR.ConfigFile != "" {
		if !filepath.IsAbs(r.FRR.ConfigFile) || strings.ContainsAny(r.FRR.ConfigFile, " \t\r\n") {
			return fmt.Errorf("routing frr: config-file must be an absolute path without whitespace")
		}
	}
	if r.FRR.ReloadCommand != "" {
		if !filepath.IsAbs(r.FRR.ReloadCommand) || strings.ContainsAny(r.FRR.ReloadCommand, " \t\r\n") {
			return fmt.Errorf("routing frr: reload-command must be an absolute path without whitespace")
		}
	}
	if r.BGP != nil {
		if err := validateBGPASN("routing bgp", r.BGP.LocalAS); err != nil {
			return err
		}
		if err := validateIPv4ID("routing bgp router-id", r.BGP.RouterID); err != nil {
			return err
		}
		seen := map[string]bool{}
		for i, n := range r.BGP.Neighbors {
			where := fmt.Sprintf("routing bgp neighbor %q (index %d)", n.Address, i)
			ip := net.ParseIP(n.Address)
			if ip == nil {
				return fmt.Errorf("%s: invalid IP address", where)
			}
			norm := ip.String()
			if seen[norm] {
				return fmt.Errorf("%s: duplicate neighbor", where)
			}
			seen[norm] = true
			if err := validateBGPASN(where, n.RemoteAS); err != nil {
				return err
			}
			if strings.ContainsAny(n.Description, "\r\n") {
				return fmt.Errorf("%s: description must be a single line", where)
			}
			if strings.ContainsAny(n.Password, " \t\r\n") {
				return fmt.Errorf("%s: password must not contain whitespace", where)
			}
			if n.UpdateSource != "" && !ifaceRe.MatchString(n.UpdateSource) {
				return fmt.Errorf("%s: invalid update-source interface %q", where, n.UpdateSource)
			}
			if n.BFD && (r.BFD == nil || !r.BFD.Enabled) {
				return fmt.Errorf("%s: bfd requires routing bfd enabled true", where)
			}
		}
		seenNet := map[string]bool{}
		for _, n := range r.BGP.Networks {
			if _, _, err := net.ParseCIDR(n.Prefix); err != nil {
				return fmt.Errorf("routing bgp network %q: invalid prefix", n.Prefix)
			}
			norm := normalizeCIDR(n.Prefix)
			if seenNet[norm] {
				return fmt.Errorf("routing bgp network %q: duplicate prefix", n.Prefix)
			}
			seenNet[norm] = true
		}
	}
	if r.OSPF != nil {
		if err := validateIPv4ID("routing ospf router-id", r.OSPF.RouterID); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, iface := range r.OSPF.Interfaces {
			where := fmt.Sprintf("routing ospf interface %q", iface.Name)
			if !ifaceRe.MatchString(iface.Name) {
				return fmt.Errorf("%s: invalid interface name", where)
			}
			if _, ok := c.Interfaces[iface.Name]; !ok {
				return fmt.Errorf("%s: interface is not assigned to a zone", where)
			}
			if seen[iface.Name] {
				return fmt.Errorf("%s: duplicate interface", where)
			}
			seen[iface.Name] = true
			if !validOSPFArea(iface.Area) {
				return fmt.Errorf("%s: invalid area %q", where, iface.Area)
			}
			if iface.Cost < 0 || iface.Cost > 65535 {
				return fmt.Errorf("%s: cost must be 0..65535", where)
			}
			if iface.BFD && (r.BFD == nil || !r.BFD.Enabled) {
				return fmt.Errorf("%s: bfd requires routing bfd enabled true", where)
			}
		}
	}
	if r.BFD != nil {
		if r.BFD.MinRX < 10 || r.BFD.MinRX > 60000 {
			return fmt.Errorf("routing bfd: min-rx must be 10..60000 ms")
		}
		if r.BFD.MinTX < 10 || r.BFD.MinTX > 60000 {
			return fmt.Errorf("routing bfd: min-tx must be 10..60000 ms")
		}
		if r.BFD.Multiplier < 2 || r.BFD.Multiplier > 255 {
			return fmt.Errorf("routing bfd: multiplier must be 2..255")
		}
	}
	return nil
}

func (c *Config) normalizeRouting() {
	r := c.Routing
	if r == nil {
		return
	}
	if r.FRR.ConfigFile == "" {
		r.FRR.ConfigFile = DefaultFRRConfigFile
	}
	if r.FRR.ReloadCommand == "" {
		r.FRR.ReloadCommand = DefaultFRRReloadCommand
	}
	if r.BGP != nil {
		if ip := net.ParseIP(r.BGP.RouterID); ip != nil {
			r.BGP.RouterID = ip.String()
		}
		for i := range r.BGP.Neighbors {
			if ip := net.ParseIP(r.BGP.Neighbors[i].Address); ip != nil {
				r.BGP.Neighbors[i].Address = ip.String()
			}
		}
		sort.Slice(r.BGP.Neighbors, func(i, j int) bool {
			return r.BGP.Neighbors[i].Address < r.BGP.Neighbors[j].Address
		})
		for i := range r.BGP.Networks {
			r.BGP.Networks[i].Prefix = normalizeCIDR(r.BGP.Networks[i].Prefix)
		}
		sort.Slice(r.BGP.Networks, func(i, j int) bool {
			return r.BGP.Networks[i].Prefix < r.BGP.Networks[j].Prefix
		})
	}
	if r.OSPF != nil {
		if ip := net.ParseIP(r.OSPF.RouterID); ip != nil {
			r.OSPF.RouterID = ip.String()
		}
		for i := range r.OSPF.Interfaces {
			r.OSPF.Interfaces[i].Area = strings.TrimSpace(r.OSPF.Interfaces[i].Area)
		}
		sort.Slice(r.OSPF.Interfaces, func(i, j int) bool {
			return r.OSPF.Interfaces[i].Name < r.OSPF.Interfaces[j].Name
		})
	}
	if r.BFD != nil {
		if r.BFD.MinRX == 0 {
			r.BFD.MinRX = DefaultBFDMinRX
		}
		if r.BFD.MinTX == 0 {
			r.BFD.MinTX = DefaultBFDMinTX
		}
		if r.BFD.Multiplier == 0 {
			r.BFD.Multiplier = DefaultBFDMultiplier
		}
	}
	if r.empty() {
		c.Routing = nil
	}
}

func (c *Config) setRouting(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set routing frr|bgp|ospf|bfd ...")
	}
	r := c.ensureRouting()
	switch args[0] {
	case "frr":
		if len(args) != 3 {
			return fmt.Errorf("usage: set routing frr <enabled|config-file|reload-command|sync-routes> <value>")
		}
		switch args[1] {
		case "enabled":
			v, err := parseOnOff(args[2])
			if err != nil {
				return err
			}
			r.FRR.Enabled = v
		case "config-file":
			r.FRR.ConfigFile = args[2]
		case "reload-command":
			r.FRR.ReloadCommand = args[2]
		case "sync-routes":
			v, err := parseOnOff(args[2])
			if err != nil {
				return err
			}
			r.FRR.DisableRouteSync = !v
		default:
			return fmt.Errorf("unknown routing frr keyword %q", args[1])
		}
		return nil
	case "bfd":
		if len(args) < 3 {
			return fmt.Errorf("usage: set routing bfd <enabled|min-rx|min-tx|multiplier|timers> ...")
		}
		if r.BFD == nil {
			r.BFD = &BFDConfig{MinRX: DefaultBFDMinRX, MinTX: DefaultBFDMinTX, Multiplier: DefaultBFDMultiplier}
		}
		switch args[1] {
		case "enabled":
			if len(args) != 3 {
				return fmt.Errorf("usage: set routing bfd enabled <true|false>")
			}
			v, err := parseOnOff(args[2])
			if err != nil {
				return err
			}
			r.BFD.Enabled = v
		case "min-rx", "min-tx", "multiplier":
			if len(args) != 3 {
				return fmt.Errorf("missing value for %s", args[1])
			}
			n, err := strconv.Atoi(args[2])
			if err != nil {
				return fmt.Errorf("%s must be an integer", args[1])
			}
			switch args[1] {
			case "min-rx":
				r.BFD.MinRX = n
			case "min-tx":
				r.BFD.MinTX = n
			case "multiplier":
				r.BFD.Multiplier = n
			}
		case "timers":
			if len(args) != 5 {
				return fmt.Errorf("usage: set routing bfd timers <min-rx> <min-tx> <multiplier>")
			}
			rx, e1 := strconv.Atoi(args[2])
			tx, e2 := strconv.Atoi(args[3])
			mult, e3 := strconv.Atoi(args[4])
			if e1 != nil || e2 != nil || e3 != nil {
				return fmt.Errorf("bfd timers must be integers")
			}
			r.BFD.MinRX, r.BFD.MinTX, r.BFD.Multiplier = rx, tx, mult
		default:
			return fmt.Errorf("unknown routing bfd keyword %q", args[1])
		}
		return nil
	case "bgp":
		if len(args) < 3 {
			return fmt.Errorf("usage: set routing bgp local-as <asn> | router-id <ip> | neighbor <ip> remote-as <asn> ... | network <cidr> [route-map <name>]")
		}
		if r.BGP == nil {
			r.BGP = &BGPConfig{}
		}
		switch args[1] {
		case "local-as":
			n, err := strconv.ParseUint(args[2], 10, 32)
			if err != nil || n == 0 {
				return fmt.Errorf("local-as must be 1..4294967295")
			}
			r.BGP.LocalAS = uint32(n)
		case "router-id":
			if len(args) != 3 {
				return fmt.Errorf("usage: set routing bgp router-id <ipv4>")
			}
			r.BGP.RouterID = args[2]
		case "neighbor":
			if len(args) < 3 {
				return fmt.Errorf("usage: set routing bgp neighbor <ip> remote-as <asn> [description <text>] [password <pw>] [update-source <iface>] [bfd] [route-map-in <name>] [route-map-out <name>]")
			}
			nb := BGPNeighbor{Address: args[2]}
			existing := -1
			for idx := range r.BGP.Neighbors {
				if r.BGP.Neighbors[idx].Address == nb.Address {
					nb = r.BGP.Neighbors[idx]
					existing = idx
					break
				}
			}
			i := 3
			for i < len(args) {
				switch args[i] {
				case "bfd":
					nb.BFD = true
					i++
				case "remote-as":
					if i+1 >= len(args) {
						return fmt.Errorf("missing value for remote-as")
					}
					remote, err := strconv.ParseUint(args[i+1], 10, 32)
					if err != nil || remote == 0 {
						return fmt.Errorf("remote-as must be 1..4294967295")
					}
					nb.RemoteAS = uint32(remote)
					i += 2
				case "description", "password", "update-source", "route-map-in", "route-map-out":
					if i+1 >= len(args) {
						return fmt.Errorf("missing value for %q", args[i])
					}
					val := args[i+1]
					switch args[i] {
					case "description":
						nb.Description = val
					case "password":
						nb.Password = val
					case "update-source":
						nb.UpdateSource = val
					case "route-map-in":
						nb.RouteMapIn = val
					case "route-map-out":
						nb.RouteMapOut = val
					}
					i += 2
				default:
					return fmt.Errorf("unknown bgp neighbor keyword %q", args[i])
				}
			}
			if nb.RemoteAS == 0 {
				return fmt.Errorf("usage: set routing bgp neighbor <ip> remote-as <asn> [description <text>] [password <pw>] [update-source <iface>] [bfd] [route-map-in <name>] [route-map-out <name>]")
			}
			if existing >= 0 {
				r.BGP.Neighbors[existing] = nb
				return nil
			}
			r.BGP.Neighbors = append(r.BGP.Neighbors, nb)
		case "network":
			if len(args) != 3 && !(len(args) == 5 && args[3] == "route-map") {
				return fmt.Errorf("usage: set routing bgp network <cidr> [route-map <name>]")
			}
			netw := BGPNetwork{Prefix: args[2]}
			if len(args) == 5 {
				netw.RouteMap = args[4]
			}
			for idx := range r.BGP.Networks {
				if r.BGP.Networks[idx].Prefix == netw.Prefix {
					r.BGP.Networks[idx] = netw
					return nil
				}
			}
			r.BGP.Networks = append(r.BGP.Networks, netw)
		default:
			return fmt.Errorf("unknown routing bgp keyword %q", args[1])
		}
		return nil
	case "ospf":
		if len(args) < 3 {
			return fmt.Errorf("usage: set routing ospf router-id <ipv4> | interface <iface> area <area> [passive] [bfd] [cost <n>]")
		}
		if r.OSPF == nil {
			r.OSPF = &OSPFConfig{}
		}
		switch args[1] {
		case "router-id":
			if len(args) != 3 {
				return fmt.Errorf("usage: set routing ospf router-id <ipv4>")
			}
			r.OSPF.RouterID = args[2]
		case "interface":
			if len(args) < 3 {
				return fmt.Errorf("usage: set routing ospf interface <iface> area <area> [passive] [bfd] [cost <n>]")
			}
			oi := OSPFInterface{Name: args[2]}
			existing := -1
			for idx := range r.OSPF.Interfaces {
				if r.OSPF.Interfaces[idx].Name == oi.Name {
					oi = r.OSPF.Interfaces[idx]
					existing = idx
					break
				}
			}
			i := 3
			for i < len(args) {
				switch args[i] {
				case "passive":
					oi.Passive = true
					i++
				case "bfd":
					oi.BFD = true
					i++
				case "area":
					if i+1 >= len(args) {
						return fmt.Errorf("missing value for area")
					}
					oi.Area = args[i+1]
					i += 2
				case "cost":
					if i+1 >= len(args) {
						return fmt.Errorf("missing value for cost")
					}
					n, err := strconv.Atoi(args[i+1])
					if err != nil {
						return fmt.Errorf("cost must be an integer")
					}
					oi.Cost = n
					i += 2
				default:
					return fmt.Errorf("unknown ospf interface keyword %q", args[i])
				}
			}
			if oi.Area == "" {
				return fmt.Errorf("usage: set routing ospf interface <iface> area <area> [passive] [bfd] [cost <n>]")
			}
			if existing >= 0 {
				r.OSPF.Interfaces[existing] = oi
				return nil
			}
			r.OSPF.Interfaces = append(r.OSPF.Interfaces, oi)
		default:
			return fmt.Errorf("unknown routing ospf keyword %q", args[1])
		}
		return nil
	default:
		return fmt.Errorf("unknown routing target %q", args[0])
	}
}

func (c *Config) deleteRouting(args []string) error {
	if len(args) == 0 {
		c.Routing = nil
		return nil
	}
	if c.Routing == nil {
		return nil
	}
	r := c.Routing
	switch args[0] {
	case "frr":
		if len(args) == 1 {
			r.FRR = FRRConfig{}
		} else if len(args) == 2 && args[1] == "enabled" {
			r.FRR.Enabled = false
		} else {
			return fmt.Errorf("usage: delete routing frr [enabled]")
		}
	case "bfd":
		r.BFD = nil
	case "bgp":
		if len(args) == 1 {
			r.BGP = nil
			break
		}
		if r.BGP == nil {
			return nil
		}
		switch args[1] {
		case "neighbor":
			if len(args) != 3 {
				return fmt.Errorf("usage: delete routing bgp neighbor <ip>")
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
				return fmt.Errorf("usage: delete routing bgp network <cidr>")
			}
			var keep []BGPNetwork
			for _, n := range r.BGP.Networks {
				if n.Prefix != args[2] && normalizeCIDR(n.Prefix) != normalizeCIDR(args[2]) {
					keep = append(keep, n)
				}
			}
			r.BGP.Networks = keep
		default:
			return fmt.Errorf("usage: delete routing bgp [neighbor <ip>|network <cidr>]")
		}
	case "ospf":
		if len(args) == 1 {
			r.OSPF = nil
			break
		}
		if r.OSPF == nil {
			return nil
		}
		if len(args) == 3 && args[1] == "interface" {
			var keep []OSPFInterface
			for _, oi := range r.OSPF.Interfaces {
				if oi.Name != args[2] {
					keep = append(keep, oi)
				}
			}
			r.OSPF.Interfaces = keep
		} else {
			return fmt.Errorf("usage: delete routing ospf [interface <iface>]")
		}
	default:
		return fmt.Errorf("unknown routing target %q", args[0])
	}
	if r.empty() {
		c.Routing = nil
	}
	return nil
}

// RenderRoutingSet renders routing configuration as set commands.
func (c Config) RenderRoutingSet() string {
	r := c.Routing
	if r == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "set routing frr enabled %v\n", r.FRR.Enabled)
	fmt.Fprintf(&b, "set routing frr config-file %s\n", r.FRR.ConfigFile)
	fmt.Fprintf(&b, "set routing frr reload-command %s\n", r.FRR.ReloadCommand)
	fmt.Fprintf(&b, "set routing frr sync-routes %v\n", !r.FRR.DisableRouteSync)
	if r.BGP != nil {
		if r.BGP.LocalAS != 0 {
			fmt.Fprintf(&b, "set routing bgp local-as %d\n", r.BGP.LocalAS)
		}
		if r.BGP.RouterID != "" {
			fmt.Fprintf(&b, "set routing bgp router-id %s\n", r.BGP.RouterID)
		}
		for _, n := range r.BGP.Neighbors {
			if n.Group != "" {
				continue
			}
			fmt.Fprintf(&b, "set routing bgp neighbor %s remote-as %d", n.Address, n.RemoteAS)
			if n.Description != "" {
				fmt.Fprintf(&b, " description %s", n.Description)
			}
			if n.Password != "" {
				fmt.Fprintf(&b, " password %s", n.Password)
			}
			if n.UpdateSource != "" {
				fmt.Fprintf(&b, " update-source %s", n.UpdateSource)
			}
			if n.BFD {
				b.WriteString(" bfd")
			}
			if n.RouteMapIn != "" {
				fmt.Fprintf(&b, " route-map-in %s", n.RouteMapIn)
			}
			if n.RouteMapOut != "" {
				fmt.Fprintf(&b, " route-map-out %s", n.RouteMapOut)
			}
			b.WriteString("\n")
		}
		for _, n := range r.BGP.Networks {
			fmt.Fprintf(&b, "set routing bgp network %s", n.Prefix)
			if n.RouteMap != "" {
				fmt.Fprintf(&b, " route-map %s", n.RouteMap)
			}
			b.WriteString("\n")
		}
	}
	if r.OSPF != nil {
		if r.OSPF.RouterID != "" {
			fmt.Fprintf(&b, "set routing ospf router-id %s\n", r.OSPF.RouterID)
		}
		for _, oi := range r.OSPF.Interfaces {
			fmt.Fprintf(&b, "set routing ospf interface %s area %s", oi.Name, oi.Area)
			if oi.Passive {
				b.WriteString(" passive")
			}
			if oi.BFD {
				b.WriteString(" bfd")
			}
			if oi.Cost != 0 {
				fmt.Fprintf(&b, " cost %d", oi.Cost)
			}
			b.WriteString("\n")
		}
	}
	if r.BFD != nil {
		fmt.Fprintf(&b, "set routing bfd enabled %v\n", r.BFD.Enabled)
		fmt.Fprintf(&b, "set routing bfd min-rx %d\n", r.BFD.MinRX)
		fmt.Fprintf(&b, "set routing bfd min-tx %d\n", r.BFD.MinTX)
		fmt.Fprintf(&b, "set routing bfd multiplier %d\n", r.BFD.Multiplier)
	}
	b.WriteString(c.RenderRoutingSharedSet())
	return b.String()
}
