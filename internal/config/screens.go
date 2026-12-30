package config

import (
	"fmt"
	"sort"
	"strings"
)

// ScreenProfile defines a reusable security screen profile (security screen
// ids-option). Profiles can be bound to multiple zones via ZoneScreens.
type ScreenProfile struct {
	TCPSynFlood            bool `json:"tcp_syn_flood,omitempty"`
	TCPSynFloodAttack      int  `json:"tcp_syn_flood_attack_threshold,omitempty"`
	TCPSynFloodSource      int  `json:"tcp_syn_flood_source_threshold,omitempty"`
	TCPSynFloodDestination int  `json:"tcp_syn_flood_destination_threshold,omitempty"`
	TCPSynFloodTimeout     int  `json:"tcp_syn_flood_timeout,omitempty"`
	TCPLand                bool `json:"tcp_land,omitempty"`
	TCPWinNuke             bool `json:"tcp_winnuke,omitempty"`
	TCPSync                bool `json:"tcp_sync,omitempty"`
	ICMPPingOfDeath        bool `json:"icmp_ping_of_death,omitempty"`
	ICMPIPSweep            bool `json:"icmp_ip_sweep,omitempty"`
	ICMPIPSweepThreshold   int  `json:"icmp_ip_sweep_threshold,omitempty"`
	ICMPFragment           bool `json:"icmp_fragment,omitempty"`
	ICMPLarge              bool `json:"icmp_large,omitempty"`
	UDPFlood               bool `json:"udp_flood,omitempty"`
	UDPFloodThreshold      int  `json:"udp_flood_threshold,omitempty"`
	IPSourceRouteOption    bool `json:"ip_source_route_option,omitempty"`
	IPTearDrop             bool `json:"ip_tear_drop,omitempty"`
	IPUnknownProtocol      bool `json:"ip_unknown_protocol,omitempty"`
	IPSpoofing             bool `json:"ip_spoofing,omitempty"`
}

// Empty reports whether no screen option is enabled.
func (p ScreenProfile) Empty() bool {
	return !p.TCPSynFlood && !p.TCPLand && !p.TCPWinNuke && !p.TCPSync &&
		!p.ICMPPingOfDeath && !p.ICMPIPSweep && !p.ICMPFragment && !p.ICMPLarge &&
		!p.UDPFlood && !p.IPSourceRouteOption && !p.IPTearDrop && !p.IPUnknownProtocol && !p.IPSpoofing
}

// HostInboundTraffic restricts traffic from a zone to the firewall itself.
// When both lists are empty (no configuration) existing to-zone local policy
// behavior is preserved.
type HostInboundTraffic struct {
	SystemServices []string `json:"system_services,omitempty"`
	Protocols      []string `json:"protocols,omitempty"`
}

// Empty reports whether host-inbound-traffic is not configured for a zone.
func (h HostInboundTraffic) Empty() bool {
	return len(h.SystemServices) == 0 && len(h.Protocols) == 0
}

var screenServices = []string{
	"all", "ssh", "telnet", "ping", "snmp", "netconf", "https", "http",
	"dns", "ntp", "dhcp", "traceroute",
}

var screenProtocols = []string{
	"all", "tcp", "udp", "icmp", "icmpv6", "esp", "gre", "ospf", "bgp",
}

var screenTCPOptions = []string{"syn-flood", "land", "winnuke", "tcp-sync"}
var screenICMPOptions = []string{"ping-of-death", "ip-sweep", "fragment", "large"}
var screenUDPOptions = []string{"flood"}
var screenIPOptions = []string{"source-route-option", "tear-drop", "unknown-protocol", "spoofing"}

func (c *Config) setScreen(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security screen ids-option <name> <tcp|icmp|udp|ip> <option> ...")
	}
	kw, err := resolveKeyword(args[0], "ids-option")
	if err != nil || kw != "ids-option" {
		return fmt.Errorf("usage: set security screen ids-option <name> <tcp|icmp|udp|ip> <option> ...")
	}
	name := args[1]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid screen profile name %q", name)
	}
	if c.ScreenProfiles == nil {
		c.ScreenProfiles = map[string]*ScreenProfile{}
	}
	p := c.ScreenProfiles[name]
	if p == nil {
		p = &ScreenProfile{}
	}
	rest := args[2:]
	if len(rest) == 0 {
		return fmt.Errorf("usage: set security screen ids-option <name> <tcp|icmp|udp|ip> <option> ...")
	}
	i := 0
	family := ""
	for i < len(rest) {
		if fam, err := resolveKeyword(rest[i], "tcp", "icmp", "udp", "ip"); err == nil {
			family = fam
			i++
			continue
		}
		if family == "" {
			return fmt.Errorf("expected tcp, icmp, udp or ip before %q", rest[i])
		}
		switch family {
		case "tcp":
			opt, err := resolveKeyword(rest[i], screenTCPOptions...)
			if err != nil {
				return err
			}
			i++
			switch opt {
			case "syn-flood":
				p.TCPSynFlood = true
				for i < len(rest) {
					key, err := resolveKeyword(rest[i], "attack-threshold", "source-threshold", "destination-threshold", "timeout")
					if err != nil {
						break
					}
					if i+1 >= len(rest) {
						return fmt.Errorf("missing value for %s", key)
					}
					n, err := parseIntRange(rest[i+1], 1, 100000000, key)
					if err != nil {
						return err
					}
					switch key {
					case "attack-threshold":
						p.TCPSynFloodAttack = n
					case "source-threshold":
						p.TCPSynFloodSource = n
					case "destination-threshold":
						p.TCPSynFloodDestination = n
					case "timeout":
						p.TCPSynFloodTimeout = n
					}
					i += 2
				}
			case "land":
				p.TCPLand = true
			case "winnuke":
				p.TCPWinNuke = true
			case "tcp-sync":
				p.TCPSync = true
			}
		case "icmp":
			opt, err := resolveKeyword(rest[i], screenICMPOptions...)
			if err != nil {
				return err
			}
			i++
			switch opt {
			case "ping-of-death":
				p.ICMPPingOfDeath = true
			case "ip-sweep":
				p.ICMPIPSweep = true
				if i+1 < len(rest) {
					if key, err := resolveKeyword(rest[i], "threshold"); err == nil {
						n, err := parseIntRange(rest[i+1], 1, 100000000, key)
						if err != nil {
							return err
						}
						p.ICMPIPSweepThreshold = n
						i += 2
					}
				}
			case "fragment":
				p.ICMPFragment = true
			case "large":
				p.ICMPLarge = true
			}
		case "udp":
			opt, err := resolveKeyword(rest[i], screenUDPOptions...)
			if err != nil {
				return err
			}
			i++
			if opt == "flood" {
				p.UDPFlood = true
				if i+1 < len(rest) {
					if key, err := resolveKeyword(rest[i], "threshold"); err == nil {
						n, err := parseIntRange(rest[i+1], 1, 100000000, key)
						if err != nil {
							return err
						}
						p.UDPFloodThreshold = n
						i += 2
					}
				}
			}
		case "ip":
			opt, err := resolveKeyword(rest[i], screenIPOptions...)
			if err != nil {
				return err
			}
			i++
			switch opt {
			case "source-route-option":
				p.IPSourceRouteOption = true
			case "tear-drop":
				p.IPTearDrop = true
			case "unknown-protocol":
				p.IPUnknownProtocol = true
			case "spoofing":
				p.IPSpoofing = true
			}
		}
	}
	c.ScreenProfiles[name] = p
	return nil
}

func (c *Config) deleteScreen(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: delete security screen ids-option <name> [option]")
	}
	kw, err := resolveKeyword(args[0], "ids-option")
	if err != nil || kw != "ids-option" {
		return fmt.Errorf("usage: delete security screen ids-option <name> [option]")
	}
	name := args[1]
	if len(args) == 2 {
		for zone, profile := range c.ZoneScreens {
			if profile == name {
				return fmt.Errorf("screen profile %q is in use by zone %q", name, zone)
			}
		}
		if _, ok := c.ScreenProfiles[name]; !ok {
			return fmt.Errorf("screen profile %q not found", name)
		}
		delete(c.ScreenProfiles, name)
		return nil
	}
	p := c.ScreenProfiles[name]
	if p == nil {
		return fmt.Errorf("screen profile %q not found", name)
	}
	rest := args[2:]
	i := 0
	family := ""
	for i < len(rest) {
		if fam, err := resolveKeyword(rest[i], "tcp", "icmp", "udp", "ip"); err == nil {
			family = fam
			i++
			continue
		}
		if family == "" {
			return fmt.Errorf("expected tcp, icmp, udp or ip before %q", rest[i])
		}
		switch family {
		case "tcp":
			opt, err := resolveKeyword(rest[i], screenTCPOptions...)
			if err != nil {
				return err
			}
			i++
			switch opt {
			case "syn-flood":
				p.TCPSynFlood = false
				p.TCPSynFloodAttack, p.TCPSynFloodSource, p.TCPSynFloodDestination, p.TCPSynFloodTimeout = 0, 0, 0, 0
			case "land":
				p.TCPLand = false
			case "winnuke":
				p.TCPWinNuke = false
			case "tcp-sync":
				p.TCPSync = false
			}
		case "icmp":
			opt, err := resolveKeyword(rest[i], screenICMPOptions...)
			if err != nil {
				return err
			}
			i++
			switch opt {
			case "ping-of-death":
				p.ICMPPingOfDeath = false
			case "ip-sweep":
				p.ICMPIPSweep = false
				p.ICMPIPSweepThreshold = 0
			case "fragment":
				p.ICMPFragment = false
			case "large":
				p.ICMPLarge = false
			}
		case "udp":
			opt, err := resolveKeyword(rest[i], screenUDPOptions...)
			if err != nil {
				return err
			}
			i++
			if opt == "flood" {
				p.UDPFlood = false
				p.UDPFloodThreshold = 0
			}
		case "ip":
			opt, err := resolveKeyword(rest[i], screenIPOptions...)
			if err != nil {
				return err
			}
			i++
			switch opt {
			case "source-route-option":
				p.IPSourceRouteOption = false
			case "tear-drop":
				p.IPTearDrop = false
			case "unknown-protocol":
				p.IPUnknownProtocol = false
			case "spoofing":
				p.IPSpoofing = false
			}
		}
	}
	if p.Empty() {
		delete(c.ScreenProfiles, name)
	} else {
		c.ScreenProfiles[name] = p
	}
	return nil
}

func (c *Config) setZoneScreen(zone, profile string) error {
	if c.ZoneScreens == nil {
		c.ZoneScreens = map[string]string{}
	}
	c.ZoneScreens[zone] = profile
	return nil
}

func (c *Config) setZoneHostInbound(zone string, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security zones security-zone %s host-inbound-traffic system-services <service>... | protocols <protocol>...", zone)
	}
	kind, err := resolveKeyword(args[0], "system-services", "protocols")
	if err != nil {
		return err
	}
	if c.ZoneHostInbound == nil {
		c.ZoneHostInbound = map[string]HostInboundTraffic{}
	}
	h := c.ZoneHostInbound[zone]
	vals := args[1:]
	switch kind {
	case "system-services":
		for _, v := range vals {
			svc, err := resolveKeyword(strings.ToLower(v), screenServices...)
			if err != nil {
				return fmt.Errorf("system-services: %v", err)
			}
			found := false
			for _, existing := range h.SystemServices {
				if existing == svc {
					found = true
				}
			}
			if !found {
				h.SystemServices = append(h.SystemServices, svc)
			}
		}
		sort.Strings(h.SystemServices)
	case "protocols":
		for _, v := range vals {
			proto, err := resolveKeyword(strings.ToLower(v), screenProtocols...)
			if err != nil {
				return fmt.Errorf("protocols: %v", err)
			}
			found := false
			for _, existing := range h.Protocols {
				if existing == proto {
					found = true
				}
			}
			if !found {
				h.Protocols = append(h.Protocols, proto)
			}
		}
		sort.Strings(h.Protocols)
	}
	c.ZoneHostInbound[zone] = h
	return nil
}

func (c *Config) deleteZoneHostInbound(zone string, args []string) error {
	if len(args) == 0 {
		delete(c.ZoneHostInbound, zone)
		return nil
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: delete security zones security-zone %s host-inbound-traffic [system-services <service>... | protocols <protocol>...]", zone)
	}
	kind, err := resolveKeyword(args[0], "system-services", "protocols")
	if err != nil {
		return err
	}
	h := c.ZoneHostInbound[zone]
	remove := map[string]bool{}
	for _, v := range args[1:] {
		remove[strings.ToLower(v)] = true
	}
	filter := func(items []string) []string {
		var out []string
		for _, item := range items {
			if !remove[item] {
				out = append(out, item)
			}
		}
		return out
	}
	switch kind {
	case "system-services":
		h.SystemServices = filter(h.SystemServices)
	case "protocols":
		h.Protocols = filter(h.Protocols)
	}
	if h.Empty() {
		delete(c.ZoneHostInbound, zone)
	} else {
		c.ZoneHostInbound[zone] = h
	}
	return nil
}

func (c Config) validateScreens() error {
	zones := map[string]bool{}
	for _, z := range c.Zones {
		zones[z] = true
	}
	for name, p := range c.ScreenProfiles {
		if !identRe.MatchString(name) {
			return fmt.Errorf("screen profile %q: invalid name", name)
		}
		if p == nil {
			return fmt.Errorf("screen profile %q is nil", name)
		}
		if p.Empty() {
			return fmt.Errorf("screen profile %q: at least one option is required", name)
		}
		for label, v := range map[string]int{
			"tcp syn-flood attack-threshold":      p.TCPSynFloodAttack,
			"tcp syn-flood source-threshold":      p.TCPSynFloodSource,
			"tcp syn-flood destination-threshold": p.TCPSynFloodDestination,
			"tcp syn-flood timeout":               p.TCPSynFloodTimeout,
			"icmp ip-sweep threshold":             p.ICMPIPSweepThreshold,
			"udp flood threshold":                 p.UDPFloodThreshold,
		} {
			if v < 0 {
				return fmt.Errorf("screen profile %q: %s must be positive", name, label)
			}
		}
	}
	for zone, profile := range c.ZoneScreens {
		if !zones[zone] {
			return fmt.Errorf("zone screen references undefined zone %q", zone)
		}
		if _, ok := c.ScreenProfiles[profile]; !ok {
			return fmt.Errorf("zone %q references undefined screen profile %q", zone, profile)
		}
	}
	for zone, h := range c.ZoneHostInbound {
		if !zones[zone] {
			return fmt.Errorf("host-inbound-traffic references undefined zone %q", zone)
		}
		for _, svc := range h.SystemServices {
			valid := false
			for _, s := range screenServices {
				if s == svc {
					valid = true
				}
			}
			if !valid {
				return fmt.Errorf("zone %q: invalid host-inbound system-service %q", zone, svc)
			}
		}
		for _, proto := range h.Protocols {
			valid := false
			for _, p := range screenProtocols {
				if p == proto {
					valid = true
				}
			}
			if !valid {
				return fmt.Errorf("zone %q: invalid host-inbound protocol %q", zone, proto)
			}
		}
	}
	return nil
}

func (c *Config) normalizeScreens() {
	for name, p := range c.ScreenProfiles {
		if p == nil || p.Empty() {
			delete(c.ScreenProfiles, name)
		}
	}
	for zone, h := range c.ZoneHostInbound {
		h.SystemServices = normalizeUniqueStrings(h.SystemServices)
		h.Protocols = normalizeUniqueStrings(h.Protocols)
		if h.Empty() {
			delete(c.ZoneHostInbound, zone)
		} else {
			c.ZoneHostInbound[zone] = h
		}
	}
}

// RenderScreenSet renders screen profiles, zone bindings and host-inbound
// traffic configuration as set commands.
func (c Config) RenderScreenSet() string {
	var b strings.Builder
	names := make([]string, 0, len(c.ScreenProfiles))
	for name := range c.ScreenProfiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := c.ScreenProfiles[name]
		if p == nil {
			continue
		}
		base := "set security screen ids-option " + name + " "
		if p.TCPSynFlood {
			fmt.Fprintf(&b, "%stcp syn-flood", base)
			if p.TCPSynFloodAttack > 0 {
				fmt.Fprintf(&b, " attack-threshold %d", p.TCPSynFloodAttack)
			}
			if p.TCPSynFloodSource > 0 {
				fmt.Fprintf(&b, " source-threshold %d", p.TCPSynFloodSource)
			}
			if p.TCPSynFloodDestination > 0 {
				fmt.Fprintf(&b, " destination-threshold %d", p.TCPSynFloodDestination)
			}
			if p.TCPSynFloodTimeout > 0 {
				fmt.Fprintf(&b, " timeout %d", p.TCPSynFloodTimeout)
			}
			b.WriteString("\n")
		}
		if p.TCPLand {
			fmt.Fprintf(&b, "%stcp land\n", base)
		}
		if p.TCPWinNuke {
			fmt.Fprintf(&b, "%stcp winnuke\n", base)
		}
		if p.TCPSync {
			fmt.Fprintf(&b, "%stcp tcp-sync\n", base)
		}
		if p.ICMPPingOfDeath {
			fmt.Fprintf(&b, "%sicmp ping-of-death\n", base)
		}
		if p.ICMPIPSweep {
			fmt.Fprintf(&b, "%sicmp ip-sweep", base)
			if p.ICMPIPSweepThreshold > 0 {
				fmt.Fprintf(&b, " threshold %d", p.ICMPIPSweepThreshold)
			}
			b.WriteString("\n")
		}
		if p.ICMPFragment {
			fmt.Fprintf(&b, "%sicmp fragment\n", base)
		}
		if p.ICMPLarge {
			fmt.Fprintf(&b, "%sicmp large\n", base)
		}
		if p.UDPFlood {
			fmt.Fprintf(&b, "%sudp flood", base)
			if p.UDPFloodThreshold > 0 {
				fmt.Fprintf(&b, " threshold %d", p.UDPFloodThreshold)
			}
			b.WriteString("\n")
		}
		if p.IPSourceRouteOption {
			fmt.Fprintf(&b, "%sip source-route-option\n", base)
		}
		if p.IPTearDrop {
			fmt.Fprintf(&b, "%sip tear-drop\n", base)
		}
		if p.IPUnknownProtocol {
			fmt.Fprintf(&b, "%sip unknown-protocol\n", base)
		}
		if p.IPSpoofing {
			fmt.Fprintf(&b, "%sip spoofing\n", base)
		}
	}
	zones := make([]string, 0, len(c.ZoneScreens))
	for z := range c.ZoneScreens {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	for _, z := range zones {
		fmt.Fprintf(&b, "set security zones security-zone %s screen %s\n", z, c.ZoneScreens[z])
	}
	zones = zones[:0]
	for z := range c.ZoneHostInbound {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	for _, z := range zones {
		h := c.ZoneHostInbound[z]
		for _, svc := range h.SystemServices {
			fmt.Fprintf(&b, "set security zones security-zone %s host-inbound-traffic system-services %s\n", z, svc)
		}
		for _, proto := range h.Protocols {
			fmt.Fprintf(&b, "set security zones security-zone %s host-inbound-traffic protocols %s\n", z, proto)
		}
	}
	return b.String()
}

func (c Config) renderScreensHuman(b *strings.Builder, indent string) {
	if len(c.ScreenProfiles) > 0 {
		fmt.Fprintf(b, "%sscreen {\n", indent)
		names := make([]string, 0, len(c.ScreenProfiles))
		for name := range c.ScreenProfiles {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p := c.ScreenProfiles[name]
			if p == nil {
				continue
			}
			fmt.Fprintf(b, "%s    ids-option %s {\n", indent, name)
			sub := indent + "        "
			if p.TCPSynFlood {
				fmt.Fprintf(b, "%stcp syn-flood", sub)
				if p.TCPSynFloodAttack > 0 {
					fmt.Fprintf(b, " attack-threshold %d", p.TCPSynFloodAttack)
				}
				if p.TCPSynFloodSource > 0 {
					fmt.Fprintf(b, " source-threshold %d", p.TCPSynFloodSource)
				}
				if p.TCPSynFloodDestination > 0 {
					fmt.Fprintf(b, " destination-threshold %d", p.TCPSynFloodDestination)
				}
				if p.TCPSynFloodTimeout > 0 {
					fmt.Fprintf(b, " timeout %d", p.TCPSynFloodTimeout)
				}
				b.WriteString(";\n")
			}
			if p.TCPLand {
				fmt.Fprintf(b, "%stcp land;\n", sub)
			}
			if p.TCPWinNuke {
				fmt.Fprintf(b, "%stcp winnuke;\n", sub)
			}
			if p.TCPSync {
				fmt.Fprintf(b, "%stcp tcp-sync;\n", sub)
			}
			if p.ICMPPingOfDeath {
				fmt.Fprintf(b, "%sicmp ping-of-death;\n", sub)
			}
			if p.ICMPIPSweep {
				fmt.Fprintf(b, "%sicmp ip-sweep", sub)
				if p.ICMPIPSweepThreshold > 0 {
					fmt.Fprintf(b, " threshold %d", p.ICMPIPSweepThreshold)
				}
				b.WriteString(";\n")
			}
			if p.ICMPFragment {
				fmt.Fprintf(b, "%sicmp fragment;\n", sub)
			}
			if p.ICMPLarge {
				fmt.Fprintf(b, "%sicmp large;\n", sub)
			}
			if p.UDPFlood {
				fmt.Fprintf(b, "%sudp flood", sub)
				if p.UDPFloodThreshold > 0 {
					fmt.Fprintf(b, " threshold %d", p.UDPFloodThreshold)
				}
				b.WriteString(";\n")
			}
			if p.IPSourceRouteOption {
				fmt.Fprintf(b, "%sip source-route-option;\n", sub)
			}
			if p.IPTearDrop {
				fmt.Fprintf(b, "%sip tear-drop;\n", sub)
			}
			if p.IPUnknownProtocol {
				fmt.Fprintf(b, "%sip unknown-protocol;\n", sub)
			}
			if p.IPSpoofing {
				fmt.Fprintf(b, "%sip spoofing;\n", sub)
			}
			fmt.Fprintf(b, "%s    }\n", indent)
		}
		fmt.Fprintf(b, "%s}\n", indent)
	}
	if len(c.ZoneScreens) > 0 || len(c.ZoneHostInbound) > 0 {
		fmt.Fprintf(b, "%szone-screens {\n", indent)
		zset := map[string]bool{}
		for z := range c.ZoneScreens {
			zset[z] = true
		}
		for z := range c.ZoneHostInbound {
			zset[z] = true
		}
		zones := make([]string, 0, len(zset))
		for z := range zset {
			zones = append(zones, z)
		}
		sort.Strings(zones)
		for _, z := range zones {
			fmt.Fprintf(b, "%s    %s {\n", indent, z)
			if s := c.ZoneScreens[z]; s != "" {
				fmt.Fprintf(b, "%s        screen %s;\n", indent, s)
			}
			if h, ok := c.ZoneHostInbound[z]; ok && !h.Empty() {
				fmt.Fprintf(b, "%s        host-inbound-traffic {\n", indent)
				for _, svc := range h.SystemServices {
					fmt.Fprintf(b, "%s            system-services %s;\n", indent, svc)
				}
				for _, proto := range h.Protocols {
					fmt.Fprintf(b, "%s            protocols %s;\n", indent, proto)
				}
				fmt.Fprintf(b, "%s        }\n", indent)
			}
			fmt.Fprintf(b, "%s    }\n", indent)
		}
		fmt.Fprintf(b, "%s}\n", indent)
	}
}
