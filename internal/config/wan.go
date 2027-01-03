package config

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

const (
	DefaultWANInterval         = 5
	DefaultWANTimeout          = 2
	DefaultWANFailureThreshold = 3
	DefaultWANSuccessThreshold = 2
	DefaultWANPriority         = 100
	DefaultWANTableBase        = 1000
)

// WANLink defines a multi-WAN uplink, its gateway/default-route table and
// optional health probe parameters.
type WANLink struct {
	Name             string `json:"name"`
	Interface        string `json:"interface"`
	Gateway          string `json:"gateway"`
	Probe            string `json:"probe,omitempty"`
	Interval         int    `json:"interval,omitempty"`
	Timeout          int    `json:"timeout,omitempty"`
	FailureThreshold int    `json:"failure_threshold,omitempty"`
	SuccessThreshold int    `json:"success_threshold,omitempty"`
	Priority         int    `json:"priority,omitempty"`
	Table            int    `json:"table,omitempty"`
	Disabled         bool   `json:"disabled,omitempty"`
}

// PolicyBasedRoute selects a WAN link (or healthy fallback) for matching new
// flows before VPP route lookup.
type PolicyBasedRoute struct {
	Name               string `json:"name"`
	FromZone           string `json:"from_zone,omitempty"`
	SourceAddress      string `json:"source_address,omitempty"`
	DestinationAddress string `json:"destination_address,omitempty"`
	Protocol           string `json:"protocol,omitempty"`
	DestinationPort    int    `json:"destination_port,omitempty"`
	WANLink            string `json:"wan_link"`
	Disabled           bool   `json:"disabled,omitempty"`
}

func (c *Config) ensureRoutingWAN() *RoutingConfig {
	return c.ensureRouting()
}

func (c *Config) setWANLink(args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("usage: set routing-options wan-link <name> interface <iface> gateway <ip> [probe <ip>] [interval <s>] [timeout <s>] [failure-threshold <n>] [success-threshold <n>] [priority <n>] [table <id>] [disabled]")
	}
	name := args[0]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid wan-link name %q", name)
	}
	r := c.ensureRoutingWAN()
	idx := -1
	for i := range r.WANLinks {
		if r.WANLinks[i].Name == name {
			idx = i
			break
		}
	}
	link := WANLink{Name: name}
	if idx >= 0 {
		link = r.WANLinks[idx]
	}
	i := 1
	for i < len(args) {
		kw, err := resolveKeyword(args[i], "interface", "gateway", "next-hop", "probe", "interval", "timeout", "failure-threshold", "success-threshold", "priority", "table", "disabled", "enabled")
		if err != nil {
			return err
		}
		i++
		if kw == "disabled" {
			link.Disabled = true
			continue
		}
		if i >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i]
		i++
		switch kw {
		case "interface":
			if !ifaceRe.MatchString(val) {
				return fmt.Errorf("invalid wan-link interface %q", val)
			}
			link.Interface = val
		case "gateway", "next-hop":
			if net.ParseIP(val) == nil {
				return fmt.Errorf("invalid wan-link gateway %q", val)
			}
			link.Gateway = val
		case "probe":
			if net.ParseIP(val) == nil {
				return fmt.Errorf("invalid wan-link probe %q", val)
			}
			link.Probe = val
		case "interval":
			n, err := parseIntRange(val, 1, 3600, "interval")
			if err != nil {
				return err
			}
			link.Interval = n
		case "timeout":
			n, err := parseIntRange(val, 1, 60, "timeout")
			if err != nil {
				return err
			}
			link.Timeout = n
		case "failure-threshold":
			n, err := parseIntRange(val, 1, 100, "failure-threshold")
			if err != nil {
				return err
			}
			link.FailureThreshold = n
		case "success-threshold":
			n, err := parseIntRange(val, 1, 100, "success-threshold")
			if err != nil {
				return err
			}
			link.SuccessThreshold = n
		case "priority":
			n, err := parseIntRange(val, 1, 65535, "priority")
			if err != nil {
				return err
			}
			link.Priority = n
		case "table":
			n, err := parseIntRange(val, 1, 65535, "table")
			if err != nil {
				return err
			}
			link.Table = n
		case "enabled":
			b, err := parseOnOff(val)
			if err != nil {
				return err
			}
			link.Disabled = !b
		}
	}
	if idx >= 0 {
		r.WANLinks[idx] = link
	} else {
		r.WANLinks = append(r.WANLinks, link)
	}
	c.normalizeWAN()
	return nil
}

func (c *Config) deleteWANLink(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: delete routing-options wan-link <name>")
	}
	if c.Routing == nil {
		return nil
	}
	var keep []WANLink
	for _, link := range c.Routing.WANLinks {
		if link.Name != args[0] {
			keep = append(keep, link)
		}
	}
	c.Routing.WANLinks = keep
	return nil
}

func (c *Config) setPolicyBasedRoute(args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("usage: set routing-options policy-based-route <name> [from-zone <zone>] [source-address <cidr|book>] [destination-address <cidr|book>] [protocol <proto>] [destination-port <port>] then wan-link <name> [disabled]")
	}
	name := args[0]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid policy-based-route name %q", name)
	}
	r := c.ensureRoutingWAN()
	idx := -1
	for i := range r.PolicyBasedRoutes {
		if r.PolicyBasedRoutes[i].Name == name {
			idx = i
			break
		}
	}
	rule := PolicyBasedRoute{Name: name}
	if idx >= 0 {
		rule = r.PolicyBasedRoutes[idx]
	}
	i := 1
	for i < len(args) {
		kw, err := resolveKeyword(args[i], "from-zone", "source-address", "destination-address", "protocol", "destination-port", "then", "disabled")
		if err != nil {
			return err
		}
		i++
		if kw == "disabled" {
			rule.Disabled = true
			continue
		}
		if kw == "then" {
			if i >= len(args) {
				return fmt.Errorf("missing then action")
			}
			akw, err := resolveKeyword(args[i], "wan-link")
			if err != nil || akw != "wan-link" {
				return fmt.Errorf("usage: then wan-link <name>")
			}
			i++
			if i >= len(args) {
				return fmt.Errorf("missing wan-link name")
			}
			rule.WANLink = args[i]
			i++
			continue
		}
		if i >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i]
		i++
		switch kw {
		case "from-zone":
			rule.FromZone = val
		case "source-address":
			rule.SourceAddress = val
		case "destination-address":
			rule.DestinationAddress = val
		case "protocol":
			proto, err := resolveProtocol(val)
			if err != nil {
				return err
			}
			rule.Protocol = proto
		case "destination-port":
			n, err := parseIntRange(val, 1, 65535, "destination-port")
			if err != nil {
				return err
			}
			rule.DestinationPort = n
		}
	}
	if rule.WANLink == "" {
		return fmt.Errorf("policy-based-route %q: missing then wan-link <name>", name)
	}
	if idx >= 0 {
		r.PolicyBasedRoutes[idx] = rule
	} else {
		r.PolicyBasedRoutes = append(r.PolicyBasedRoutes, rule)
	}
	return nil
}

func (c *Config) deletePolicyBasedRoute(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: delete routing-options policy-based-route <name>")
	}
	if c.Routing == nil {
		return nil
	}
	var keep []PolicyBasedRoute
	for _, rule := range c.Routing.PolicyBasedRoutes {
		if rule.Name != args[0] {
			keep = append(keep, rule)
		}
	}
	c.Routing.PolicyBasedRoutes = keep
	return nil
}

func (c *Config) normalizeWAN() {
	r := c.Routing
	if r == nil {
		return
	}
	usedTables := map[int]bool{}
	for _, vrf := range c.VRFs {
		if vrf.Table > 0 {
			usedTables[vrf.Table] = true
		}
	}
	for _, link := range r.WANLinks {
		if link.Table > 0 {
			usedTables[link.Table] = true
		}
	}
	nextTable := DefaultWANTableBase
	allocTable := func() int {
		for usedTables[nextTable] || nextTable > 65535 {
			nextTable++
		}
		if nextTable > 65535 {
			return 0
		}
		usedTables[nextTable] = true
		return nextTable
	}
	for i := range r.WANLinks {
		link := &r.WANLinks[i]
		if link.Interval == 0 {
			link.Interval = DefaultWANInterval
		}
		if link.Timeout == 0 {
			link.Timeout = DefaultWANTimeout
		}
		if link.FailureThreshold == 0 {
			link.FailureThreshold = DefaultWANFailureThreshold
		}
		if link.SuccessThreshold == 0 {
			link.SuccessThreshold = DefaultWANSuccessThreshold
		}
		if link.Priority == 0 {
			link.Priority = DefaultWANPriority
		}
		if ip := net.ParseIP(link.Gateway); ip != nil {
			link.Gateway = ip.String()
		}
		if ip := net.ParseIP(link.Probe); ip != nil {
			link.Probe = ip.String()
		}
		if link.Table == 0 {
			link.Table = allocTable()
		}
	}
	for i := range r.PolicyBasedRoutes {
		rule := &r.PolicyBasedRoutes[i]
		rule.Protocol = strings.ToLower(rule.Protocol)
		if rule.SourceAddress != "" && validateCIDR(rule.SourceAddress) == nil {
			rule.SourceAddress = normalizeCIDR(rule.SourceAddress)
		}
		if rule.DestinationAddress != "" && validateCIDR(rule.DestinationAddress) == nil {
			rule.DestinationAddress = normalizeCIDR(rule.DestinationAddress)
		}
	}
}

func addressRefValid(c Config, ref string) bool {
	if validateCIDR(ref) == nil {
		return true
	}
	if _, ok := c.NamedAddresses[ref]; ok {
		return true
	}
	if _, ok := c.AddressSets[ref]; ok {
		return true
	}
	_, ok := c.AddressBooks[ref]
	return ok
}

func cidrFamily(addr string) int {
	if ip := net.ParseIP(addr); ip != nil {
		if ip.To4() != nil {
			return 4
		}
		return 6
	}
	if _, network, err := net.ParseCIDR(addr); err == nil {
		if network.IP.To4() != nil {
			return 4
		}
		return 6
	}
	return 0
}

func (c Config) validateWAN() error {
	r := c.Routing
	if r == nil {
		return nil
	}
	usedTables := map[int]string{}
	for name, vrf := range c.VRFs {
		if vrf.Table > 0 {
			usedTables[vrf.Table] = "vrf " + name
		}
	}
	links := map[string]WANLink{}
	for _, link := range r.WANLinks {
		where := fmt.Sprintf("routing-options wan-link %q", link.Name)
		if !identRe.MatchString(link.Name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if _, ok := links[link.Name]; ok {
			return fmt.Errorf("%s: duplicate wan-link", where)
		}
		links[link.Name] = link
		if !ifaceRe.MatchString(link.Interface) {
			return fmt.Errorf("%s: invalid interface %q", where, link.Interface)
		}
		if _, ok := c.Interfaces[link.Interface]; !ok {
			return fmt.Errorf("%s: interface %q is not assigned to a zone", where, link.Interface)
		}
		if _, ok := c.InterfaceVRFs[link.Interface]; ok {
			return fmt.Errorf("%s: interface %q cannot be assigned to a VRF", where, link.Interface)
		}
		gw := net.ParseIP(link.Gateway)
		if gw == nil {
			return fmt.Errorf("%s: invalid gateway %q", where, link.Gateway)
		}
		if link.Probe != "" {
			probe := net.ParseIP(link.Probe)
			if probe == nil {
				return fmt.Errorf("%s: invalid probe %q", where, link.Probe)
			}
			if (gw.To4() == nil) != (probe.To4() == nil) {
				return fmt.Errorf("%s: probe and gateway must use the same address family", where)
			}
		}
		if link.Interval < 1 || link.Interval > 3600 {
			return fmt.Errorf("%s: interval must be 1..3600", where)
		}
		if link.Timeout < 1 || link.Timeout > 60 {
			return fmt.Errorf("%s: timeout must be 1..60", where)
		}
		if link.FailureThreshold < 1 || link.FailureThreshold > 100 {
			return fmt.Errorf("%s: failure-threshold must be 1..100", where)
		}
		if link.SuccessThreshold < 1 || link.SuccessThreshold > 100 {
			return fmt.Errorf("%s: success-threshold must be 1..100", where)
		}
		if link.Priority < 1 || link.Priority > 65535 {
			return fmt.Errorf("%s: priority must be 1..65535", where)
		}
		if link.Table < 1 || link.Table > 65535 {
			return fmt.Errorf("%s: table must be 1..65535", where)
		}
		if other, ok := usedTables[link.Table]; ok {
			return fmt.Errorf("%s: table %d already used by %s", where, link.Table, other)
		}
		usedTables[link.Table] = "wan-link " + link.Name
	}
	names := map[string]bool{}
	for _, rule := range r.PolicyBasedRoutes {
		where := fmt.Sprintf("routing-options policy-based-route %q", rule.Name)
		if !identRe.MatchString(rule.Name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if names[rule.Name] {
			return fmt.Errorf("%s: duplicate policy-based-route", where)
		}
		names[rule.Name] = true
		if rule.FromZone != "" {
			found := false
			for _, z := range c.Zones {
				if z == rule.FromZone {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("%s: undefined from-zone %q", where, rule.FromZone)
			}
		}
		if rule.SourceAddress != "" && !addressRefValid(c, rule.SourceAddress) {
			return fmt.Errorf("%s: invalid or undefined source-address %q", where, rule.SourceAddress)
		}
		if rule.DestinationAddress != "" && !addressRefValid(c, rule.DestinationAddress) {
			return fmt.Errorf("%s: invalid or undefined destination-address %q", where, rule.DestinationAddress)
		}
		if rule.SourceAddress != "" && rule.DestinationAddress != "" {
			sf, df := cidrFamily(rule.SourceAddress), cidrFamily(rule.DestinationAddress)
			if sf != 0 && df != 0 && sf != df {
				return fmt.Errorf("%s: source-address and destination-address must use the same address family", where)
			}
		}
		proto := rule.Protocol
		if proto == "" {
			proto = "any"
		}
		if err := validateProtocolPort(where, proto, rule.DestinationPort); err != nil {
			return err
		}
		if rule.WANLink == "" {
			return fmt.Errorf("%s: missing wan-link", where)
		}
		link, ok := links[rule.WANLink]
		if !ok {
			return fmt.Errorf("%s: references undefined wan-link %q", where, rule.WANLink)
		}
		for _, ref := range []string{rule.SourceAddress, rule.DestinationAddress} {
			if ref == "" {
				continue
			}
			for _, cidr := range c.resolveWANAddressRef(ref) {
				if f := cidrFamily(cidr); f != 0 && f != link.Family() {
					return fmt.Errorf("%s: address %s family does not match wan-link %q", where, cidr, rule.WANLink)
				}
			}
		}
	}
	return nil
}

func (c Config) RenderWANSet() string {
	r := c.Routing
	if r == nil {
		return ""
	}
	var b strings.Builder
	links := append([]WANLink(nil), r.WANLinks...)
	sort.Slice(links, func(i, j int) bool { return links[i].Name < links[j].Name })
	for _, link := range links {
		fmt.Fprintf(&b, "set routing-options wan-link %s interface %s gateway %s", link.Name, link.Interface, link.Gateway)
		if link.Probe != "" {
			fmt.Fprintf(&b, " probe %s", link.Probe)
		}
		if link.Interval > 0 {
			fmt.Fprintf(&b, " interval %d", link.Interval)
		}
		if link.Timeout > 0 {
			fmt.Fprintf(&b, " timeout %d", link.Timeout)
		}
		if link.FailureThreshold > 0 {
			fmt.Fprintf(&b, " failure-threshold %d", link.FailureThreshold)
		}
		if link.SuccessThreshold > 0 {
			fmt.Fprintf(&b, " success-threshold %d", link.SuccessThreshold)
		}
		if link.Priority > 0 {
			fmt.Fprintf(&b, " priority %d", link.Priority)
		}
		if link.Table > 0 {
			fmt.Fprintf(&b, " table %d", link.Table)
		}
		if link.Disabled {
			b.WriteString(" disabled")
		}
		b.WriteString("\n")
	}
	for _, rule := range r.PolicyBasedRoutes {
		fmt.Fprintf(&b, "set routing-options policy-based-route %s", rule.Name)
		if rule.FromZone != "" {
			fmt.Fprintf(&b, " from-zone %s", rule.FromZone)
		}
		if rule.SourceAddress != "" {
			fmt.Fprintf(&b, " source-address %s", rule.SourceAddress)
		}
		if rule.DestinationAddress != "" {
			fmt.Fprintf(&b, " destination-address %s", rule.DestinationAddress)
		}
		if rule.Protocol != "" {
			fmt.Fprintf(&b, " protocol %s", rule.Protocol)
		}
		if rule.DestinationPort != 0 {
			fmt.Fprintf(&b, " destination-port %d", rule.DestinationPort)
		}
		fmt.Fprintf(&b, " then wan-link %s", rule.WANLink)
		if rule.Disabled {
			b.WriteString(" disabled")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// renderWANHuman writes the WAN links and policy-based routes inside the
// routing-options block the caller has opened.
func (c Config) renderWANHuman(b *strings.Builder) {
	r := c.Routing
	if r == nil || (len(r.WANLinks) == 0 && len(r.PolicyBasedRoutes) == 0) {
		return
	}
	links := append([]WANLink(nil), r.WANLinks...)
	sort.Slice(links, func(i, j int) bool { return links[i].Name < links[j].Name })
	for _, link := range links {
		fmt.Fprintf(b, "    wan-link %s {\n        interface %s;\n        gateway %s;\n", link.Name, link.Interface, link.Gateway)
		if link.Probe != "" {
			fmt.Fprintf(b, "        probe %s;\n", link.Probe)
		}
		fmt.Fprintf(b, "        interval %d;\n        timeout %d;\n        failure-threshold %d;\n        success-threshold %d;\n        priority %d;\n        table %d;\n", link.Interval, link.Timeout, link.FailureThreshold, link.SuccessThreshold, link.Priority, link.Table)
		if link.Disabled {
			b.WriteString("        disabled;\n")
		}
		b.WriteString("    }\n")
	}
	for _, rule := range r.PolicyBasedRoutes {
		fmt.Fprintf(b, "    policy-based-route %s {\n", rule.Name)
		if rule.FromZone != "" {
			fmt.Fprintf(b, "        from-zone %s;\n", rule.FromZone)
		}
		if rule.SourceAddress != "" {
			fmt.Fprintf(b, "        source-address %s;\n", rule.SourceAddress)
		}
		if rule.DestinationAddress != "" {
			fmt.Fprintf(b, "        destination-address %s;\n", rule.DestinationAddress)
		}
		if rule.Protocol != "" {
			fmt.Fprintf(b, "        protocol %s;\n", rule.Protocol)
		}
		if rule.DestinationPort != 0 {
			fmt.Fprintf(b, "        destination-port %d;\n", rule.DestinationPort)
		}
		fmt.Fprintf(b, "        then wan-link %s;\n", rule.WANLink)
		if rule.Disabled {
			b.WriteString("        disabled;\n")
		}
		b.WriteString("    }\n")
	}
}

// WANLinkByName returns a configured WAN link.
func (c Config) WANLinkByName(name string) (WANLink, bool) {
	if c.Routing == nil {
		return WANLink{}, false
	}
	for _, link := range c.Routing.WANLinks {
		if link.Name == name {
			return link, true
		}
	}
	return WANLink{}, false
}

// WANFamily returns 4 or 6 for a WAN link's gateway.
func (l WANLink) Family() int {
	if ip := net.ParseIP(l.Gateway); ip != nil && ip.To4() == nil {
		return 6
	}
	return 4
}

func (c Config) resolveWANAddressRef(ref string) []string {
	if ref == "" {
		return nil
	}
	if validateCIDR(ref) == nil {
		return []string{normalizeCIDR(ref)}
	}
	return c.ResolveAddressRefs([]string{ref})
}

// WANPolicyRouteCIDRs resolves a PBR rule's source/destination constraints.
func (c Config) WANPolicyRouteCIDRs(rule PolicyBasedRoute) (sources, destinations []string) {
	if rule.SourceAddress != "" {
		sources = c.resolveWANAddressRef(rule.SourceAddress)
		if sources == nil {
			sources = []string{}
		}
	}
	if rule.DestinationAddress != "" {
		destinations = c.resolveWANAddressRef(rule.DestinationAddress)
		if destinations == nil {
			destinations = []string{}
		}
	}
	return sources, destinations
}
